//! JBD2 journal: format, checksum-verifying replay, and a writer.
//!
//! Replay: when a filesystem was not cleanly unmounted, the newest metadata
//! may live only in the journal. Read-only opens replay it into an in-memory
//! remap table; read-write opens write it back to disk (see `write.rs`).
//!
//! Writer: each transaction is logged at the start of the log area as
//! descriptor block(s) + block copies + commit block, then checkpointed and
//! the journal emptied again. That keeps the log trivially valid at every
//! point and avoids needing revoke records.

use std::collections::HashMap;

use crate::checksum::crc32c;
use crate::error::{corrupt, Error, Result};
use crate::util::be32;
use crate::{Ext4, Extent, FileMap, Remap};

pub const JBD2_MAGIC: u32 = 0xC03B_3998;

const BT_DESCRIPTOR: u32 = 1;
const BT_COMMIT: u32 = 2;
const BT_SB_V2: u32 = 4;
const BT_SB_V1: u32 = 3;
const BT_REVOKE: u32 = 5;

const COMPAT_CHECKSUM: u32 = 0x1;
const INCOMPAT_REVOKE: u32 = 0x1;
const INCOMPAT_64BIT: u32 = 0x2;
const INCOMPAT_ASYNC_COMMIT: u32 = 0x4;
const INCOMPAT_CSUM_V2: u32 = 0x8;
const INCOMPAT_CSUM_V3: u32 = 0x10;
const INCOMPAT_FAST_COMMIT: u32 = 0x20;

const TAG_ESCAPE: u32 = 0x1;
const TAG_SAME_UUID: u32 = 0x2;
const TAG_LAST: u32 = 0x8;

/// Parsed journal superblock plus how to reach the log.
pub(crate) struct JournalInfo {
    pub exts: Vec<Extent>,
    pub bs: u64,
    pub raw: Vec<u8>,
    pub btype: u32,
    pub maxlen: u64,
    pub first: u64,
    pub sequence: u32,
    pub start: u64,
    pub errno: i32,
    pub compat: u32,
    pub incompat: u32,
    pub uuid: [u8; 16],
}

impl JournalInfo {
    pub fn load(fs: &Ext4) -> Result<Option<JournalInfo>> {
        let jinode = fs.read_inode(fs.sb.journal_inum)?;
        let exts = match fs.file_map(&jinode)? {
            FileMap::Extents(e) => e,
            FileMap::Inline(_) => return corrupt("journal inode has inline data"),
        };
        let bs = fs.block_size;
        let mut j = JournalInfo {
            exts,
            bs,
            raw: vec![0u8; bs as usize],
            btype: 0,
            maxlen: 0,
            first: 0,
            sequence: 0,
            start: 0,
            errno: 0,
            compat: 0,
            incompat: 0,
            uuid: [0; 16],
        };
        let Some(p) = j.phys(0) else { return Ok(None) };
        let mut raw = vec![0u8; bs as usize];
        fs.read_bytes(p * bs, &mut raw)?;
        if be32(&raw, 0) != JBD2_MAGIC {
            return Ok(None);
        }
        j.btype = be32(&raw, 4);
        if j.btype != BT_SB_V1 && j.btype != BT_SB_V2 {
            return Ok(None);
        }
        if u64::from(be32(&raw, 0x0C)) != bs {
            return Err(Error::Unsupported("journal block size differs from filesystem".into()));
        }
        j.maxlen = u64::from(be32(&raw, 0x10));
        j.first = u64::from(be32(&raw, 0x14));
        j.sequence = be32(&raw, 0x18);
        j.start = u64::from(be32(&raw, 0x1C));
        j.errno = be32(&raw, 0x20) as i32;
        if j.btype == BT_SB_V2 {
            j.compat = be32(&raw, 0x24);
            j.incompat = be32(&raw, 0x28);
        }
        j.uuid.copy_from_slice(&raw[0x30..0x40]);
        if j.first == 0 || j.first >= j.maxlen || j.start >= j.maxlen {
            return corrupt("journal superblock has invalid log bounds");
        }
        j.raw = raw;
        Ok(Some(j))
    }

    pub fn phys(&self, l: u64) -> Option<u64> {
        let i = self.exts.partition_point(|e| e.logical <= l).checked_sub(1)?;
        let e = &self.exts[i];
        (l < e.logical + e.len && !e.uninit).then(|| e.physical + (l - e.logical))
    }

    pub fn is64(&self) -> bool {
        self.incompat & INCOMPAT_64BIT != 0
    }
    pub fn csum_v3(&self) -> bool {
        self.incompat & INCOMPAT_CSUM_V3 != 0
    }
    pub fn csum_v2v3(&self) -> bool {
        self.incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0
    }
    /// Seed for block/commit/descriptor checksums.
    pub fn seed(&self) -> u32 {
        crc32c(!0, &self.uuid)
    }
    pub fn tag_size(&self) -> usize {
        if self.csum_v3() {
            16
        } else if self.is64() {
            12
        } else {
            8
        }
    }
    pub fn desc_limit(&self) -> usize {
        self.bs as usize - if self.csum_v2v3() { 4 } else { 0 }
    }
    pub fn advance(&self, p: u64) -> u64 {
        if p + 1 >= self.maxlen {
            self.first
        } else {
            p + 1
        }
    }
}

/// Journal superblock checksum (stored at 0xFC, over the first 1024 bytes).
pub(crate) fn jsb_csum(raw: &[u8]) -> u32 {
    let mut r = raw[..1024].to_vec();
    r[0xFC..0x100].fill(0);
    crc32c(!0, &r)
}

/// Checksum of a descriptor/revoke block with its 4-byte tail zeroed.
fn block_tail_csum(seed: u32, block: &[u8]) -> u32 {
    let mut b = block.to_vec();
    let n = b.len();
    b[n - 4..].fill(0);
    crc32c(seed, &b)
}

/// Commit block checksum: whole block with `h_chksum[0]` zeroed
/// (the writer also leaves `h_chksum_type`/`size` at 0, as jbd2 does).
fn commit_csum(seed: u32, block: &[u8]) -> u32 {
    let mut b = block.to_vec();
    b[0x10..0x14].fill(0);
    crc32c(seed, &b)
}

fn tag_csum(seed: u32, seq: u32, data: &[u8]) -> u32 {
    crc32c(crc32c(seed, &seq.to_be_bytes()), data)
}

struct Txn {
    seq: u32,
    tags: Vec<(u64, u64, bool)>, // (fs block, physical journal block, escaped)
    revokes: Vec<u64>,
}

/// `a >= b` for wrapping transaction IDs.
fn tid_geq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// Outcome of scanning a dirty journal.
pub(crate) struct Replay {
    pub overlay: HashMap<u64, Remap>,
    pub transactions: u32,
    /// Sequence number the next transaction should use.
    pub next_seq: u32,
    pub warnings: Vec<String>,
}

pub(crate) fn replay(fs: &Ext4) -> Result<Replay> {
    let mut out = Replay { overlay: HashMap::new(), transactions: 0, next_seq: 0, warnings: Vec::new() };
    let Some(j) = JournalInfo::load(fs)? else {
        out.warnings.push("journal superblock missing or invalid; not replayed".into());
        return Ok(out);
    };
    out.next_seq = j.sequence;
    if j.start == 0 {
        return Ok(out); // clean
    }
    if j.csum_v2v3() && be32(&j.raw, 0xFC) != jsb_csum(&j.raw) {
        out.warnings.push("journal superblock checksum mismatch".into());
    }
    if j.incompat & INCOMPAT_FAST_COMMIT != 0 {
        out.warnings.push("fast-commit journal area is not replayed".into());
    }
    let bs = j.bs;
    let seed = j.seed();
    let check = j.csum_v2v3();
    let csum3 = j.csum_v3();
    let is64 = j.is64();
    let tag_size = j.tag_size();
    let desc_limit = j.desc_limit();
    let mut buf = vec![0u8; bs as usize];
    let mut data = vec![0u8; bs as usize];
    let read = |l: u64, b: &mut Vec<u8>| -> Result<Option<u64>> {
        match j.phys(l) {
            Some(p) => {
                fs.read_bytes(p * bs, b)?;
                Ok(Some(p))
            }
            None => Ok(None),
        }
    };

    let mut seq = j.sequence;
    let mut txns: Vec<Txn> = Vec::new();
    let mut cur = Txn { seq, tags: Vec::new(), revokes: Vec::new() };
    let mut bad_tags = 0;
    let mut pos = j.start;
    let mut steps = 0u64;
    'scan: while steps <= j.maxlen {
        steps += 1;
        if read(pos, &mut buf)?.is_none() || be32(&buf, 0) != JBD2_MAGIC || be32(&buf, 8) != seq {
            break;
        }
        match be32(&buf, 4) {
            BT_DESCRIPTOR => {
                if check && block_tail_csum(seed, &buf) != be32(&buf, bs as usize - 4) {
                    out.warnings.push(format!("descriptor block checksum mismatch in transaction {seq}; stopping"));
                    break;
                }
                let mut off = 12;
                let mut dpos = pos;
                loop {
                    if off + tag_size > desc_limit {
                        break;
                    }
                    let t = &buf[off..off + tag_size];
                    let (lo, flags, hi, csum) = if csum3 {
                        (be32(t, 0), be32(t, 4), be32(t, 8), be32(t, 12))
                    } else {
                        let flags = u32::from(u16::from_be_bytes([t[6], t[7]]));
                        let csum = u32::from(u16::from_be_bytes([t[4], t[5]]));
                        (be32(t, 0), flags, if is64 { be32(t, 8) } else { 0 }, csum)
                    };
                    let fsblk = u64::from(lo) | if is64 { u64::from(hi) << 32 } else { 0 };
                    dpos = j.advance(dpos);
                    steps += 1;
                    let Some(phys) = read(dpos, &mut data)? else { break 'scan };
                    let ok = !check || {
                        let c = tag_csum(seed, seq, &data);
                        if csum3 { c == csum } else { c & 0xFFFF == csum }
                    };
                    if ok {
                        cur.tags.push((fsblk, phys, flags & TAG_ESCAPE != 0));
                    } else {
                        bad_tags += 1;
                    }
                    off += tag_size;
                    if flags & TAG_SAME_UUID == 0 {
                        off += 16;
                    }
                    if flags & TAG_LAST != 0 {
                        break;
                    }
                }
                pos = j.advance(dpos);
            }
            BT_COMMIT => {
                if check && commit_csum(seed, &buf) != be32(&buf, 0x10) {
                    out.warnings.push(format!("commit block checksum mismatch in transaction {seq}; not replayed"));
                    break;
                }
                let done = std::mem::replace(&mut cur, Txn { seq: seq.wrapping_add(1), tags: Vec::new(), revokes: Vec::new() });
                txns.push(done);
                seq = seq.wrapping_add(1);
                pos = j.advance(pos);
            }
            BT_REVOKE => {
                if check && block_tail_csum(seed, &buf) != be32(&buf, bs as usize - 4) {
                    out.warnings.push(format!("revoke block checksum mismatch in transaction {seq}; stopping"));
                    break;
                }
                let count = (be32(&buf, 12) as usize).min(bs as usize);
                let rsz = if is64 { 8 } else { 4 };
                let mut off = 16;
                while off + rsz <= count {
                    let b = if is64 {
                        u64::from_be_bytes(buf[off..off + 8].try_into().unwrap())
                    } else {
                        u64::from(be32(&buf, off))
                    };
                    cur.revokes.push(b);
                    off += rsz;
                }
                pos = j.advance(pos);
            }
            _ => break,
        }
    }
    if bad_tags > 0 {
        out.warnings.push(format!("{bad_tags} journal blocks failed their checksum and were skipped"));
    }

    // Revoke table: block -> newest transaction that revoked it.
    let mut revoked: HashMap<u64, u32> = HashMap::new();
    for t in &txns {
        for &b in &t.revokes {
            revoked.entry(b).and_modify(|s| if tid_geq(t.seq, *s) { *s = t.seq }).or_insert(t.seq);
        }
    }
    let mut outside = 0;
    for t in &txns {
        for &(blk, phys, escaped) in &t.tags {
            if blk >= fs.sb.blocks_count {
                outside += 1;
                continue;
            }
            if revoked.get(&blk).is_some_and(|&rs| tid_geq(rs, t.seq)) {
                continue;
            }
            out.overlay.insert(blk, Remap { phys, escaped });
        }
    }
    if outside > 0 {
        out.warnings.push(format!("{outside} journal tags pointed outside the filesystem and were ignored"));
    }
    out.transactions = txns.len() as u32;
    out.next_seq = seq;
    Ok(out)
}

// ------------------------------------------------------------- writer

/// Builds the on-disk log for one transaction.
pub(crate) struct JournalWriter {
    pub info: JournalInfo,
    pub next_seq: u32,
}

impl JournalWriter {
    /// Check that we can write this journal the way Linux expects.
    pub fn new(info: JournalInfo, next_seq: u32) -> Result<JournalWriter> {
        let unsupported = |what: &str| Err(Error::Unsupported(format!("journal feature {what} (cannot write safely)")));
        if info.btype != BT_SB_V2 && info.btype != BT_SB_V1 {
            return unsupported("unknown superblock version");
        }
        if info.errno != 0 {
            return Err(Error::Unsupported(format!("journal is marked aborted (errno {}); run e2fsck", info.errno)));
        }
        if info.compat & COMPAT_CHECKSUM != 0 && !info.csum_v2v3() {
            return unsupported("v1 commit checksums");
        }
        if info.incompat & INCOMPAT_ASYNC_COMMIT != 0 {
            return unsupported("async_commit");
        }
        if info.incompat & INCOMPAT_FAST_COMMIT != 0 {
            return unsupported("fast_commit");
        }
        let known = INCOMPAT_REVOKE | INCOMPAT_64BIT | INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3;
        if info.incompat & !known != 0 {
            return unsupported(&format!("{:#x}", info.incompat & !known));
        }
        if info.csum_v2v3() && info.raw[0x50] != 4 {
            return unsupported("checksum type other than crc32c");
        }
        // Every log block must be mapped.
        for l in 0..info.maxlen {
            if info.phys(l).is_none() {
                return corrupt(format!("journal block {l} is not mapped"));
            }
        }
        Ok(JournalWriter { info, next_seq })
    }

    fn tags_per_desc(&self) -> usize {
        // Every descriptor's first tag is followed by the 16-byte UUID.
        (self.info.desc_limit() - 12 - 16) / self.info.tag_size()
    }

    /// Log blocks needed to journal `n` blocks.
    pub fn blocks_needed(&self, n: usize) -> u64 {
        (n + n.div_ceil(self.tags_per_desc()) + 1) as u64
    }

    /// Largest transaction (in blocks) that fits in the log.
    pub fn capacity(&self) -> usize {
        let room = (self.info.maxlen - self.info.first) as usize;
        let per = self.tags_per_desc();
        // n + ceil(n/per) + 1 <= room
        (room.saturating_sub(1) * per) / (per + 1)
    }

    /// Serialize a transaction into (physical block, contents) writes, in
    /// log order. The last entry is the commit block.
    pub fn build(&self, seq: u32, blocks: &[(u64, &[u8])]) -> Result<Vec<(u64, Vec<u8>)>> {
        let j = &self.info;
        let bs = j.bs as usize;
        if self.blocks_needed(blocks.len()) > j.maxlen - j.first {
            return Err(Error::Unsupported(format!(
                "transaction of {} blocks does not fit in the journal (max {})",
                blocks.len(),
                self.capacity()
            )));
        }
        let seed = j.seed();
        let mut out = Vec::new();
        let mut pos = j.first;
        let mut push = |pos: &mut u64, data: Vec<u8>| -> Result<()> {
            let p = j.phys(*pos).ok_or_else(|| Error::Corrupt("journal block not mapped".into()))?;
            out.push((p, data));
            *pos += 1;
            Ok(())
        };
        for chunk in blocks.chunks(self.tags_per_desc()) {
            let mut desc = vec![0u8; bs];
            desc[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
            desc[4..8].copy_from_slice(&BT_DESCRIPTOR.to_be_bytes());
            desc[8..12].copy_from_slice(&seq.to_be_bytes());
            let mut off = 12;
            let mut copies = Vec::with_capacity(chunk.len());
            for (i, &(blk, data)) in chunk.iter().enumerate() {
                if !j.is64() && blk > u64::from(u32::MAX) {
                    return Err(Error::Unsupported("block number needs a 64-bit journal".into()));
                }
                let mut copy = data.to_vec();
                let mut flags = 0u32;
                if be32(&copy, 0) == JBD2_MAGIC {
                    copy[..4].fill(0);
                    flags |= TAG_ESCAPE;
                }
                if i > 0 {
                    flags |= TAG_SAME_UUID;
                }
                if i == chunk.len() - 1 {
                    flags |= TAG_LAST;
                }
                let csum = tag_csum(seed, seq, &copy);
                let t = &mut desc[off..off + j.tag_size()];
                t[0..4].copy_from_slice(&(blk as u32).to_be_bytes());
                if j.csum_v3() {
                    t[4..8].copy_from_slice(&flags.to_be_bytes());
                    t[8..12].copy_from_slice(&((blk >> 32) as u32).to_be_bytes());
                    t[12..16].copy_from_slice(&csum.to_be_bytes());
                } else {
                    if j.csum_v2v3() {
                        t[4..6].copy_from_slice(&(csum as u16).to_be_bytes());
                    }
                    t[6..8].copy_from_slice(&(flags as u16).to_be_bytes());
                    if j.is64() {
                        t[8..12].copy_from_slice(&((blk >> 32) as u32).to_be_bytes());
                    }
                }
                off += j.tag_size();
                if i == 0 {
                    desc[off..off + 16].copy_from_slice(&j.uuid);
                    off += 16;
                }
                copies.push(copy);
            }
            if j.csum_v2v3() {
                let c = block_tail_csum(seed, &desc);
                desc[bs - 4..].copy_from_slice(&c.to_be_bytes());
            }
            push(&mut pos, desc)?;
            for c in copies {
                push(&mut pos, c)?;
            }
        }
        let mut commit = vec![0u8; bs];
        commit[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        commit[4..8].copy_from_slice(&BT_COMMIT.to_be_bytes());
        commit[8..12].copy_from_slice(&seq.to_be_bytes());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        commit[0x30..0x38].copy_from_slice(&now.as_secs().to_be_bytes());
        commit[0x38..0x3C].copy_from_slice(&now.subsec_nanos().to_be_bytes());
        if j.csum_v2v3() {
            let c = commit_csum(seed, &commit);
            commit[0x10..0x14].copy_from_slice(&c.to_be_bytes());
        }
        push(&mut pos, commit)?;
        Ok(out)
    }

    /// Journal superblock contents with new `s_sequence` / `s_start`.
    pub fn superblock(&self, seq: u32, start: u64) -> Vec<u8> {
        let mut raw = self.info.raw.clone();
        raw[0x18..0x1C].copy_from_slice(&seq.to_be_bytes());
        raw[0x1C..0x20].copy_from_slice(&(start as u32).to_be_bytes());
        if self.info.csum_v2v3() {
            let c = jsb_csum(&raw);
            raw[0xFC..0x100].copy_from_slice(&c.to_be_bytes());
        }
        raw
    }

    pub fn superblock_phys(&self) -> u64 {
        self.info.phys(0).expect("journal superblock mapped")
    }
}
