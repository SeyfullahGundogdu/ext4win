//! In-memory JBD2 journal replay.
//!
//! When a filesystem was not cleanly unmounted, the newest metadata may
//! live only in the journal. Linux replays it on mount; we do the same,
//! but instead of writing blocks back we build a remap table consulted
//! on every read. The device is never modified.

use std::collections::HashMap;

use crate::error::{corrupt, Result};
use crate::util::be32;
use crate::{Ext4, FileMap, Remap};

pub const JBD2_MAGIC: u32 = 0xC03B_3998;

const BT_DESCRIPTOR: u32 = 1;
const BT_COMMIT: u32 = 2;
const BT_REVOKE: u32 = 5;

const INCOMPAT_64BIT: u32 = 0x2;
const INCOMPAT_CSUM_V2: u32 = 0x8;
const INCOMPAT_CSUM_V3: u32 = 0x10;
const INCOMPAT_FAST_COMMIT: u32 = 0x20;

const TAG_ESCAPE: u32 = 0x1;
const TAG_SAME_UUID: u32 = 0x2;
const TAG_LAST: u32 = 0x8;

struct Txn {
    seq: u32,
    tags: Vec<(u64, u64, bool)>, // (fs block, physical journal block, escaped)
    revokes: Vec<u64>,
}

/// `a >= b` for wrapping transaction IDs.
fn tid_geq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

pub(crate) fn replay(fs: &Ext4) -> Result<(HashMap<u64, Remap>, u32, Vec<String>)> {
    let mut warnings = Vec::new();
    let jinode = fs.read_inode(fs.sb.journal_inum)?;
    let exts = match fs.file_map(&jinode)? {
        FileMap::Extents(e) => e,
        FileMap::Inline(_) => return corrupt("journal inode has inline data"),
    };
    let bs = fs.block_size;
    let jphys = |l: u64| -> Option<u64> {
        let i = exts.partition_point(|e| e.logical <= l).checked_sub(1)?;
        let e = &exts[i];
        (l < e.logical + e.len).then(|| e.physical + (l - e.logical))
    };
    let mut buf = vec![0u8; bs as usize];
    let read_jblock = |l: u64, buf: &mut Vec<u8>| -> Result<bool> {
        match jphys(l) {
            Some(p) => {
                fs.read_bytes(p * bs, buf)?;
                Ok(true)
            }
            None => Ok(false),
        }
    };

    if !read_jblock(0, &mut buf)? || be32(&buf, 0) != JBD2_MAGIC {
        warnings.push("journal superblock missing or invalid; not replayed".into());
        return Ok((HashMap::new(), 0, warnings));
    }
    let btype = be32(&buf, 4);
    if btype != 3 && btype != 4 {
        warnings.push(format!("unknown journal superblock type {btype}; not replayed"));
        return Ok((HashMap::new(), 0, warnings));
    }
    let j_bs = u64::from(be32(&buf, 0x0C));
    if j_bs != bs {
        warnings.push(format!("journal block size {j_bs} differs from filesystem; not replayed"));
        return Ok((HashMap::new(), 0, warnings));
    }
    let maxlen = u64::from(be32(&buf, 0x10));
    let first = u64::from(be32(&buf, 0x14));
    let mut seq = be32(&buf, 0x18);
    let start = u64::from(be32(&buf, 0x1C));
    let incompat = if btype == 4 { be32(&buf, 0x28) } else { 0 };
    if start == 0 {
        return Ok((HashMap::new(), 0, warnings)); // journal is clean
    }
    if first == 0 || first >= maxlen || start >= maxlen {
        return corrupt("journal superblock has invalid log bounds");
    }
    if incompat & INCOMPAT_FAST_COMMIT != 0 {
        warnings.push("fast-commit journal area is not replayed".into());
    }
    let is64 = incompat & INCOMPAT_64BIT != 0;
    let csum3 = incompat & INCOMPAT_CSUM_V3 != 0;
    let has_tail = csum3 || incompat & INCOMPAT_CSUM_V2 != 0;
    let tag_size = if csum3 { 16 } else if is64 { 12 } else { 8 };
    let desc_limit = bs as usize - if has_tail { 4 } else { 0 };
    let advance = |p: u64| if p + 1 >= maxlen { first } else { p + 1 };

    // Scan: collect committed transactions in log order.
    let mut txns: Vec<Txn> = Vec::new();
    let mut cur = Txn { seq, tags: Vec::new(), revokes: Vec::new() };
    let mut pos = start;
    let mut steps = 0u64;
    'scan: while steps <= maxlen {
        steps += 1;
        if !read_jblock(pos, &mut buf)? || be32(&buf, 0) != JBD2_MAGIC || be32(&buf, 8) != seq {
            break;
        }
        match be32(&buf, 4) {
            BT_DESCRIPTOR => {
                let mut off = 12;
                let mut dpos = pos;
                loop {
                    if off + tag_size > desc_limit {
                        break;
                    }
                    let t = &buf[off..off + tag_size];
                    let (lo, flags, hi) = if csum3 {
                        (be32(t, 0), be32(t, 4), be32(t, 8))
                    } else {
                        let flags = u32::from(u16::from_be_bytes([t[6], t[7]]));
                        (be32(t, 0), flags, if is64 { be32(t, 8) } else { 0 })
                    };
                    let fsblk = u64::from(lo) | if is64 { u64::from(hi) << 32 } else { 0 };
                    dpos = advance(dpos);
                    steps += 1;
                    let Some(phys) = jphys(dpos) else { break 'scan };
                    cur.tags.push((fsblk, phys, flags & TAG_ESCAPE != 0));
                    off += tag_size;
                    if flags & TAG_SAME_UUID == 0 {
                        off += 16;
                    }
                    if flags & TAG_LAST != 0 {
                        break;
                    }
                }
                pos = advance(dpos);
            }
            BT_COMMIT => {
                let done = std::mem::replace(&mut cur, Txn { seq: seq.wrapping_add(1), tags: Vec::new(), revokes: Vec::new() });
                txns.push(done);
                seq = seq.wrapping_add(1);
                pos = advance(pos);
            }
            BT_REVOKE => {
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
                pos = advance(pos);
            }
            _ => break,
        }
    }

    // Revoke table: block -> newest transaction that revoked it.
    let mut revoked: HashMap<u64, u32> = HashMap::new();
    for t in &txns {
        for &b in &t.revokes {
            revoked.entry(b).and_modify(|s| if tid_geq(t.seq, *s) { *s = t.seq }).or_insert(t.seq);
        }
    }

    let mut overlay = HashMap::new();
    let mut bad = 0;
    for t in &txns {
        for &(blk, phys, escaped) in &t.tags {
            if blk >= fs.sb.blocks_count {
                bad += 1;
                continue;
            }
            if let Some(&rs) = revoked.get(&blk) {
                if tid_geq(rs, t.seq) {
                    continue;
                }
            }
            overlay.insert(blk, Remap { phys, escaped });
        }
    }
    if bad > 0 {
        warnings.push(format!("{bad} journal tags pointed outside the filesystem and were ignored"));
    }
    Ok((overlay, txns.len() as u32, warnings))
}
