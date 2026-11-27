//! File data writes on extent-mapped files: write, truncate, fallocate.
//!
//! The extent tree is handled as "load all leaf extents, edit the flat
//! list, rebuild a valid tree". Any well-formed tree is valid ext4; the
//! rebuild reuses the file's existing node blocks, allocates more when the
//! tree grows and frees surplus ones when it shrinks, and stamps every
//! node's checksum tail. Kernel rules followed:
//!
//! * initialized extents hold at most 32768 blocks, unwritten 32767;
//! * up to 4 extents live in the inode (`i_block`), more need leaf blocks,
//!   more than 4 leaves need index blocks (depth grows as needed);
//! * writes into holes or unwritten extents zero the rest of the block;
//!   writes into unwritten extents convert exactly the written range;
//! * truncate zeroes the tail of the new last block and frees everything
//!   beyond it (preallocated blocks included);
//! * `i_blocks` counts data blocks, tree blocks and the xattr block;
//! * mtime/ctime (with nanoseconds) are updated.
//!
//! Data blocks are staged for ordered write-back; tree blocks, the inode,
//! bitmaps and counters go through the journal.

use crate::error::{corrupt, Error, Result};
use crate::inode::{Inode, FL_ENCRYPT, FL_EXTENTS, FL_INLINE_DATA};
use crate::superblock::*;
use crate::util::*;
use crate::verify;
use crate::write::Transaction;

const MAX_INIT_LEN: u64 = 32768;
const MAX_UNINIT_LEN: u64 = 32767;
const EXT_MAGIC: u16 = 0xF30A;

/// One extent (leaf entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext {
    pub l: u64,
    pub p: u64,
    pub len: u64,
    pub uninit: bool,
}

impl Ext {
    fn end(&self) -> u64 {
        self.l + self.len
    }
    fn max_len(uninit: bool) -> u64 {
        if uninit {
            MAX_UNINIT_LEN
        } else {
            MAX_INIT_LEN
        }
    }
}

/// Sort, merge contiguous neighbours, and split overlong extents.
fn normalize(mut v: Vec<Ext>) -> Vec<Ext> {
    v.sort_by_key(|e| e.l);
    let mut out: Vec<Ext> = Vec::with_capacity(v.len());
    for e in v.into_iter().filter(|e| e.len > 0) {
        if let Some(last) = out.last_mut() {
            if last.end() == e.l && last.p + last.len == e.p && last.uninit == e.uninit && last.len + e.len <= Ext::max_len(e.uninit) {
                last.len += e.len;
                continue;
            }
        }
        out.push(e);
    }
    // Split anything longer than the on-disk limit (new allocations can be).
    let mut res = Vec::with_capacity(out.len());
    for mut e in out {
        let m = Ext::max_len(e.uninit);
        while e.len > m {
            res.push(Ext { len: m, ..e });
            e = Ext { l: e.l + m, p: e.p + m, len: e.len - m, uninit: e.uninit };
        }
        res.push(e);
    }
    res
}

fn find(exts: &[Ext], lb: u64) -> Option<Ext> {
    let i = exts.partition_point(|e| e.l <= lb).checked_sub(1)?;
    let e = exts[i];
    (lb < e.end()).then_some(e)
}

fn now() -> (i64, u32) {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

/// Store a timestamp (seconds field + optional `_extra` field).
pub(crate) fn put_time(raw: &mut [u8], base: usize, extra: usize, secs: i64, nsec: u32) {
    // Fields past the classic 128 bytes (i_crtime, the *_extra words) exist
    // only when i_extra_isize covers them.
    let isize = (128 + if raw.len() > 128 { usize::from(le16(raw, 0x80)) } else { 0 }).min(raw.len());
    if base + 4 > isize {
        return;
    }
    raw[base..base + 4].copy_from_slice(&(secs as u32).to_le_bytes());
    if extra + 4 <= isize {
        let epoch = ((secs - i64::from(secs as i32)) >> 32) as u32 & 3;
        raw[extra..extra + 4].copy_from_slice(&(epoch | (nsec << 2)).to_le_bytes());
    }
}

impl<'a> Transaction<'a> {
    /// An inode as this transaction sees it.
    pub fn inode(&mut self, ino: u32) -> Result<Inode> {
        let (blk, off) = self.fs.inode_location(ino)?;
        let isz = usize::from(self.fs.sb.inode_size);
        let bs = self.fs.block_size;
        let huge = self.fs.sb.has_ro_compat(RO_COMPAT_HUGE_FILE);
        let raw = self.block(blk)?[off..off + isz].to_vec();
        Ok(Inode::parse(ino, raw, bs, huge))
    }

    /// Validate that `ino` is a regular file we can write, converting an
    /// empty block-mapped file to extents (as ext4 does for new files).
    fn writable_file(&mut self, ino: u32) -> Result<Inode> {
        let inode = self.inode(ino)?;
        if !inode.is_regular() {
            return Err(Error::Unsupported(format!("inode {ino} is not a regular file")));
        }
        if inode.has_flag(FL_ENCRYPT) {
            return Err(Error::Encrypted);
        }
        if inode.has_flag(FL_INLINE_DATA) {
            return self.convert_inline_file(ino);
        }
        if !inode.has_flag(FL_EXTENTS) {
            let mapped = (0..15).any(|i| le32(&inode.i_block, i * 4) != 0);
            if mapped || inode.size > 0 || !self.fs.sb.has_incompat(INCOMPAT_EXTENTS) {
                // Block-mapped file: written through the indirect map.
                return Ok(inode);
            }
            // An empty file on an extent-capable filesystem: use extents,
            // as ext4 does for new files.
            self.update_inode(ino, |raw| {
                let flags = le32(raw, 0x20) | FL_EXTENTS;
                raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
                raw[0x28..0x64].fill(0);
                raw[0x28..0x2A].copy_from_slice(&EXT_MAGIC.to_le_bytes());
                raw[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes());
            })?;
            return self.inode(ino);
        }
        Ok(inode)
    }

    /// Drop an inode's inline data (ext4_destroy_inline_data_nolock): remove
    /// the system.data xattr, clear i_block and the flag, start an empty
    /// extent tree (or block map). Returns the inline bytes it held.
    pub(crate) fn destroy_inline_data(&mut self, ino: u32) -> Result<Vec<u8>> {
        let inode = self.inode(ino)?;
        let mut data = inode.i_block.to_vec();
        if let Some(x) = inode.inline_xattr(7, b"data") {
            data.extend_from_slice(x);
        }
        let extents = self.fs.sb.has_incompat(INCOMPAT_EXTENTS);
        self.update_inode(ino, |raw| {
            crate::inode::ibody_remove_xattr(raw, 7, b"data");
            raw[0x28..0x64].fill(0);
            let mut f = le32(raw, 0x20) & !FL_INLINE_DATA;
            if extents {
                f |= FL_EXTENTS;
                raw[0x28..0x2A].copy_from_slice(&EXT_MAGIC.to_le_bytes());
                raw[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes());
            }
            raw[0x20..0x24].copy_from_slice(&f.to_le_bytes());
        })?;
        Ok(data)
    }

    /// ext4_convert_inline_data for a regular file: move its bytes to a block.
    fn convert_inline_file(&mut self, ino: u32) -> Result<Inode> {
        let size = self.inode(ino)?.size as usize;
        let mut data = self.destroy_inline_data(ino)?;
        data.truncate(size);
        if !data.is_empty() {
            self.write_file(ino, 0, &data)?;
        }
        self.inode(ino)
    }

    /// All leaf extents plus the tree's node blocks, from this transaction's view.
    pub fn file_extents(&mut self, ino: u32) -> Result<(Vec<Ext>, Vec<u64>)> {
        let inode = self.inode(ino)?;
        let mut exts = Vec::new();
        let mut nodes = Vec::new();
        if inode.has_flag(FL_EXTENTS) {
            self.walk_nodes(&inode.i_block, None, &mut exts, &mut nodes)?;
        } else if !self.fs.is_fast_symlink(&inode) && !inode.has_flag(FL_INLINE_DATA) {
            let per = self.fs.block_size / 4;
            for i in 0..15usize {
                let p = u64::from(le32(&inode.i_block, i * 4));
                let (level, start) = match i {
                    0..=11 => (0, i as u64),
                    12 => (1, 12),
                    13 => (2, 12 + per),
                    _ => (3, 12 + per + per * per),
                };
                self.walk_indirect_txn(p, level, start, &mut exts, &mut nodes)?;
            }
            exts = normalize(exts);
        }
        exts.sort_by_key(|e: &Ext| e.l);
        for w in exts.windows(2) {
            if w[0].end() > w[1].l {
                return corrupt(format!("inode {ino}: overlapping extents"));
            }
        }
        Ok((exts, nodes))
    }

    fn walk_indirect_txn(&mut self, p: u64, level: u32, start: u64, exts: &mut Vec<Ext>, nodes: &mut Vec<u64>) -> Result<()> {
        if p == 0 {
            return Ok(());
        }
        if p >= self.fs.sb.blocks_count {
            return corrupt(format!("block pointer {p} beyond end of filesystem"));
        }
        if level == 0 {
            match exts.last_mut() {
                Some(e) if e.l + e.len == start && e.p + e.len == p && e.len < MAX_INIT_LEN => e.len += 1,
                _ => exts.push(Ext { l: start, p, len: 1, uninit: false }),
            }
            return Ok(());
        }
        if nodes.contains(&p) {
            return corrupt(format!("indirect block {p} referenced twice"));
        }
        nodes.push(p);
        let per = self.fs.block_size / 4;
        let span = per.pow(level - 1);
        let b = self.block(p)?.to_vec();
        for i in 0..per {
            let c = u64::from(le32(&b, (i * 4) as usize));
            self.walk_indirect_txn(c, level - 1, start + i * span, exts, nodes)?;
        }
        Ok(())
    }

    /// Files of 2 GiB or more need RO_COMPAT_LARGE_FILE; the kernel sets it
    /// on first use (ext4_update_inode_size -> ext4_set_feature_large_file).
    fn ensure_large_file(&mut self, size: u64) -> Result<()> {
        const RO_COMPAT_LARGE_FILE: u32 = 0x2;
        if size <= 0x7FFF_FFFF {
            return Ok(());
        }
        let fs = self.fs;
        let bs = fs.block_size;
        let off = (SUPERBLOCK_OFFSET % bs) as usize;
        let csum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let b = self.block_mut(SUPERBLOCK_OFFSET / bs)?;
        let raw = &mut b[off..off + 1024];
        let ro = le32(raw, 0x64);
        if ro & RO_COMPAT_LARGE_FILE == 0 {
            raw[0x64..0x68].copy_from_slice(&(ro | RO_COMPAT_LARGE_FILE).to_le_bytes());
            if csum {
                verify::stamp_superblock(raw);
            }
        }
        Ok(())
    }

    /// Rebuild a block-mapped (ext2/ext3-style) file's indirect tree.
    fn store_indirect(&mut self, ino: u32, exts: Vec<Ext>, mut old_nodes: Vec<u64>, size: u64) -> Result<()> {
        let fs = self.fs;
        let bs = fs.block_size;
        let per = bs / 4;
        let (s1, s2) = (12 + per, 12 + per + per * per);
        let max = s2 + per * per * per;
        if exts.iter().any(|e| e.uninit) {
            return Err(Error::Unsupported("block-mapped files cannot hold unwritten extents".into()));
        }
        if exts.iter().any(|e| e.end() > max) || size.div_ceil(bs) > max {
            return Err(Error::Unsupported("file too large for a block-mapped (ext3-style) file".into()));
        }
        // Which indirect blocks exist: keys are (level, index-within-level).
        use std::collections::BTreeMap;
        let mut need: BTreeMap<(u8, u64), Vec<u32>> = BTreeMap::new();
        let mut direct = [0u32; 12];
        let entry = |need: &mut BTreeMap<(u8, u64), Vec<u32>>, k: (u8, u64)| {
            need.entry(k).or_insert_with(|| vec![0u32; per as usize]);
        };
        let mut leaves: Vec<(u64, u64)> = Vec::new(); // (lblk, pblk)
        for e in &exts {
            for i in 0..e.len {
                leaves.push((e.l + i, e.p + i));
            }
        }
        for &(l, _) in &leaves {
            if l < 12 {
                continue;
            } else if l < s1 {
                entry(&mut need, (1, 0));
            } else if l < s2 {
                let x = l - s1;
                entry(&mut need, (2, 0));
                entry(&mut need, (21, x / per));
            } else {
                let x = l - s2;
                entry(&mut need, (3, 0));
                entry(&mut need, (31, x / (per * per)));
                entry(&mut need, (32, x / per));
            }
        }
        // Blocks for the indirect nodes: reuse, then allocate, then free extras.
        let n = need.len();
        old_nodes.sort_unstable();
        let mut pool: Vec<u64> = Vec::with_capacity(n);
        while pool.len() < n && !old_nodes.is_empty() {
            pool.push(old_nodes.remove(0));
        }
        if pool.len() < n {
            let goal = leaves.first().map(|x| x.1).unwrap_or_else(|| self.inode_goal(ino));
            for (s, l) in self.alloc_blocks(goal, (n - pool.len()) as u64)? {
                pool.extend(s..s + l);
            }
        }
        for b in old_nodes {
            self.free_blocks(b, 1)?;
        }
        let blk_of: BTreeMap<(u8, u64), u64> = need.keys().copied().zip(pool.iter().copied()).collect();
        // Fill pointers.
        for &(l, p) in &leaves {
            let p32 = u32::try_from(p).map_err(|_| Error::Unsupported("block number needs extents (64bit)".into()))?;
            if l < 12 {
                direct[l as usize] = p32;
            } else if l < s1 {
                need.get_mut(&(1, 0)).unwrap()[(l - 12) as usize] = p32;
            } else if l < s2 {
                let x = l - s1;
                need.get_mut(&(21, x / per)).unwrap()[(x % per) as usize] = p32;
            } else {
                let x = l - s2;
                need.get_mut(&(32, x / per)).unwrap()[(x % per) as usize] = p32;
            }
        }
        let keys: Vec<(u8, u64)> = need.keys().copied().collect();
        for k in keys {
            let child = blk_of[&k] as u32;
            match k.0 {
                21 => need.get_mut(&(2, 0)).unwrap()[k.1 as usize] = child,
                31 => need.get_mut(&(3, 0)).unwrap()[k.1 as usize] = child,
                32 => {
                    let parent = (31u8, k.1 / per);
                    need.get_mut(&parent).unwrap()[(k.1 % per) as usize] = child;
                }
                _ => {}
            }
        }
        for (k, ptrs) in &need {
            let blk = blk_of[k];
            let b = self.block_mut(blk)?;
            for (i, p) in ptrs.iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&p.to_le_bytes());
            }
        }
        let mut iblock = [0u8; 60];
        for (i, p) in direct.iter().enumerate() {
            iblock[i * 4..i * 4 + 4].copy_from_slice(&p.to_le_bytes());
        }
        for (slot, key) in [(12usize, (1u8, 0u64)), (13, (2, 0)), (14, (3, 0))] {
            if let Some(&b) = blk_of.get(&key) {
                iblock[slot * 4..slot * 4 + 4].copy_from_slice(&(b as u32).to_le_bytes());
            }
        }
        self.ensure_large_file(size)?;
        let inode = self.inode(ino)?;
        let acl = u64::from(inode.file_acl != 0);
        let blocks_512 = (leaves.len() as u64 + n as u64 + acl) * (bs / 512);
        let (secs, nsec) = now();
        self.update_inode(ino, |raw| {
            raw[0x28..0x64].copy_from_slice(&iblock);
            raw[0x04..0x08].copy_from_slice(&(size as u32).to_le_bytes());
            raw[0x6C..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
            raw[0x1C..0x20].copy_from_slice(&(blocks_512 as u32).to_le_bytes());
            raw[0x74..0x76].copy_from_slice(&((blocks_512 >> 32) as u16).to_le_bytes());
            put_time(raw, 0x10, 0x88, secs, nsec);
            put_time(raw, 0x0C, 0x84, secs, nsec);
        })
    }

    fn walk_nodes(&mut self, node: &[u8], expect: Option<u16>, exts: &mut Vec<Ext>, nodes: &mut Vec<u64>) -> Result<()> {
        if node.len() < 12 || le16(node, 0) != EXT_MAGIC {
            return corrupt("bad extent header");
        }
        let n = usize::from(le16(node, 2));
        let depth = le16(node, 6);
        if depth > 5 || expect.is_some_and(|d| d != depth) || 12 + n * 12 > node.len() {
            return corrupt("bad extent node");
        }
        for i in 0..n {
            let e = &node[12 + i * 12..24 + i * 12];
            if depth == 0 {
                let raw_len = le16(e, 4);
                let (len, uninit) = if raw_len > 32768 { (raw_len - 32768, true) } else { (raw_len, false) };
                let p = u64::from(le32(e, 8)) | (u64::from(le16(e, 6)) << 32);
                exts.push(Ext { l: u64::from(le32(e, 0)), p, len: u64::from(len), uninit });
            } else {
                let leaf = u64::from(le32(e, 4)) | (u64::from(le16(e, 8)) << 32);
                if nodes.contains(&leaf) {
                    return corrupt("extent node referenced twice");
                }
                nodes.push(leaf);
                let child = self.block(leaf)?.to_vec();
                self.walk_nodes(&child, Some(depth - 1), exts, nodes)?;
            }
        }
        Ok(())
    }

    pub(crate) fn inode_goal(&self, ino: u32) -> u64 {
        let g = u64::from(ino - 1) / u64::from(self.fs.sb.inodes_per_group);
        self.fs.group_first_block(g)
    }

    /// Rebuild the extent tree for `exts` and update the inode (size,
    /// i_blocks, times). `old_nodes` are reused or freed.
    pub(crate) fn store_extents(&mut self, ino: u32, exts: Vec<Ext>, mut old_nodes: Vec<u64>, size: u64) -> Result<()> {
        let exts = normalize(exts);
        if !self.inode(ino)?.has_flag(FL_EXTENTS) {
            return self.store_indirect(ino, exts, old_nodes, size);
        }
        let fs = self.fs;
        let bs = fs.block_size as usize;
        let per = (bs - 12) / 12;
        let inode = self.inode(ino)?;
        let gen = le32(&inode.raw, 0x64);
        let iseed = fs.csum_seed().map(|s| verify::inode_seed(s, ino, gen));
        let goal = exts.first().map(|e| e.p).unwrap_or_else(|| self.inode_goal(ino));

        // How many tree blocks are needed?
        let mut level_counts = Vec::new();
        let mut count = exts.len();
        while count > 4 {
            count = count.div_ceil(per);
            level_counts.push(count);
        }
        let needed: usize = level_counts.iter().sum();
        old_nodes.sort_unstable();
        let mut pool: Vec<u64> = Vec::with_capacity(needed);
        while pool.len() < needed && !old_nodes.is_empty() {
            pool.push(old_nodes.remove(0));
        }
        if pool.len() < needed {
            for (s, l) in self.alloc_blocks(goal, (needed - pool.len()) as u64)? {
                pool.extend(s..s + l);
            }
        }
        for b in old_nodes {
            self.free_blocks(b, 1)?;
        }
        let mut pool = pool.into_iter();

        // Leaves, then index levels, bottom-up. `cur` = (first logical, entry bytes).
        let leaf_entry = |e: &Ext| {
            let mut x = [0u8; 12];
            x[0..4].copy_from_slice(&(e.l as u32).to_le_bytes());
            let raw_len = e.len as u16 + if e.uninit { 32768 } else { 0 };
            x[4..6].copy_from_slice(&raw_len.to_le_bytes());
            x[6..8].copy_from_slice(&((e.p >> 32) as u16).to_le_bytes());
            x[8..12].copy_from_slice(&(e.p as u32).to_le_bytes());
            x
        };
        let mut cur: Vec<(u64, [u8; 12])> = exts.iter().map(|e| (e.l, leaf_entry(e))).collect();
        let mut depth = 0u16;
        while cur.len() > 4 {
            let mut next = Vec::new();
            for chunk in cur.chunks(per) {
                let blk = pool.next().expect("node count computed above");
                let b = self.block_mut(blk)?;
                b.fill(0);
                b[0..2].copy_from_slice(&EXT_MAGIC.to_le_bytes());
                b[2..4].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
                b[4..6].copy_from_slice(&(per as u16).to_le_bytes());
                b[6..8].copy_from_slice(&depth.to_le_bytes());
                for (i, (_, e)) in chunk.iter().enumerate() {
                    b[12 + i * 12..24 + i * 12].copy_from_slice(e);
                }
                if let Some(s) = iseed {
                    verify::stamp_extent_block(s, b);
                }
                let mut idx = [0u8; 12];
                idx[0..4].copy_from_slice(&(chunk[0].0 as u32).to_le_bytes());
                idx[4..8].copy_from_slice(&(blk as u32).to_le_bytes());
                idx[8..10].copy_from_slice(&((blk >> 32) as u16).to_le_bytes());
                next.push((chunk[0].0, idx));
            }
            cur = next;
            depth += 1;
        }
        let mut root = [0u8; 60];
        root[0..2].copy_from_slice(&EXT_MAGIC.to_le_bytes());
        root[2..4].copy_from_slice(&(cur.len() as u16).to_le_bytes());
        root[4..6].copy_from_slice(&4u16.to_le_bytes());
        root[6..8].copy_from_slice(&depth.to_le_bytes());
        for (i, (_, e)) in cur.iter().enumerate() {
            root[12 + i * 12..24 + i * 12].copy_from_slice(e);
        }

        self.ensure_large_file(size)?;
        let data_blocks: u64 = exts.iter().map(|e| e.len).sum();
        let acl = u64::from(inode.file_acl != 0);
        let blocks_512 = (data_blocks + needed as u64 + acl) * (fs.block_size / 512);
        let (secs, nsec) = now();
        self.update_inode(ino, |raw| {
            raw[0x28..0x64].copy_from_slice(&root);
            let flags = le32(raw, 0x20) | FL_EXTENTS;
            raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
            raw[0x04..0x08].copy_from_slice(&(size as u32).to_le_bytes());
            raw[0x6C..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
            raw[0x1C..0x20].copy_from_slice(&(blocks_512 as u32).to_le_bytes());
            raw[0x74..0x76].copy_from_slice(&((blocks_512 >> 32) as u16).to_le_bytes());
            put_time(raw, 0x10, 0x88, secs, nsec); // mtime
            put_time(raw, 0x0C, 0x84, secs, nsec); // ctime
        })
    }

    /// Allocate physical blocks for the logical runs in `lbs` (sorted),
    /// returning new extents.
    fn allocate_logical(&mut self, ino: u32, exts: &[Ext], lbs: &[u64], uninit: bool) -> Result<Vec<Ext>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < lbs.len() {
            let mut j = i + 1;
            while j < lbs.len() && lbs[j] == lbs[j - 1] + 1 {
                j += 1;
            }
            let (l0, n) = (lbs[i], (j - i) as u64);
            // Goal: right after the extent before this run, for contiguity.
            let idx = exts.partition_point(|e| e.l <= l0);
            let goal = match idx.checked_sub(1).map(|k| exts[k]) {
                Some(prev) => prev.p + (l0 - prev.l),
                None => exts.first().map(|e| e.p.saturating_sub(e.l - l0.min(e.l))).unwrap_or_else(|| self.inode_goal(ino)),
            };
            let mut l = l0;
            for (s, len) in self.alloc_blocks(goal, n)? {
                out.push(Ext { l, p: s, len, uninit });
                l += len;
            }
            i = j;
        }
        Ok(out)
    }

    /// Write `data` at `offset` into regular file `ino`.
    pub fn write_file(&mut self, ino: u32, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let inode = self.writable_file(ino)?;
        let bs = self.fs.block_size;
        let end = offset.checked_add(data.len() as u64).ok_or(Error::NoSpace)?;
        if end.div_ceil(bs) > 1 << 32 {
            return Err(Error::Unsupported("file would exceed the ext4 extent size limit".into()));
        }
        let (mut exts, nodes) = self.file_extents(ino)?;
        let old_size = inode.size;
        let first = offset / bs;
        let last = (end - 1) / bs;

        // Bytes between the old EOF and the write must read as zeros.
        if offset > old_size && old_size % bs != 0 && old_size / bs < first {
            let lb = old_size / bs;
            if let Some(e) = find(&exts, lb).filter(|e| !e.uninit) {
                let p = e.p + (lb - e.l);
                let mut b = self.data_block(p)?;
                b[(old_size % bs) as usize..].fill(0);
                self.put_data(p, b)?;
            }
        }

        let mut contents = Vec::with_capacity((last - first + 1) as usize);
        let mut holes = Vec::new();
        let mut convert = Vec::new();
        for lb in first..=last {
            let bstart = lb * bs;
            let from = (offset.max(bstart) - bstart) as usize;
            let to = (end.min(bstart + bs) - bstart) as usize;
            let mapped = find(&exts, lb);
            let mut b = match mapped {
                Some(e) if !e.uninit && !(from == 0 && to == bs as usize) => {
                    let mut b = self.data_block(e.p + (lb - e.l))?;
                    if bstart >= old_size {
                        b.fill(0);
                    } else if bstart + bs > old_size {
                        b[(old_size - bstart) as usize..].fill(0);
                    }
                    b
                }
                _ => vec![0u8; bs as usize],
            };
            let src = (bstart + from as u64 - offset) as usize;
            b[from..to].copy_from_slice(&data[src..src + (to - from)]);
            match mapped {
                None => holes.push(lb),
                Some(e) if e.uninit => convert.push(lb),
                _ => {}
            }
            contents.push((lb, b));
        }

        // Unwritten -> initialized for exactly the written blocks.
        if !convert.is_empty() {
            let mut out = Vec::with_capacity(exts.len() + 2);
            for e in exts {
                if !e.uninit || convert.iter().all(|&lb| lb < e.l || lb >= e.end()) {
                    out.push(e);
                    continue;
                }
                let a = (*convert.iter().filter(|&&lb| lb >= e.l).min().unwrap()).max(e.l);
                let b = (*convert.iter().filter(|&&lb| lb < e.end()).max().unwrap() + 1).min(e.end());
                if a > e.l {
                    out.push(Ext { len: a - e.l, ..e });
                }
                out.push(Ext { l: a, p: e.p + (a - e.l), len: b - a, uninit: false });
                if b < e.end() {
                    out.push(Ext { l: b, p: e.p + (b - e.l), len: e.end() - b, uninit: true });
                }
            }
            exts = out;
        }
        let new = self.allocate_logical(ino, &exts, &holes, false)?;
        exts.extend(new);
        let exts = normalize(exts);
        for (lb, b) in contents {
            let e = find(&exts, lb).expect("just mapped");
            self.put_data(e.p + (lb - e.l), b)?;
        }
        self.store_extents(ino, exts, nodes, old_size.max(end))
    }

    /// Set a regular file's size, freeing blocks beyond a smaller size.
    pub fn truncate(&mut self, ino: u32, new_size: u64) -> Result<()> {
        let inode = self.writable_file(ino)?;
        let bs = self.fs.block_size;
        if new_size.div_ceil(bs) > 1 << 32 {
            return Err(Error::Unsupported("file would exceed the ext4 extent size limit".into()));
        }
        let (exts, nodes) = self.file_extents(ino)?;
        let old_size = inode.size;
        let keep = new_size.div_ceil(bs);
        let mut out = Vec::with_capacity(exts.len());
        // Like ext4_truncate: a shrink *or same-size* truncate also drops
        // blocks preallocated beyond EOF; growing keeps them.
        if new_size <= old_size {
            for e in exts {
                if e.l >= keep {
                    self.free_blocks(e.p, e.len)?;
                } else if e.end() > keep {
                    let n = keep - e.l;
                    self.free_blocks(e.p + n, e.len - n)?;
                    out.push(Ext { len: n, ..e });
                } else {
                    out.push(e);
                }
            }
        } else {
            out = exts;
        }
        // Zero the tail of the last block so later growth reads zeros.
        let edge = new_size.min(old_size);
        if edge % bs != 0 {
            let lb = edge / bs;
            if let Some(e) = find(&out, lb).filter(|e| !e.uninit) {
                let p = e.p + (lb - e.l);
                let mut b = self.data_block(p)?;
                b[(edge % bs) as usize..].fill(0);
                self.put_data(p, b)?;
            }
        }
        self.store_extents(ino, out, nodes, new_size)
    }

    /// Preallocate `[offset, offset+len)` as unwritten extents (reads as
    /// zeros). With `keep_size`, i_size is not extended (FALLOC_FL_KEEP_SIZE).
    pub fn fallocate(&mut self, ino: u32, offset: u64, len: u64, keep_size: bool) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let inode = self.writable_file(ino)?;
        if !inode.has_flag(FL_EXTENTS) {
            return Err(Error::Unsupported("fallocate needs an extent-mapped file (EOPNOTSUPP)".into()));
        }
        let bs = self.fs.block_size;
        let end = offset.checked_add(len).ok_or(Error::NoSpace)?;
        if end.div_ceil(bs) > 1 << 32 {
            return Err(Error::Unsupported("file would exceed the ext4 extent size limit".into()));
        }
        let (mut exts, nodes) = self.file_extents(ino)?;
        let holes: Vec<u64> = (offset / bs..end.div_ceil(bs)).filter(|&lb| find(&exts, lb).is_none()).collect();
        let new = self.allocate_logical(ino, &exts, &holes, true)?;
        exts.extend(new);
        let size = if keep_size { inode.size } else { inode.size.max(end) };
        self.store_extents(ino, exts, nodes, size)
    }
}
