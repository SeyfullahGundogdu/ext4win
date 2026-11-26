//! htree (dir_index) directories: placement checking and insertion.
//!
//! Layout (Documentation/filesystems/ext4/directory.rst):
//! * logical block 0 is the root: "." (12 bytes), ".." (rec_len to the end
//!   of the block), `dx_root_info` at 0x18, then the `dx_countlimit` and
//!   `{hash, block}` entries at 0x20 (entry 0's hash slot holds the
//!   count/limit);
//! * interior nodes start with an empty dirent spanning the block, then
//!   count/limit at 8;
//! * with metadata_csum the last 8 bytes of the entry area are a `dx_tail`;
//! * index entries point at *logical* directory blocks; a set low bit in an
//!   entry's hash marks a hash collision continued from the previous block.

use crate::error::Result;
use crate::hash::dirhash;
use crate::superblock::*;
use crate::util::*;
use crate::Ext4;

/// Hash parameters for a filesystem: (seed, unsigned-adjust).
pub(crate) fn hash_params(fs: &Ext4) -> Result<([u32; 4], u8)> {
    let mut raw = [0u8; 1024];
    fs.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
    let seed = [le32(&raw, 0xEC), le32(&raw, 0xF0), le32(&raw, 0xF4), le32(&raw, 0xF8)];
    let unsigned = if le32(&raw, 0x160) & 0x2 != 0 { 3 } else { 0 };
    Ok((seed, unsigned))
}

/// Parsed root info of an indexed directory block 0.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DxRoot {
    pub hash_version: u8,
    pub levels: u8,
}

pub(crate) fn parse_root(b: &[u8]) -> Option<DxRoot> {
    if b.len() < 0x28 || le32(b, 0x18) != 0 || b[0x1D] != 8 {
        return None;
    }
    Some(DxRoot { hash_version: b[0x1C], levels: b[0x1E] })
}

/// (count, limit, entries) of a dx node with its count/limit at `co`.
pub(crate) fn dx_entries(b: &[u8], co: usize) -> Option<(usize, usize, Vec<(u32, u32)>)> {
    let limit = usize::from(le16(b, co));
    let count = usize::from(le16(b, co + 2));
    if count == 0 || count > limit || co + limit * 8 > b.len() {
        return None;
    }
    let mut v = Vec::with_capacity(count);
    for i in 0..count {
        let o = co + i * 8;
        let hash = if i == 0 { 0 } else { le32(b, o) };
        v.push((hash, le32(b, o + 4)));
    }
    Some((count, limit, v))
}

impl Ext4 {
    /// Check that every entry of indexed directory `dir` sits in the leaf
    /// its name hash selects. Returns problem descriptions.
    pub(crate) fn check_htree(&self, dir: &crate::Inode) -> Result<Vec<String>> {
        let mut problems = Vec::new();
        let crate::FileMap::Extents(exts) = self.file_map(dir)? else { return Ok(problems) };
        let bs = self.block_size;
        let nblocks = dir.size.div_ceil(bs);
        let phys = |l: u64| -> Option<u64> {
            let i = exts.partition_point(|e| e.logical <= l).checked_sub(1)?;
            let e = &exts[i];
            (l < e.logical + e.len && l < nblocks).then(|| e.physical + (l - e.logical))
        };
        let Some(p0) = phys(0) else { return Ok(problems) };
        let root = self.block(p0)?;
        let Some(info) = parse_root(&root) else {
            problems.push(format!("directory {}: bad htree root", dir.ino));
            return Ok(problems);
        };
        let (seed, unsigned) = hash_params(self)?;
        if info.hash_version > 5 {
            problems.push(format!("directory {}: unsupported htree hash version {}", dir.ino, info.hash_version));
            return Ok(problems);
        }
        let ver = if info.hash_version <= 2 { info.hash_version + unsigned } else { info.hash_version };
        // Walk index levels, collecting (leaf lblk, lo, hi, hi_continued).
        let mut ranges: Vec<(u32, u32, u64, bool)> = Vec::new();
        let mut stack = vec![(root.to_vec(), 0x20usize, 0u32, u64::from(u32::MAX) + 1, false, info.levels)];
        while let Some((b, co, lo, hi, hi_cont, level)) = stack.pop() {
            let Some((_, _, ents)) = dx_entries(&b, co) else {
                problems.push(format!("directory {}: bad htree node", dir.ino));
                continue;
            };
            for (i, &(h, blk)) in ents.iter().enumerate() {
                let elo = if i == 0 { lo } else { h & !1 };
                let (ehi, econt) = match ents.get(i + 1) {
                    Some(&(nh, _)) => (u64::from(nh & !1), nh & 1 == 1),
                    None => (hi, hi_cont),
                };
                if level == 0 {
                    ranges.push((blk, elo, ehi, econt));
                } else {
                    match phys(u64::from(blk)) {
                        Some(p) => stack.push((self.block(p)?.to_vec(), 8, elo, ehi, econt, level - 1)),
                        None => problems.push(format!("directory {}: htree points at missing block {blk}", dir.ino)),
                    }
                }
            }
        }
        let ftype = self.sb.has_incompat(INCOMPAT_FILETYPE);
        for (blk, lo, hi, cont) in ranges {
            let Some(p) = phys(u64::from(blk)) else {
                problems.push(format!("directory {}: htree leaf {blk} missing", dir.ino));
                continue;
            };
            let mut ents = Vec::new();
            crate::dir::parse_block(&self.block(p)?, ftype, bs, &mut ents);
            for e in ents {
                let (h, _) = dirhash(&e.name, ver, &seed);
                let ok = u64::from(h) >= u64::from(lo) && (u64::from(h) < hi || (cont && u64::from(h) == hi));
                if !ok {
                    problems.push(format!(
                        "directory {}: '{}' (hash {h:#010x}) is in leaf {blk} covering [{lo:#010x}, {hi:#x})",
                        dir.ino,
                        e.name_lossy()
                    ));
                    if problems.len() > 20 {
                        return Ok(problems);
                    }
                }
            }
        }
        Ok(problems)
    }
}
