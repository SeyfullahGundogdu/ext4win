//! Block group descriptors, lazy-initialised bitmaps, and the block/inode
//! allocators. Everything here runs inside a `Transaction`, so bitmaps,
//! descriptors and superblock counters change atomically.

use crate::error::{corrupt, Error, Result};
use crate::superblock::*;
use crate::util::*;
use crate::verify::{self, CsumKind};
use crate::write::Transaction;
use crate::Ext4;

pub const BG_INODE_UNINIT: u16 = 0x1;
pub const BG_BLOCK_UNINIT: u16 = 0x2;

/// One block group descriptor, with lo/hi halves joined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDesc {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks: u32,
    pub free_inodes: u32,
    pub used_dirs: u32,
    pub flags: u16,
    pub itable_unused: u32,
}

impl GroupDesc {
    pub fn parse(d: &[u8]) -> GroupDesc {
        let wide = d.len() >= 64;
        let h32 = |o: usize| if wide { u64::from(le32(d, o)) << 32 } else { 0 };
        let h16 = |o: usize| if wide { u32::from(le16(d, o)) << 16 } else { 0 };
        GroupDesc {
            block_bitmap: u64::from(le32(d, 0x00)) | h32(0x20),
            inode_bitmap: u64::from(le32(d, 0x04)) | h32(0x24),
            inode_table: u64::from(le32(d, 0x08)) | h32(0x28),
            free_blocks: u32::from(le16(d, 0x0C)) | h16(0x2C),
            free_inodes: u32::from(le16(d, 0x0E)) | h16(0x2E),
            used_dirs: u32::from(le16(d, 0x10)) | h16(0x30),
            flags: le16(d, 0x12),
            itable_unused: u32::from(le16(d, 0x1C)) | h16(0x32),
        }
    }

    /// Store the counters and flags (locations never change).
    fn store(&self, d: &mut [u8]) {
        let wide = d.len() >= 64;
        let mut put16 = |lo: usize, hi: usize, v: u32| {
            d[lo..lo + 2].copy_from_slice(&(v as u16).to_le_bytes());
            if wide {
                d[hi..hi + 2].copy_from_slice(&((v >> 16) as u16).to_le_bytes());
            }
        };
        put16(0x0C, 0x2C, self.free_blocks);
        put16(0x0E, 0x2E, self.free_inodes);
        put16(0x10, 0x30, self.used_dirs);
        put16(0x1C, 0x32, self.itable_unused);
        d[0x12..0x14].copy_from_slice(&self.flags.to_le_bytes());
    }
}

fn bit(b: &[u8], i: u64) -> bool {
    b[(i / 8) as usize] & (1 << (i % 8)) != 0
}
fn set_bit(b: &mut [u8], i: u64, v: bool) {
    let m = 1 << (i % 8);
    if v {
        b[(i / 8) as usize] |= m;
    } else {
        b[(i / 8) as usize] &= !m;
    }
}

// ------------------------------------------------------------ geometry

impl Ext4 {
    pub fn group_first_block(&self, g: u64) -> u64 {
        u64::from(self.sb.first_data_block) + g * u64::from(self.sb.blocks_per_group)
    }

    /// Blocks in group `g` (the last group may be short).
    pub fn group_block_count(&self, g: u64) -> u64 {
        let start = self.group_first_block(g);
        u64::from(self.sb.blocks_per_group).min(self.sb.blocks_count - start)
    }

    pub fn group_of_block(&self, b: u64) -> u64 {
        b.saturating_sub(u64::from(self.sb.first_data_block)) / u64::from(self.sb.blocks_per_group)
    }

    pub fn inode_table_blocks(&self) -> u64 {
        (u64::from(self.sb.inodes_per_group) * u64::from(self.sb.inode_size)).div_ceil(self.block_size)
    }

    fn reserved_gdt_blocks(&self) -> Result<u64> {
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        Ok(u64::from(le16(&raw, 0xCE)))
    }

    /// Number of blocks at the start of group `g` holding the superblock
    /// backup, group descriptors and reserved GDT blocks
    /// (`ext4_num_base_meta_blocks`).
    pub fn group_base_meta_blocks(&self, g: u64) -> Result<u64> {
        let sb = &self.sb;
        let dpb = self.block_size / sb.desc_size();
        let has_super = u64::from(sb.group_has_super(g));
        let meta_bg = sb.has_incompat(INCOMPAT_META_BG);
        if !meta_bg || g < u64::from(sb.first_meta_bg) * dpb {
            if has_super == 0 {
                return Ok(0);
            }
            let gdb = if meta_bg { u64::from(sb.first_meta_bg) } else { sb.group_count().div_ceil(dpb) };
            Ok(1 + gdb + self.reserved_gdt_blocks()?)
        } else {
            let first = g / dpb * dpb;
            let gdt = u64::from(g == first || g == first + 1 || g == first + dpb - 1);
            Ok(has_super + gdt)
        }
    }

    /// Every metadata block (any group's bitmaps/inode table) located inside
    /// group `g`, plus `g`'s base metadata. Returned as (start, len) runs.
    pub fn group_metadata_runs(&self, g: u64) -> Result<Vec<(u64, u64)>> {
        let start = self.group_first_block(g);
        let end = start + self.group_block_count(g);
        let mut runs = vec![(start, self.group_base_meta_blocks(g)?)];
        let itb = self.inode_table_blocks();
        for (h, &(bb, ib)) in self.bitmap_locs.iter().enumerate() {
            for (s, l) in [(bb, 1), (ib, 1), (self.inode_tables[h], itb)] {
                let (a, b) = (s.max(start), (s + l).min(end));
                if a < b {
                    runs.push((a, b - a));
                }
            }
        }
        Ok(runs)
    }

    /// The block bitmap the kernel would build for a BLOCK_UNINIT group.
    pub fn init_block_bitmap(&self, g: u64) -> Result<Vec<u8>> {
        let bs = self.block_size;
        let mut bm = vec![0u8; bs as usize];
        let start = self.group_first_block(g);
        for (s, l) in self.group_metadata_runs(g)? {
            for b in s..s + l {
                set_bit(&mut bm, b - start, true);
            }
        }
        for i in self.group_block_count(g)..bs * 8 {
            set_bit(&mut bm, i, true);
        }
        Ok(bm)
    }

    /// The inode bitmap of an INODE_UNINIT group: empty plus end padding.
    pub fn init_inode_bitmap(&self) -> Vec<u8> {
        let bs = self.block_size;
        let mut bm = vec![0u8; bs as usize];
        for i in u64::from(self.sb.inodes_per_group)..bs * 8 {
            set_bit(&mut bm, i, true);
        }
        bm
    }

    /// Committed group descriptor.
    pub fn group_desc(&self, g: u64) -> Result<GroupDesc> {
        Ok(GroupDesc::parse(&self.group_desc_raw(g)?))
    }

    /// Effective block bitmap (computed for uninitialised groups).
    pub fn block_bitmap(&self, g: u64) -> Result<Vec<u8>> {
        let d = self.group_desc(g)?;
        if d.flags & BG_BLOCK_UNINIT != 0 {
            self.init_block_bitmap(g)
        } else {
            Ok(self.block(d.block_bitmap)?.to_vec())
        }
    }

    /// Effective inode bitmap (empty for uninitialised groups).
    pub fn inode_bitmap(&self, g: u64) -> Result<Vec<u8>> {
        let d = self.group_desc(g)?;
        if d.flags & BG_INODE_UNINIT != 0 {
            Ok(self.init_inode_bitmap())
        } else {
            Ok(self.block(d.inode_bitmap)?.to_vec())
        }
    }

    /// Debug aid: groups whose descriptor free-block count disagrees with
    /// the bitmap (as currently visible, pending changes included).
    pub fn debug_accounting(&self) -> Vec<String> {
        let mut out = Vec::new();
        for g in 0..self.sb.group_count() {
            let (Ok(d), Ok(bm)) = (self.group_desc(g), self.block_bitmap(g)) else { continue };
            let n = self.group_block_count(g);
            let free = (0..n).filter(|&i| bm[(i / 8) as usize] & (1 << (i % 8)) == 0).count() as u32;
            if free != d.free_blocks {
                out.push(format!("group {g}: desc {} bitmap {free} flags {:#x}", d.free_blocks, d.flags));
            }
        }
        out
    }

    /// Free block and inode counts as recorded in the superblock.
    pub fn free_counts(&self) -> Result<(u64, u32)> {
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        let hi = if self.sb.has_incompat(INCOMPAT_64BIT) { u64::from(le32(&raw, 0x158)) << 32 } else { 0 };
        Ok((u64::from(le32(&raw, 0x0C)) | hi, le32(&raw, 0x10)))
    }
}

// ---------------------------------------------------------- allocators

impl<'a> Transaction<'a> {
    fn uses_uninit(&self) -> bool {
        self.fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) || self.fs.sb.has_ro_compat(verify::RO_COMPAT_GDT_CSUM)
    }

    /// Group descriptor as this transaction sees it.
    pub fn desc(&mut self, g: u64) -> Result<GroupDesc> {
        if g >= self.fs.sb.group_count() {
            return corrupt(format!("group {g} out of range"));
        }
        let (blk, off) = self.fs.group_desc_location(g);
        let dsz = self.fs.sb.desc_size() as usize;
        let b = self.block(blk)?;
        Ok(GroupDesc::parse(&b[off..off + dsz]))
    }

    /// Store a descriptor and restamp its bitmap and descriptor checksums.
    fn put_desc(&mut self, g: u64, d: &GroupDesc) -> Result<()> {
        let fs = self.fs;
        let (kind, _) = fs.csum()?;
        let mut bb_csum = None;
        let mut ib_csum = None;
        if let CsumKind::Metadata(seed) = kind {
            if d.flags & BG_BLOCK_UNINIT == 0 {
                let n = (fs.sb.blocks_per_group / 8) as usize;
                bb_csum = Some(verify::compute_bitmap(seed, &self.block(d.block_bitmap)?[..n]));
            }
            if d.flags & BG_INODE_UNINIT == 0 {
                let n = (fs.sb.inodes_per_group / 8) as usize;
                ib_csum = Some(verify::compute_bitmap(seed, &self.block(d.inode_bitmap)?[..n]));
            }
        }
        let (blk, off) = fs.group_desc_location(g);
        let dsz = fs.sb.desc_size() as usize;
        let uuid = fs.sb.uuid;
        let b = self.block_mut(blk)?;
        let raw = &mut b[off..off + dsz];
        d.store(raw);
        let wide = dsz >= 64;
        if let Some(c) = bb_csum {
            raw[0x18..0x1A].copy_from_slice(&(c as u16).to_le_bytes());
            if wide {
                raw[0x38..0x3A].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
            }
        }
        if let Some(c) = ib_csum {
            raw[0x1A..0x1C].copy_from_slice(&(c as u16).to_le_bytes());
            if wide {
                raw[0x3A..0x3C].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
            }
        }
        verify::stamp_group_desc(kind, &uuid, g as u32, raw);
        Ok(())
    }

    /// Adjust superblock free counters (journaled with everything else).
    fn sb_adjust(&mut self, dblocks: i64, dinodes: i64) -> Result<()> {
        let fs = self.fs;
        let bs = fs.block_size;
        let blk = SUPERBLOCK_OFFSET / bs;
        let off = (SUPERBLOCK_OFFSET % bs) as usize;
        let is64 = fs.sb.has_incompat(INCOMPAT_64BIT);
        let csum = fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM);
        let b = self.block_mut(blk)?;
        let raw = &mut b[off..off + 1024];
        let hi = if is64 { u64::from(le32(raw, 0x158)) << 32 } else { 0 };
        let fb = ((u64::from(le32(raw, 0x0C)) | hi) as i64 + dblocks).max(0) as u64;
        raw[0x0C..0x10].copy_from_slice(&(fb as u32).to_le_bytes());
        if is64 {
            raw[0x158..0x15C].copy_from_slice(&((fb >> 32) as u32).to_le_bytes());
        }
        let fi = (i64::from(le32(raw, 0x10)) + dinodes).max(0) as u32;
        raw[0x10..0x14].copy_from_slice(&fi.to_le_bytes());
        if csum {
            verify::stamp_superblock(raw);
        }
        Ok(())
    }

    fn sb_free_and_reserved(&mut self) -> Result<(u64, u64, u32)> {
        let fs = self.fs;
        let bs = fs.block_size;
        let off = (SUPERBLOCK_OFFSET % bs) as usize;
        let is64 = fs.sb.has_incompat(INCOMPAT_64BIT);
        let b = self.block(SUPERBLOCK_OFFSET / bs)?;
        let raw = &b[off..off + 1024];
        let hi = |o: usize| if is64 { u64::from(le32(raw, o)) << 32 } else { 0 };
        Ok((u64::from(le32(raw, 0x0C)) | hi(0x158), u64::from(le32(raw, 0x08)) | hi(0x154), le32(raw, 0x10)))
    }

    fn want_extra_isize(&mut self) -> Result<u16> {
        let bs = self.fs.block_size;
        let off = (SUPERBLOCK_OFFSET % bs) as usize;
        let b = self.block(SUPERBLOCK_OFFSET / bs)?;
        let want = le16(&b[off..off + 1024], 0x15C);
        Ok(if want == 0 { 32 } else { want })
    }

    /// Find a free run of at least `want` blocks in group `g` (bitmap bits),
    /// preferring the first one at or after `from`.
    fn find_run(bm: &[u8], nbits: u64, from: u64, want: u64) -> Option<u64> {
        let scan = |lo: u64, hi: u64| {
            let mut run_start = None;
            for b in lo..hi {
                if bit(bm, b) {
                    run_start = None;
                } else {
                    let s = *run_start.get_or_insert(b);
                    if b + 1 - s >= want {
                        return Some(s);
                    }
                }
            }
            None
        };
        scan(from, nbits).or_else(|| scan(0, nbits))
    }

    /// Initialise a BLOCK_UNINIT group's bitmap (in this transaction).
    fn ensure_block_bitmap(&mut self, g: u64) -> Result<GroupDesc> {
        let mut d = self.desc(g)?;
        if d.flags & BG_BLOCK_UNINIT != 0 {
            let bm = self.fs.init_block_bitmap(g)?;
            self.block_mut(d.block_bitmap)?.copy_from_slice(&bm);
            d.flags &= !BG_BLOCK_UNINIT;
            self.put_desc(g, &d)?;
        }
        Ok(d)
    }

    fn ensure_inode_bitmap(&mut self, g: u64) -> Result<GroupDesc> {
        let mut d = self.desc(g)?;
        if d.flags & BG_INODE_UNINIT != 0 {
            let bm = self.fs.init_inode_bitmap();
            self.block_mut(d.inode_bitmap)?.copy_from_slice(&bm);
            d.flags &= !BG_INODE_UNINIT;
            self.put_desc(g, &d)?;
        }
        Ok(d)
    }

    /// Allocate `count` blocks, as contiguous as possible, starting the
    /// search at `goal`. Returns (start, len) runs. Respects the
    /// root-reserved blocks (`s_r_blocks_count`).
    pub fn alloc_blocks(&mut self, goal: u64, count: u64) -> Result<Vec<(u64, u64)>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let (free, reserved, _) = self.sb_free_and_reserved()?;
        if free < count.saturating_add(reserved) {
            return Err(Error::NoSpace);
        }
        let fs = self.fs;
        let ngroups = fs.sb.group_count();
        let goal = goal.clamp(u64::from(fs.sb.first_data_block), fs.sb.blocks_count - 1);
        let g0 = fs.group_of_block(goal);

        // Pass 1: one contiguous run, nearest the goal (good for media files).
        if count <= u64::from(fs.sb.blocks_per_group) {
            for i in 0..ngroups {
                let g = (g0 + i) % ngroups;
                if u64::from(self.desc(g)?.free_blocks) < count {
                    continue;
                }
                let first = fs.group_first_block(g);
                let nbits = fs.group_block_count(g);
                let from = if i == 0 { goal - first } else { 0 };
                // Probe the effective bitmap before initialising anything.
                let probe = {
                    let d = self.desc(g)?;
                    if d.flags & BG_BLOCK_UNINIT != 0 {
                        fs.init_block_bitmap(g)?
                    } else {
                        self.block(d.block_bitmap)?.to_vec()
                    }
                };
                if let Some(s) = Self::find_run(&probe, nbits, from, count) {
                    let mut d = self.ensure_block_bitmap(g)?;
                    let bm = self.block_mut(d.block_bitmap)?;
                    for b in s..s + count {
                        set_bit(bm, b, true);
                    }
                    d.free_blocks -= count as u32;
                    self.put_desc(g, &d)?;
                    self.sb_adjust(-(count as i64), 0)?;
                    return Ok(vec![(first + s, count)]);
                }
            }
        }

        // Pass 2: first fit from the goal, possibly in several runs.
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut remaining = count;
        for i in 0..ngroups {
            if remaining == 0 {
                break;
            }
            let g = (g0 + i) % ngroups;
            if self.desc(g)?.free_blocks == 0 {
                continue;
            }
            let mut d = self.ensure_block_bitmap(g)?;
            let first = fs.group_first_block(g);
            let nbits = fs.group_block_count(g);
            let from = if i == 0 { goal - first } else { 0 };
            let bm = self.block_mut(d.block_bitmap)?;
            let mut taken = 0u64;
            // First-fit from `from`, wrapping once within the group.
            for b in (from..nbits).chain(0..from) {
                if remaining == 0 {
                    break;
                }
                if !bit(bm, b) {
                    set_bit(bm, b, true);
                    let pb = first + b;
                    match out.last_mut() {
                        Some((s, l)) if *s + *l == pb => *l += 1,
                        _ => out.push((pb, 1)),
                    }
                    remaining -= 1;
                    taken += 1;
                }
            }
            if taken > 0 {
                d.free_blocks = d.free_blocks.saturating_sub(taken as u32);
                self.put_desc(g, &d)?;
            }
        }
        if remaining > 0 {
            // Counters claimed space the bitmaps did not have: refuse; the
            // caller drops the transaction so nothing is written.
            return corrupt("free block counters disagree with the block bitmaps");
        }
        self.sb_adjust(-(count as i64), 0)?;
        Ok(out)
    }

    /// Free a run of blocks. The bitmap changes at commit; until then the
    /// blocks stay unavailable to this transaction's allocations. Freeing a
    /// free block (or one already freed here) aborts with an error.
    pub fn free_blocks(&mut self, start: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let fs = self.fs;
        if start < u64::from(fs.sb.first_data_block) || start + len > fs.sb.blocks_count {
            return corrupt(format!("free of blocks {start}+{len} outside the filesystem"));
        }
        if self.pending_frees.iter().any(|&(s, l)| start < s + l && s < start + len) {
            return corrupt(format!("double free of blocks {start}+{len} in one transaction"));
        }
        let mut b = start;
        while b < start + len {
            let g = fs.group_of_block(b);
            let first = fs.group_first_block(g);
            let end = (first + fs.group_block_count(g)).min(start + len);
            for (ms, ml) in fs.group_metadata_runs(g)? {
                if b < ms + ml && ms < end {
                    return corrupt(format!("refusing to free metadata block {}", b.max(ms)));
                }
            }
            let bm = self.fs.block_bitmap(g)?;
            let bm = match self.desc(g)? {
                d if d.flags & BG_BLOCK_UNINIT == 0 => self.block(d.block_bitmap)?.to_vec(),
                _ => bm,
            };
            if let Some(x) = (b..end).find(|&x| !bit(&bm, x - first)) {
                return corrupt(format!("double free of block {x}"));
            }
            b = end;
        }
        self.pending_frees.push((start, len));
        Ok(())
    }

    /// Release all deferred frees (called by commit).
    /// Frees that were just made durable underneath this transaction (a
    /// group written while it was open): apply them to the copies of
    /// bitmap, descriptor and superblock blocks it already holds. Blocks it
    /// does not hold are read fresh and already include them.
    pub(crate) fn rebase_frees(&mut self, frees: &[(u64, u64)]) -> Result<()> {
        let fs = self.fs;
        let bs = fs.block_size;
        let sb_blk = SUPERBLOCK_OFFSET / bs;
        // Decide on the copies held *now*: every block a transaction reads
        // becomes part of it, and copies read from here on are fresh.
        let held = self.held_blocks();
        let mut total = 0i64;
        for &(start, len) in frees {
            let mut b = start;
            while b < start + len {
                let g = fs.group_of_block(b);
                let first = fs.group_first_block(g);
                let end = (first + fs.group_block_count(g)).min(start + len);
                let (dblk, _) = fs.group_desc_location(g);
                let bm_blk = fs.group_desc(g)?.block_bitmap;
                let (has_bm, has_d) = (held.contains(&bm_blk), held.contains(&dblk));
                if has_bm {
                    let d = self.desc(g)?;
                    if d.block_bitmap != bm_blk {
                        return corrupt("rebase: block bitmap moved");
                    }
                    let bm = self.block_mut(d.block_bitmap)?;
                    for x in b..end {
                        if !bit(bm, x - first) {
                            return corrupt(format!("rebase: block {x} already free"));
                        }
                        set_bit(bm, x - first, false);
                    }
                }
                if has_d {
                    let mut d = self.desc(g)?;
                    d.free_blocks += (end - b) as u32;
                    self.put_desc(g, &d)?;
                }
                b = end;
            }
            total += len as i64;
        }
        if held.contains(&sb_blk) {
            self.sb_adjust(total, 0)?;
        }
        Ok(())
    }

    pub(crate) fn apply_pending_frees(&mut self) -> Result<()> {
        let frees = std::mem::take(&mut self.pending_frees);
        for (s, l) in frees {
            self.free_blocks_now(s, l)?;
        }
        Ok(())
    }

    fn free_blocks_now(&mut self, start: u64, len: u64) -> Result<()> {
        let fs = self.fs;
        if start < u64::from(fs.sb.first_data_block) || start + len > fs.sb.blocks_count {
            return corrupt(format!("free of blocks {start}+{len} outside the filesystem"));
        }
        let mut b = start;
        while b < start + len {
            let g = fs.group_of_block(b);
            let first = fs.group_first_block(g);
            let end = (first + fs.group_block_count(g)).min(start + len);
            for (ms, ml) in fs.group_metadata_runs(g)? {
                if b < ms + ml && ms < end {
                    return corrupt(format!("refusing to free metadata block {}", b.max(ms)));
                }
            }
            let mut d = self.ensure_block_bitmap(g)?;
            let bm = self.block_mut(d.block_bitmap)?;
            for x in b..end {
                if !bit(bm, x - first) {
                    return corrupt(format!("double free of block {x}"));
                }
                set_bit(bm, x - first, false);
            }
            d.free_blocks += (end - b) as u32;
            self.put_desc(g, &d)?;
            b = end;
        }
        self.sb_adjust(len as i64, 0)
    }

    /// Allocate an inode. Directories go to the group with the most free
    /// inodes (spreading the tree); files stay near their parent.
    pub fn alloc_inode(&mut self, parent: u32, is_dir: bool) -> Result<u32> {
        let fs = self.fs;
        let ngroups = fs.sb.group_count();
        let ipg = u64::from(fs.sb.inodes_per_group);
        let (_, _, free_inodes) = self.sb_free_and_reserved()?;
        if free_inodes == 0 {
            return Err(Error::NoSpace);
        }
        let pg = u64::from(parent.saturating_sub(1)) / ipg;
        let mut order: Vec<u64> = (0..ngroups).map(|i| (pg + i) % ngroups).collect();
        if is_dir {
            let mut scored = Vec::with_capacity(order.len());
            for &g in &order {
                let d = self.desc(g)?;
                scored.push((std::cmp::Reverse(d.free_inodes), g));
            }
            scored.sort();
            order = scored.into_iter().map(|(_, g)| g).collect();
        }
        for g in order {
            if self.desc(g)?.free_inodes == 0 {
                continue;
            }
            let mut d = self.ensure_inode_bitmap(g)?;
            let skip = if g == 0 { u64::from(fs.sb.first_ino) - 1 } else { 0 }; // reserved inodes
            let bm = self.block_mut(d.inode_bitmap)?;
            let Some(i) = (skip..ipg).find(|&i| !bit(bm, i)) else { continue };
            set_bit(bm, i, true);
            d.free_inodes -= 1;
            if is_dir {
                d.used_dirs += 1;
            }
            if self.uses_uninit() {
                let used_end = ipg - u64::from(d.itable_unused);
                if i >= used_end {
                    d.itable_unused = (ipg - i - 1) as u32;
                }
            }
            self.put_desc(g, &d)?;
            self.sb_adjust(0, -1)?;
            let ino = (g * ipg + i + 1) as u32;
            // Like __ext4_new_inode: never expose stale inode-table bytes
            // (uninitialised groups may hold garbage). The caller fills in
            // mode, links, etc. within this same transaction.
            let isz = usize::from(fs.sb.inode_size);
            let extra = if isz > 128 { self.want_extra_isize()?.min((isz - 128) as u16) } else { 0 };
            self.update_inode(ino, |raw| {
                raw.fill(0);
                if isz > 128 {
                    raw[0x80..0x82].copy_from_slice(&extra.to_le_bytes());
                }
            })?;
            return Ok(ino);
        }
        corrupt("free inode counters disagree with the inode bitmaps")
    }

    /// Release an inode number (the caller has already freed its blocks).
    pub fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<()> {
        let fs = self.fs;
        if ino < fs.sb.first_ino || ino > fs.sb.inodes_count {
            return corrupt(format!("refusing to free reserved or invalid inode {ino}"));
        }
        let ipg = u64::from(fs.sb.inodes_per_group);
        let g = u64::from(ino - 1) / ipg;
        let i = u64::from(ino - 1) % ipg;
        let mut d = self.ensure_inode_bitmap(g)?;
        let bm = self.block_mut(d.inode_bitmap)?;
        if !bit(bm, i) {
            return corrupt(format!("double free of inode {ino}"));
        }
        set_bit(bm, i, false);
        d.free_inodes += 1;
        if is_dir {
            d.used_dirs = d.used_dirs.saturating_sub(1);
        }
        self.put_desc(g, &d)?;
        self.sb_adjust(0, 1)
    }
}
