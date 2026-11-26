//! Metadata checksum computation and verification (metadata_csum, gdt_csum).
//!
//! The `compute_*` functions are what the write path will use to stamp
//! blocks; `Ext4::verify_checksums` checks a whole filesystem with them.

use crate::checksum::{crc16, crc32c};
use crate::error::Result;
use crate::inode::{Inode, FL_EXTENTS, FL_INDEX, FL_INLINE_DATA};
use crate::superblock::*;
use crate::util::*;
use crate::{Ext4, FileMap};

pub const RO_COMPAT_GDT_CSUM: u32 = 0x10;

const BG_INODE_UNINIT: u16 = 0x1;
const BG_BLOCK_UNINIT: u16 = 0x2;

/// Which checksum scheme the filesystem uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsumKind {
    None,
    /// `uninit_bg`: crc16 over group descriptors only.
    GdtCsum,
    /// `metadata_csum`: crc32c everywhere, with this fs seed.
    Metadata(u32),
}

impl Superblock {
    pub fn csum_kind(&self, raw_uuid: &[u8; 16], seed_field: u32) -> CsumKind {
        if self.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            let seed = if self.has_incompat(INCOMPAT_CSUM_SEED) { seed_field } else { crc32c(!0, raw_uuid) };
            CsumKind::Metadata(seed)
        } else if self.has_ro_compat(RO_COMPAT_GDT_CSUM) {
            CsumKind::GdtCsum
        } else {
            CsumKind::None
        }
    }
}

/// Superblock checksum over the first 0x3FC bytes.
pub fn compute_superblock(raw: &[u8]) -> u32 {
    crc32c(!0, &raw[..0x3FC])
}

/// Group descriptor checksum (16 bits stored at 0x1E).
pub fn compute_group_desc(kind: CsumKind, uuid: &[u8; 16], group: u32, desc: &[u8]) -> u16 {
    let mut d = desc.to_vec();
    d[0x1E] = 0;
    d[0x1F] = 0;
    match kind {
        CsumKind::Metadata(seed) => {
            let c = crc32c(seed, &group.to_le_bytes());
            (crc32c(c, &d) & 0xFFFF) as u16
        }
        CsumKind::GdtCsum => {
            let mut c = crc16(!0, uuid);
            c = crc16(c, &group.to_le_bytes());
            // crc16 covers the descriptor minus the checksum field (and, for
            // 64-byte descriptors, the tail after it as well).
            c = crc16(c, &desc[..0x1E]);
            if desc.len() > 0x20 {
                c = crc16(c, &desc[0x20..]);
            }
            c
        }
        CsumKind::None => 0,
    }
}

/// Per-inode checksum seed.
pub fn inode_seed(fs_seed: u32, ino: u32, generation: u32) -> u32 {
    crc32c(crc32c(fs_seed, &ino.to_le_bytes()), &generation.to_le_bytes())
}

/// Does this on-disk inode have room for `i_checksum_hi`?
pub fn inode_has_csum_hi(raw: &[u8]) -> bool {
    raw.len() > 128 && le16(raw, 0x80) >= 4
}

/// Full 32-bit inode checksum (callers store lo/hi halves).
pub fn compute_inode(fs_seed: u32, ino: u32, raw: &[u8]) -> u32 {
    let mut r = raw.to_vec();
    r[0x7C] = 0;
    r[0x7D] = 0;
    if inode_has_csum_hi(raw) {
        r[0x82] = 0;
        r[0x83] = 0;
    }
    crc32c(inode_seed(fs_seed, ino, le32(raw, 0x64)), &r)
}

pub fn stored_inode_csum(raw: &[u8]) -> u32 {
    let lo = u32::from(le16(raw, 0x7C));
    if inode_has_csum_hi(raw) {
        lo | (u32::from(le16(raw, 0x82)) << 16)
    } else {
        lo
    }
}

/// Checksum of an extent tree block; the tail is at `12 + 12*eh_max`.
pub fn compute_extent_block(iseed: u32, block: &[u8]) -> Option<(usize, u32)> {
    let tail = 12 + 12 * usize::from(le16(block, 4));
    (tail + 4 <= block.len()).then(|| (tail, crc32c(iseed, &block[..tail])))
}

/// Directory leaf block: tail entry in the last 12 bytes.
pub fn dir_leaf_has_tail(block: &[u8]) -> bool {
    let t = block.len() - 12;
    le32(block, t) == 0 && le16(block, t + 4) == 12 && block[t + 6] == 0 && block[t + 7] == 0xDE
}

pub fn compute_dir_leaf(iseed: u32, block: &[u8]) -> u32 {
    crc32c(iseed, &block[..block.len() - 12])
}

/// htree node: returns (tail offset, checksum) given where the dx count/limit live.
pub fn compute_dx_node(iseed: u32, block: &[u8], count_offset: usize) -> Option<(usize, u32)> {
    let limit = usize::from(le16(block, count_offset));
    let count = usize::from(le16(block, count_offset + 2));
    let tail = count_offset + limit * 8;
    if count > limit || tail + 8 > block.len() {
        return None;
    }
    // Like the kernel's ext4_dx_csum: entries in use, the tail's reserved
    // word, then four zero bytes standing in for the checksum field.
    let c = crc32c(iseed, &block[..count_offset + count * 8]);
    let c = crc32c(c, &block[tail..tail + 4]);
    Some((tail, crc32c(c, &[0u8; 4])))
}

pub fn compute_bitmap(fs_seed: u32, bitmap: &[u8]) -> u32 {
    crc32c(fs_seed, bitmap)
}

/// Result of a full checksum verification pass.
#[derive(Debug, Default, Clone)]
pub struct VerifyReport {
    pub scheme: String,
    pub superblock: u32,
    pub group_descs: u32,
    pub bitmaps: u32,
    pub inodes: u32,
    pub extent_blocks: u32,
    pub dir_blocks: u32,
    pub dx_blocks: u32,
    pub failures: Vec<String>,
}

impl VerifyReport {
    pub fn checked(&self) -> u32 {
        self.superblock + self.group_descs + self.bitmaps + self.inodes + self.extent_blocks + self.dir_blocks + self.dx_blocks
    }
}

impl Ext4 {
    pub(crate) fn csum(&self) -> Result<(CsumKind, [u8; 1024])> {
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        Ok((self.sb.csum_kind(&self.sb.uuid, le32(&raw, 0x270)), raw))
    }

    /// Verify every metadata checksum we know how to compute.
    pub fn verify_checksums(&self) -> Result<VerifyReport> {
        let (kind, sbraw) = self.csum()?;
        let mut r = VerifyReport::default();
        let fail = |r: &mut VerifyReport, m: String| {
            if r.failures.len() < 200 {
                r.failures.push(m);
            }
        };
        r.scheme = match kind {
            CsumKind::None => "none".into(),
            CsumKind::GdtCsum => "gdt_csum (crc16)".into(),
            CsumKind::Metadata(_) => "metadata_csum (crc32c)".into(),
        };
        if kind == CsumKind::None {
            return Ok(r);
        }
        let bs = self.block_size as usize;
        let sb = &self.sb;

        if let CsumKind::Metadata(_) = kind {
            r.superblock += 1;
            if sbraw[0x175] != 1 {
                fail(&mut r, format!("unknown checksum type {}", sbraw[0x175]));
            }
            if compute_superblock(&sbraw) != le32(&sbraw, 0x3FC) {
                fail(&mut r, "superblock checksum mismatch".into());
            }
        }

        let ipg = sb.inodes_per_group;
        for g in 0..sb.group_count() {
            let d = self.group_desc_raw(g)?;
            r.group_descs += 1;
            let want = compute_group_desc(kind, &sb.uuid, g as u32, &d);
            if want != le16(&d, 0x1E) {
                fail(&mut r, format!("group {g}: descriptor checksum {:#06x}, expected {want:#06x}", le16(&d, 0x1E)));
            }
            let CsumKind::Metadata(seed) = kind else { continue };
            let flags = le16(&d, 0x12);
            let wide = d.len() >= 64;
            let hi32 = |off: usize| if wide { u64::from(le32(&d, off)) << 32 } else { 0 };
            let hi16 = |off: usize| if wide { u32::from(le16(&d, off)) << 16 } else { 0 };
            let mask = if wide { u32::MAX } else { 0xFFFF };

            // Block bitmap.
            if flags & BG_BLOCK_UNINIT == 0 {
                let blk = u64::from(le32(&d, 0x00)) | hi32(0x20);
                let bm = self.block(blk)?;
                let n = (sb.blocks_per_group / 8) as usize;
                r.bitmaps += 1;
                let stored = u32::from(le16(&d, 0x18)) | hi16(0x38);
                if compute_bitmap(seed, &bm[..n]) & mask != stored {
                    fail(&mut r, format!("group {g}: block bitmap checksum mismatch"));
                }
            }
            // Inode bitmap + in-use inodes.
            if flags & BG_INODE_UNINIT != 0 {
                continue;
            }
            let blk = u64::from(le32(&d, 0x04)) | hi32(0x24);
            let ibm = self.block(blk)?;
            let n = (ipg / 8) as usize;
            r.bitmaps += 1;
            let stored = u32::from(le16(&d, 0x1A)) | hi16(0x3A);
            if compute_bitmap(seed, &ibm[..n]) & mask != stored {
                fail(&mut r, format!("group {g}: inode bitmap checksum mismatch"));
            }
            for i in 0..ipg {
                if ibm[(i / 8) as usize] & (1 << (i % 8)) == 0 {
                    continue;
                }
                let ino = g as u32 * ipg + i + 1;
                if ino > sb.inodes_count {
                    break;
                }
                let inode = self.read_inode(ino)?;
                r.inodes += 1;
                let raw = &inode.raw;
                let want = compute_inode(seed, ino, raw);
                let want = if inode_has_csum_hi(raw) { want } else { want & 0xFFFF };
                if want != stored_inode_csum(raw) {
                    fail(&mut r, format!("inode {ino}: checksum mismatch"));
                    continue;
                }
                if inode.mode == 0 || inode.links_count == 0 {
                    continue;
                }
                let iseed = inode_seed(seed, ino, le32(raw, 0x64));
                if inode.has_flag(FL_EXTENTS) && !inode.has_flag(FL_INLINE_DATA) {
                    self.verify_extent_tree(&inode, iseed, &inode.i_block, &mut r, bs, 0)?;
                }
                if inode.is_dir() && !inode.has_flag(FL_INLINE_DATA) {
                    self.verify_dir_blocks(&inode, iseed, &mut r)?;
                }
            }
        }
        Ok(r)
    }

    fn verify_extent_tree(&self, inode: &Inode, iseed: u32, node: &[u8], r: &mut VerifyReport, bs: usize, level: u32) -> Result<()> {
        if level > 6 || node.len() < 12 || le16(node, 0) != 0xF30A || le16(node, 6) == 0 {
            return Ok(());
        }
        for i in 0..usize::from(le16(node, 2)) {
            let e = &node[12 + i * 12..24 + i * 12];
            let leaf = u64::from(le32(e, 4)) | (u64::from(le16(e, 8)) << 32);
            let child = self.block(leaf)?;
            r.extent_blocks += 1;
            match compute_extent_block(iseed, &child) {
                Some((t, c)) if c == le32(&child, t) => {}
                _ => r.failures.push(format!("inode {}: extent block {leaf} checksum mismatch", inode.ino)),
            }
            debug_assert_eq!(child.len(), bs);
            self.verify_extent_tree(inode, iseed, &child, r, bs, level + 1)?;
        }
        Ok(())
    }

    fn verify_dir_blocks(&self, inode: &Inode, iseed: u32, r: &mut VerifyReport) -> Result<()> {
        let bs = self.block_size;
        let FileMap::Extents(exts) = self.file_map(inode)? else { return Ok(()) };
        let nblocks = inode.size.div_ceil(bs);
        let htree = inode.has_flag(FL_INDEX);
        for e in exts.iter().filter(|e| !e.uninit && e.logical < nblocks) {
            for i in 0..e.len.min(nblocks - e.logical) {
                let lblk = e.logical + i;
                let b = self.block(e.physical + i)?;
                // htree root (logical block 0) or interior node (one empty
                // dirent spanning the block).
                let dx_offset = if htree && lblk == 0 {
                    Some(0x18 + usize::from(b[0x18 + 5]))
                } else if htree && le32(&b, 0) == 0 && usize::from(le16(&b, 4)) == b.len() {
                    Some(8)
                } else {
                    None
                };
                if let Some(co) = dx_offset {
                    r.dx_blocks += 1;
                    match compute_dx_node(iseed, &b, co) {
                        Some((t, c)) if c == le32(&b, t + 4) => {}
                        _ => r.failures.push(format!("dir inode {}: htree block {lblk} checksum mismatch", inode.ino)),
                    }
                    continue;
                }
                r.dir_blocks += 1;
                if !dir_leaf_has_tail(&b) {
                    r.failures.push(format!("dir inode {}: block {lblk} has no checksum tail", inode.ino));
                } else if compute_dir_leaf(iseed, &b) != le32(&b, b.len() - 4) {
                    r.failures.push(format!("dir inode {}: block {lblk} checksum mismatch", inode.ino));
                }
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------- stamping

/// Recompute and store a superblock's checksum.
pub fn stamp_superblock(raw: &mut [u8]) {
    let c = compute_superblock(raw);
    raw[0x3FC..0x400].copy_from_slice(&c.to_le_bytes());
}

/// Recompute and store an inode's checksum (lo and, if present, hi half).
pub fn stamp_inode(fs_seed: u32, ino: u32, raw: &mut [u8]) {
    let c = compute_inode(fs_seed, ino, raw);
    raw[0x7C..0x7E].copy_from_slice(&(c as u16).to_le_bytes());
    if inode_has_csum_hi(raw) {
        raw[0x82..0x84].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
    }
}

/// Recompute and store a directory leaf block's tail checksum.
pub fn stamp_dir_leaf(iseed: u32, block: &mut [u8]) {
    let c = compute_dir_leaf(iseed, block);
    let n = block.len();
    block[n - 4..].copy_from_slice(&c.to_le_bytes());
}

/// Recompute and store an extent tree block's tail checksum.
pub fn stamp_extent_block(iseed: u32, block: &mut [u8]) -> bool {
    match compute_extent_block(iseed, block) {
        Some((t, c)) => {
            block[t..t + 4].copy_from_slice(&c.to_le_bytes());
            true
        }
        None => false,
    }
}

/// Recompute and store a group descriptor's checksum.
pub fn stamp_group_desc(kind: CsumKind, uuid: &[u8; 16], group: u32, desc: &mut [u8]) {
    let c = compute_group_desc(kind, uuid, group, desc);
    desc[0x1E..0x20].copy_from_slice(&c.to_le_bytes());
}
