//! fsck-lite: an independent consistency check used to validate writes.
//!
//! It rebuilds block ownership from the inodes and compares it with the
//! bitmaps, descriptors and link counts, the way e2fsck passes 1-5 do (much
//! simplified, and read-only: it reports, it never repairs).

use std::collections::{HashMap, HashSet};

use crate::alloc::BG_BLOCK_UNINIT;
use crate::error::{Error, Result};
use crate::inode::{FileType, Inode, FL_EXTENTS, FL_INLINE_DATA};
use crate::superblock::*;
use crate::util::*;
use crate::verify::RO_COMPAT_GDT_CSUM;
use crate::Ext4;

/// Findings of `Ext4::check`.
#[derive(Debug, Default, Clone)]
pub struct CheckReport {
    /// Real inconsistencies (e2fsck would complain or repair).
    pub problems: Vec<String>,
    /// Harmless differences (e.g. superblock free counters, which Linux
    /// itself only updates lazily).
    pub notes: Vec<String>,
    pub inodes_in_use: u32,
    pub directories: u32,
    pub blocks_in_use: u64,
}

impl CheckReport {
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty()
    }
}

const META: u32 = u32::MAX;
const XATTR: u32 = u32::MAX - 1;

fn bit(b: &[u8], i: u64) -> bool {
    b[(i / 8) as usize] & (1 << (i % 8)) != 0
}

impl Ext4 {
    /// Check the whole filesystem for consistency. Meant for images and
    /// tests: memory use is 4 bytes per block.
    pub fn check(&self) -> Result<CheckReport> {
        let sb = &self.sb;
        let nblocks = sb.blocks_count;
        if sb.has_ro_compat(0x200) {
            return Err(Error::Unsupported("check() does not support bigalloc (cluster) filesystems".into()));
        }
        let shared_ok = sb.has_ro_compat(0x4000); // RO_COMPAT_SHARED_BLOCKS
        let ea_inode_fs = sb.has_incompat(INCOMPAT_EA_INODE);
        if nblocks > 1 << 28 {
            return Err(Error::Unsupported("check() is limited to filesystems of 2^28 blocks".into()));
        }
        let mut r = CheckReport::default();
        let problem = |r: &mut CheckReport, m: String| {
            if r.problems.len() < 500 {
                r.problems.push(m);
            }
        };
        let mut owner = vec![0u32; nblocks as usize];
        for b in 0..u64::from(sb.first_data_block) {
            owner[b as usize] = META;
        }
        let ngroups = sb.group_count();
        for g in 0..ngroups {
            for (s, l) in self.group_metadata_runs(g)? {
                for b in s..s + l {
                    owner[b as usize] = META;
                }
            }
        }

        // Special inodes referenced from the superblock, not directories.
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        let special: HashSet<u32> = [0xE0usize, 0x240, 0x244, 0x26C, 0x280]
            .iter()
            .map(|&o| le32(&raw, o))
            .filter(|&i| i != 0)
            .collect();
        let uninit_bg = sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) || sb.has_ro_compat(RO_COMPAT_GDT_CSUM);
        // Orphans awaiting cleanup by the kernel/e2fsck: the s_last_orphan
        // chain (linked through i_dtime) and the orphan file.
        let orphans = self.pending_orphans(le32(&raw, 0xE8), le32(&raw, 0x280));

        let ipg = u64::from(sb.inodes_per_group);
        let mut in_use: HashMap<u32, (bool, u16)> = HashMap::new(); // ino -> (is_dir, links)
        let mut refs: HashMap<u32, u32> = HashMap::new();
        let mut subdirs: HashMap<u32, u32> = HashMap::new();
        let mut dirs_per_group = vec![0u32; ngroups as usize];
        for g in 0..ngroups {
            let d = self.group_desc(g)?;
            let ibm = self.inode_bitmap(g)?;
            let free = (0..ipg).filter(|&i| !bit(&ibm, i)).count() as u32;
            if free != d.free_inodes {
                problem(&mut r, format!("group {g}: descriptor says {} free inodes, bitmap has {free}", d.free_inodes));
            }
            for i in 0..ipg {
                if !bit(&ibm, i) {
                    continue;
                }
                let ino = (g * ipg + i + 1) as u32;
                if ino > sb.inodes_count {
                    break;
                }
                let reserved = ino < sb.first_ino && ino != crate::ROOT_INO;
                if uninit_bg && i >= ipg - u64::from(d.itable_unused) {
                    problem(&mut r, format!("inode {ino} is in use but beyond group {g}'s itable_unused mark"));
                }
                let inode = self.read_inode(ino)?;
                if reserved && !special.contains(&ino) && !(ino == 7 && inode.mode != 0) {
                    continue;
                }
                if inode.mode == 0 {
                    problem(&mut r, format!("inode {ino} is marked in use but has no mode (never initialised?)"));
                    continue;
                }
                if inode.links_count == 0 && !orphans.contains(&ino) {
                    problem(&mut r, format!("inode {ino} is in use with link count 0 (orphan)"));
                }
                // xattr value inodes are referenced from xattrs, not directories.
                let ea_value_inode = inode.has_flag(crate::inode::FL_EA_INODE);
                r.inodes_in_use += 1;
                if !orphans.contains(&ino) && !ea_value_inode {
                    in_use.insert(ino, (inode.is_dir(), inode.links_count));
                }
                if ino == 7 {
                    // resize_inode: the reserved GDT blocks it maps are group
                    // metadata already; it owns only its double-indirect block.
                    let dind = u64::from(le32(&inode.i_block, 13 * 4));
                    if dind != 0 {
                        match owner.get_mut(dind as usize) {
                            Some(o) if *o == 0 => *o = 7,
                            _ => problem(&mut r, format!("resize inode block {dind} is invalid or shared")),
                        }
                    }
                } else {
                    let (data, meta) = self.inode_blocks(&inode)?;
                    let mut count = 0u64;
                    for b in data.into_iter().chain(meta) {
                        count += 1;
                        match owner.get_mut(b as usize) {
                            None => problem(&mut r, format!("inode {ino} claims block {b} beyond the end")),
                            Some(o) if *o == 0 => *o = ino,
                            Some(o) if shared_ok && *o != META => {}
                            Some(o) => {
                                let who = if *o == META { "filesystem metadata".to_string() } else { format!("inode {o}") };
                                problem(&mut r, format!("block {b} is claimed by inode {ino} and {who}"));
                            }
                        }
                    }
                    if inode.file_acl != 0 {
                        count += 1;
                        match owner.get_mut(inode.file_acl as usize) {
                            Some(o) if *o == 0 || *o == XATTR => *o = XATTR,
                            Some(_) => problem(&mut r, format!("inode {ino}: xattr block {} is also used for something else", inode.file_acl)),
                            None => problem(&mut r, format!("inode {ino}: xattr block beyond the end")),
                        }
                    }
                    let want = count * (self.block_size / 512);
                    // With ea_inode, xattr value inodes' blocks are charged to
                    // the owner's i_blocks too; not modelled here.
                    if inode.blocks_512 != want && !ea_inode_fs && !shared_ok {
                        problem(&mut r, format!("inode {ino}: i_blocks is {}, owned blocks give {want}", inode.blocks_512));
                    }
                }
                if inode.is_dir() && inode.has_flag(crate::inode::FL_INDEX) && !inode.has_flag(crate::inode::FL_ENCRYPT) {
                    for p in self.check_htree(&inode)? {
                        problem(&mut r, p);
                    }
                }
                if inode.is_dir() {
                    r.directories += 1;
                    dirs_per_group[g as usize] += 1;
                    for e in self.read_dir_raw(&inode)? {
                        match e.name.as_slice() {
                            b"." => {
                                if e.inode != ino {
                                    problem(&mut r, format!("directory {ino}: '.' points to {}", e.inode));
                                }
                            }
                            b".." => {
                                if ino != crate::ROOT_INO {
                                    *subdirs.entry(e.inode).or_default() += 1;
                                }
                            }
                            _ => *refs.entry(e.inode).or_default() += 1,
                        }
                    }
                }
            }
        }

        // Pass 4: link counts, reachability, dangling entries.
        for (&ino, &(is_dir, links)) in &in_use {
            if special.contains(&ino) || ino == 7 {
                continue;
            }
            let nref = refs.get(&ino).copied().unwrap_or(0);
            if ino != crate::ROOT_INO && nref == 0 {
                problem(&mut r, format!("inode {ino} is in use but no directory refers to it"));
                continue;
            }
            if is_dir {
                if ino != crate::ROOT_INO && nref != 1 {
                    problem(&mut r, format!("directory {ino} has {nref} names (hard-linked directory)"));
                }
                let want = 2 + subdirs.get(&ino).copied().unwrap_or(0);
                let ok = u32::from(links) == want || (links == 1 && want >= 65000 && sb.has_ro_compat(0x20));
                if !ok {
                    problem(&mut r, format!("directory {ino}: link count {links}, expected {want}"));
                }
            } else if u32::from(links) != nref {
                problem(&mut r, format!("inode {ino}: link count {links}, but {nref} directory entries"));
            }
        }
        for (&ino, &n) in &refs {
            // Orphans being truncated are still linked; that is fine.
            if !in_use.contains_key(&ino) && !orphans.contains(&ino) {
                problem(&mut r, format!("{n} directory entries point to free or invalid inode {ino}"));
            }
        }

        // Pass 5: bitmaps and counters against ownership.
        let (mut sum_free_blocks, mut sum_free_inodes) = (0u64, 0u64);
        for g in 0..ngroups {
            let d = self.group_desc(g)?;
            let bm = self.block_bitmap(g)?;
            let first = self.group_first_block(g);
            let count = self.group_block_count(g);
            let mut free = 0u32;
            let (mut lost, mut leaked) = (Vec::new(), Vec::new());
            for b in 0..count {
                let marked = bit(&bm, b);
                let owned = owner[(first + b) as usize] != 0;
                if !marked {
                    free += 1;
                }
                if owned && !marked {
                    lost.push(first + b);
                } else if marked && !owned {
                    leaked.push(first + b);
                }
            }
            r.blocks_in_use += count - u64::from(free);
            let fmt = |v: &[u64]| {
                let shown: Vec<String> = v.iter().take(8).map(|b| b.to_string()).collect();
                format!("{}{}", shown.join(", "), if v.len() > 8 { ", ..." } else { "" })
            };
            if !lost.is_empty() {
                problem(&mut r, format!("group {g}: {} blocks in use but marked free: {}", lost.len(), fmt(&lost)));
            }
            if !leaked.is_empty() {
                problem(&mut r, format!("group {g}: {} blocks marked used but owned by nothing: {}", leaked.len(), fmt(&leaked)));
            }
            if free != d.free_blocks {
                let uninit = if d.flags & BG_BLOCK_UNINIT != 0 { " (uninit group)" } else { "" };
                problem(&mut r, format!("group {g}{uninit}: descriptor says {} free blocks, bitmap has {free}", d.free_blocks));
            }
            if d.used_dirs != dirs_per_group[g as usize] {
                problem(&mut r, format!("group {g}: descriptor says {} directories, found {}", d.used_dirs, dirs_per_group[g as usize]));
            }
            sum_free_blocks += u64::from(free);
            sum_free_inodes += u64::from(d.free_inodes);
        }
        let (sb_blocks, sb_inodes) = self.free_counts()?;
        if sb_blocks != sum_free_blocks || u64::from(sb_inodes) != sum_free_inodes {
            r.notes.push(format!(
                "superblock free counters ({sb_blocks} blocks, {sb_inodes} inodes) differ from the groups ({sum_free_blocks}, {sum_free_inodes})"
            ));
        }

        for f in self.verify_checksums()?.failures {
            problem(&mut r, format!("checksum: {f}"));
        }
        Ok(r)
    }

    fn pending_orphans(&self, last_orphan: u32, orphan_file: u32) -> HashSet<u32> {
        let mut set = HashSet::new();
        let mut cur = last_orphan;
        while cur != 0 && set.len() < 1_000_000 && set.insert(cur) {
            cur = match self.read_inode(cur) {
                Ok(i) => le32(&i.raw, 0x14), // i_dtime holds the next orphan
                Err(_) => 0,
            };
        }
        if orphan_file != 0 {
            if let Ok(i) = self.read_inode(orphan_file) {
                if let Ok(data) = self.read_all(&i) {
                    let bs = self.block_size as usize;
                    for b in data.chunks(bs) {
                        for w in b[..b.len().saturating_sub(8)].chunks_exact(4) {
                            let ino = u32::from_le_bytes(w.try_into().unwrap());
                            if ino != 0 {
                                set.insert(ino);
                            }
                        }
                    }
                }
            }
        }
        set
    }

    /// (data blocks, mapping-metadata blocks) owned by an inode.
    pub(crate) fn inode_blocks(&self, inode: &Inode) -> Result<(Vec<u64>, Vec<u64>)> {
        let ft = inode.file_type();
        if inode.has_flag(FL_INLINE_DATA) || !matches!(ft, FileType::Regular | FileType::Directory | FileType::Symlink) {
            return Ok((Vec::new(), Vec::new()));
        }
        if self.is_fast_symlink(inode) {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut data = Vec::new();
        let mut meta = Vec::new();
        if inode.has_flag(FL_EXTENTS) {
            self.collect_extent_blocks(&inode.i_block, &mut data, &mut meta, 0)?;
        } else {
            let per = self.block_size / 4;
            // Like e2fsck's block iterator: every mapped block counts, even
            // past EOF (e.g. an orphan whose truncate is still pending).
            let limit = u64::MAX;
            for i in 0..15usize {
                let p = u64::from(le32(&inode.i_block, i * 4));
                let (level, start) = match i {
                    0..=11 => (0, i as u64),
                    12 => (1, 12),
                    13 => (2, 12 + per),
                    _ => (3, 12 + per + per * per),
                };
                self.collect_indirect(p, level, start, limit, &mut data, &mut meta)?;
            }
        }
        Ok((data, meta))
    }

    fn collect_extent_blocks(&self, node: &[u8], data: &mut Vec<u64>, meta: &mut Vec<u64>, level: u32) -> Result<()> {
        if level > 6 || le16(node, 0) != 0xF30A {
            return Err(Error::Corrupt("bad extent node".into()));
        }
        let depth = le16(node, 6);
        for i in 0..usize::from(le16(node, 2)) {
            let e = &node[12 + i * 12..24 + i * 12];
            if depth == 0 {
                let raw_len = le16(e, 4);
                let len = u64::from(if raw_len > 32768 { raw_len - 32768 } else { raw_len });
                let start = u64::from(le32(e, 8)) | (u64::from(le16(e, 6)) << 32);
                data.extend(start..start + len);
            } else {
                let leaf = u64::from(le32(e, 4)) | (u64::from(le16(e, 8)) << 32);
                meta.push(leaf);
                let child = self.block(leaf)?;
                self.collect_extent_blocks(&child, data, meta, level + 1)?;
            }
        }
        Ok(())
    }

    fn collect_indirect(&self, p: u64, level: u32, start: u64, limit: u64, data: &mut Vec<u64>, meta: &mut Vec<u64>) -> Result<()> {
        if p == 0 || start >= limit {
            return Ok(());
        }
        if level == 0 {
            data.push(p);
            return Ok(());
        }
        meta.push(p);
        let per = self.block_size / 4;
        let span = per.pow(level - 1);
        let b = self.block(p)?;
        for i in 0..per {
            let c = u64::from(le32(&b, (i * 4) as usize));
            self.collect_indirect(c, level - 1, start + i * span, limit, data, meta)?;
        }
        Ok(())
    }
}
