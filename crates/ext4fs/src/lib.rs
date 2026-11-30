//! A platform-independent ext2/ext3/ext4 filesystem library.
//!
//! Reading: extents and block maps (ext2/3 indirect blocks), 64bit,
//! flex_bg, meta_bg, sparse_super(2), htree directories (read linearly),
//! inline data, fast and slow symlinks, holes and unwritten extents,
//! large/huge files, nanosecond timestamps, and in-memory journal replay
//! for filesystems that were not cleanly unmounted.
//!
//! Writing (in progress, see docs/WRITE_SUPPORT.md): read-write opens with
//! journal recovery, and crash-safe JBD2-journaled metadata transactions.

mod alloc;
mod cache;
mod check;
pub mod checksum;
pub mod device;
mod dir;
mod error;
mod file;
pub mod hash;
mod htree;
mod inode;
mod journal;
mod ns;
pub mod partition;
mod superblock;
mod util;
pub mod verify;
mod write;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use cache::BlockCache;
pub use device::{AlignedDevice, BlockDevice, BlockDeviceMut, CrashDevice, FileDevice, MemDevice, SliceDevice};
pub use dir::DirEntry;
pub use error::{Error, Result};
use error::corrupt;
pub use inode::{FileType, Inode, Timestamp, ROOT_INO};
pub use superblock::Superblock;
pub use verify::VerifyReport;
pub use write::{RwOptions, Transaction};
pub use alloc::GroupDesc;
pub use file::Ext;
pub use ns::{NewInode, SetAttr};
pub use check::CheckReport;
use superblock::*;
use util::*;

/// Maximum number of symlinks followed while resolving one path (Linux uses 40).
pub const MAX_SYMLINK_HOPS: u32 = 40;

/// Options controlling how a filesystem is opened.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Replay a dirty journal in memory, like Linux does on mount.
    pub replay_journal: bool,
    /// Number of metadata blocks to keep cached.
    pub cache_blocks: usize,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions { replay_journal: true, cache_blocks: 8192 }
    }
}

/// One contiguous run of a file's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// First logical block in the file.
    pub logical: u64,
    /// First physical block on the device.
    pub physical: u64,
    /// Number of blocks.
    pub len: u64,
    /// Unwritten (preallocated) extent: reads as zeros.
    pub uninit: bool,
}

/// How a file's bytes are located.
#[derive(Debug, Clone)]
pub enum FileMap {
    /// Sorted, non-overlapping extents. Gaps are holes.
    Extents(Vec<Extent>),
    /// Data stored inside the inode.
    Inline(Vec<u8>),
}

/// A block remapped by journal replay.
#[derive(Debug, Clone, Copy)]
struct Remap {
    /// Physical block (inside the journal) holding the newest copy.
    phys: u64,
    /// The block's first four bytes were escaped in the journal.
    escaped: bool,
}

/// Information about journal replay done at open time.
#[derive(Debug, Clone, Default)]
pub struct JournalReport {
    /// Filesystem had the needs_recovery flag.
    pub needed_recovery: bool,
    /// Number of transactions replayed.
    pub transactions: u32,
    /// Number of distinct blocks remapped.
    pub blocks: usize,
    /// Non-fatal problems encountered.
    pub warnings: Vec<String>,
}

pub struct Ext4 {
    dev: Arc<dyn BlockDevice>,
    sb: Superblock,
    block_size: u64,
    inode_tables: Vec<u64>,
    /// Per group: (block bitmap, inode bitmap) locations.
    bitmap_locs: Vec<(u64, u64)>,
    overlay: HashMap<u64, Remap>,
    cache: Mutex<BlockCache>,
    journal: JournalReport,
    /// Set for read-write opens.
    wdev: Option<Arc<dyn BlockDeviceMut>>,
    /// Journal writer; the mutex also serializes commits.
    jw: Mutex<Option<journal::JournalWriter>>,
    closed: std::sync::atomic::AtomicBool,
    /// `s_state` when opened read-write; restored on clean close.
    mount_state: u16,
    txn_lock: Mutex<()>,
    /// Group commit: committed-but-not-yet-durable changes (visible to
    /// every read), and the group currently being written out.
    pub(crate) group: Mutex<write::GroupState>,
    pub(crate) flushing: Mutex<write::GroupState>,
    pub(crate) pending_any: std::sync::atomic::AtomicBool,
    pub(crate) group_cfg: Mutex<Option<std::time::Duration>>,
    /// Read-write without a journal (ext2-style, not crash-safe).
    pub(crate) unjournaled: bool,
    /// A write failed (unjournaled mode): stop writing, leave fsck-needed.
    pub(crate) failed: std::sync::atomic::AtomicBool,
    /// Bytes written to the device not yet added to s_kbytes_written.
    pub(crate) written: Arc<std::sync::atomic::AtomicU64>,
}

impl Ext4 {
    /// Open a filesystem with default options.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Ext4> {
        Self::open_with(dev, &OpenOptions::default())
    }

    pub fn open_with(dev: Arc<dyn BlockDevice>, opts: &OpenOptions) -> Result<Ext4> {
        let mut raw = [0u8; 1024];
        dev.read_exact_at(SUPERBLOCK_OFFSET, &mut raw)?;
        let sb = Superblock::parse(&raw)?;
        // Like Linux: refuse a filesystem that claims to be bigger than its
        // device (truncated image, wrong partition, or corrupt superblock).
        let fs_bytes = sb.blocks_count.checked_mul(sb.block_size());
        if fs_bytes.is_none_or(|n| n > dev.len()) {
            return corrupt(format!(
                "filesystem claims {} blocks of {} bytes but the device is only {} bytes",
                sb.blocks_count,
                sb.block_size(),
                dev.len()
            ));
        }
        if u64::from(sb.inodes_count) > sb.group_count() * u64::from(sb.inodes_per_group) {
            return corrupt("inode count exceeds inodes per group x groups");
        }
        let mut fs = Ext4 {
            block_size: sb.block_size(),
            dev,
            sb,
            inode_tables: Vec::new(),
            bitmap_locs: Vec::new(),
            overlay: HashMap::new(),
            cache: Mutex::new(BlockCache::new(opts.cache_blocks)),
            journal: JournalReport::default(),
            wdev: None,
            jw: Mutex::new(None),
            closed: std::sync::atomic::AtomicBool::new(false),
            mount_state: 0,
            txn_lock: Mutex::new(()),
            group: Mutex::new(write::GroupState::default()),
            flushing: Mutex::new(write::GroupState::default()),
            pending_any: std::sync::atomic::AtomicBool::new(false),
            group_cfg: Mutex::new(None),
            unjournaled: false,
            failed: std::sync::atomic::AtomicBool::new(false),
            written: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        fs.load_group_descriptors()?;

        if fs.sb.has_incompat(INCOMPAT_RECOVER) {
            fs.journal.needed_recovery = true;
            if opts.replay_journal && fs.sb.has_compat(COMPAT_HAS_JOURNAL) && fs.sb.journal_inum != 0 {
                let r = journal::replay(&fs)?;
                fs.journal.transactions = r.transactions;
                fs.journal.blocks = r.overlay.len();
                fs.journal.warnings = r.warnings;
                fs.overlay = r.overlay;
                fs.cache.lock().unwrap().clear();
                // Superblock and descriptors may themselves have been journaled.
                let mut raw = [0u8; 1024];
                fs.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
                if let Ok(sb) = Superblock::parse(&raw) {
                    fs.block_size = sb.block_size();
                    fs.sb = sb;
                }
                fs.load_group_descriptors()?;
            } else if !opts.replay_journal {
                fs.journal.warnings.push("journal not replayed; recent changes may be missing".into());
            }
        }
        Ok(fs)
    }

    pub fn superblock(&self) -> &Superblock {
        &self.sb
    }
    pub fn block_size(&self) -> u64 {
        self.block_size
    }
    pub fn journal_report(&self) -> &JournalReport {
        &self.journal
    }

    /// Where group `g`'s descriptor lives: (block number, byte offset in it).
    pub(crate) fn group_desc_location(&self, g: u64) -> (u64, usize) {
        let sb = &self.sb;
        let dsz = sb.desc_size();
        let dpb = self.block_size / dsz;
        let first = u64::from(sb.first_data_block);
        let blk = if !sb.has_incompat(INCOMPAT_META_BG) || g / dpb < u64::from(sb.first_meta_bg) {
            first + 1 + g / dpb
        } else {
            let first_group = g / dpb * dpb;
            let base = first_group * u64::from(sb.blocks_per_group) + first;
            base + u64::from(sb.group_has_super(first_group))
        };
        (blk, ((g % dpb) * dsz) as usize)
    }

    /// Raw bytes of group `g`'s descriptor (`desc_size` long).
    pub(crate) fn group_desc_raw(&self, g: u64) -> Result<Vec<u8>> {
        let (blk, off) = self.group_desc_location(g);
        let mut buf = vec![0u8; self.block_size as usize];
        self.read_bytes(blk * self.block_size, &mut buf)?;
        Ok(buf[off..off + self.sb.desc_size() as usize].to_vec())
    }

    fn load_group_descriptors(&mut self) -> Result<()> {
        let bs = self.block_size;
        let ngroups = self.sb.group_count();
        if ngroups > u64::from(u32::MAX) {
            return corrupt("too many block groups");
        }
        let dsz = self.sb.desc_size();
        let mut tables = Vec::with_capacity(ngroups as usize);
        let mut locs = Vec::with_capacity(ngroups as usize);
        let mut cur_blk = u64::MAX;
        let mut buf = vec![0u8; bs as usize];
        for g in 0..ngroups {
            let (blk, off) = self.group_desc_location(g);
            if blk != cur_blk {
                self.read_bytes(blk * bs, &mut buf)?;
                cur_blk = blk;
            }
            let d = alloc::GroupDesc::parse(&buf[off..off + dsz as usize]);
            tables.push(d.inode_table);
            locs.push((d.block_bitmap, d.inode_bitmap));
        }
        self.inode_tables = tables;
        self.bitmap_locs = locs;
        Ok(())
    }

    // ---------------------------------------------------------------- I/O

    /// Read raw bytes at a filesystem byte offset, honoring journal replay.
    fn read_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.read_bytes_gen(offset, buf).map(|_| ())
    }

    /// `read_bytes`, returning the cache generation the result is valid
    /// for. Every device write is followed by a cache update (which bumps
    /// the generation), so a read that straddled a write (or the end of a
    /// group flush) is retried: it could otherwise return the old on-disk
    /// block after the pending copy was already dropped.
    fn read_bytes_gen(&self, offset: u64, buf: &mut [u8]) -> Result<u64> {
        loop {
            let g0 = self.cache.lock().unwrap().gen;
            self.read_bytes_disk(offset, buf)?;
            if self.pending_any.load(std::sync::atomic::Ordering::SeqCst) {
                self.patch_pending(offset, buf);
            }
            if self.cache.lock().unwrap().gen == g0 {
                return Ok(g0);
            }
        }
    }

    /// Overlay committed-but-not-yet-durable blocks (group commit).
    fn patch_pending(&self, offset: u64, buf: &mut [u8]) {
        let bs = self.block_size;
        if buf.is_empty() {
            return;
        }
        let first = offset / bs;
        let last = (offset + buf.len() as u64 - 1) / bs;
        // One consistent snapshot of both groups (same lock order as
        // sync): older (flushing) first, newer on top.
        let f = self.flushing.lock().unwrap();
        let g = self.group.lock().unwrap();
        for g in [&*f, &*g] {
            for map in [&g.data, &g.meta] {
                for (&blk, content) in map.range(first..=last) {
                    let bstart = blk * bs;
                    let s = bstart.max(offset);
                    let e = (bstart + bs).min(offset + buf.len() as u64);
                    buf[(s - offset) as usize..(e - offset) as usize]
                        .copy_from_slice(&content[(s - bstart) as usize..(e - bstart) as usize]);
                }
            }
        }
    }

    fn read_bytes_disk(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if self.overlay.is_empty() {
            self.dev.read_exact_at(offset, buf)?;
            return Ok(());
        }
        let bs = self.block_size;
        let mut pos = offset;
        let mut done = 0usize;
        while done < buf.len() {
            let blk = pos / bs;
            let within = pos % bs;
            // Extend over consecutive non-remapped blocks for one device read.
            if let Some(r) = self.overlay.get(&blk) {
                let n = ((bs - within) as usize).min(buf.len() - done);
                let mut tmp = vec![0u8; bs as usize];
                self.dev.read_exact_at(r.phys * bs, &mut tmp)?;
                if r.escaped {
                    tmp[..4].copy_from_slice(&journal::JBD2_MAGIC.to_be_bytes());
                }
                buf[done..done + n].copy_from_slice(&tmp[within as usize..within as usize + n]);
                done += n;
                pos += n as u64;
            } else {
                let mut end_blk = blk + 1;
                let want_end = pos + (buf.len() - done) as u64;
                while end_blk * bs < want_end && !self.overlay.contains_key(&end_blk) {
                    end_blk += 1;
                }
                let n = ((end_blk * bs).min(want_end) - pos) as usize;
                self.dev.read_exact_at(pos, &mut buf[done..done + n])?;
                done += n;
                pos += n as u64;
            }
        }
        Ok(())
    }

    /// Read one metadata block through the cache.
    pub(crate) fn block(&self, n: u64) -> Result<Arc<[u8]>> {
        if n >= self.sb.blocks_count {
            return corrupt(format!("block {n} beyond end of filesystem"));
        }
        if let Some(b) = self.cache.lock().unwrap().get(n) {
            return Ok(b);
        }
        let mut buf = vec![0u8; self.block_size as usize];
        let g = self.read_bytes_gen(n * self.block_size, &mut buf)?;
        let b: Arc<[u8]> = buf.into();
        let mut cache = self.cache.lock().unwrap();
        // Unchanged generation: no write happened since the read, so this
        // is not older than what a writer may have put in the cache.
        if cache.gen == g {
            cache.insert(n, b.clone());
        }
        Ok(b)
    }

    // ------------------------------------------------------------- inodes

    pub fn read_inode(&self, ino: u32) -> Result<Inode> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(Error::InvalidInode(ino));
        }
        let ipg = self.sb.inodes_per_group;
        let group = ((ino - 1) / ipg) as usize;
        let index = u64::from((ino - 1) % ipg);
        let table = *self.inode_tables.get(group).ok_or(Error::InvalidInode(ino))?;
        let isz = u64::from(self.sb.inode_size);
        // A corrupt descriptor can point the table anywhere.
        let byte = table
            .checked_mul(self.block_size)
            .and_then(|b| b.checked_add(index * isz))
            .ok_or(Error::InvalidInode(ino))?;
        let blk = self.block(byte / self.block_size)?;
        let off = (byte % self.block_size) as usize;
        let raw = blk[off..off + isz as usize].to_vec();
        Ok(Inode::parse(ino, raw, self.block_size, self.sb.has_ro_compat(RO_COMPAT_HUGE_FILE)))
    }

    // --------------------------------------------------------- data maps

    /// Work out where a file's data lives. Cheap enough to do once per open.
    pub fn file_map(&self, inode: &Inode) -> Result<FileMap> {
        if inode.has_flag(inode::FL_INLINE_DATA) {
            return Ok(FileMap::Inline(self.inline_data(inode)));
        }
        let nblocks = inode.size.div_ceil(self.block_size);
        let mut out = Vec::new();
        if inode.has_flag(inode::FL_EXTENTS) {
            let mut seen = HashSet::new();
            self.walk_extent_node(&inode.i_block, None, &mut seen, &mut out)?;
            out.sort_by_key(|e| e.logical);
            // Defensive: drop overlaps so binary search stays valid.
            let mut clean: Vec<Extent> = Vec::with_capacity(out.len());
            for e in out {
                if let Some(last) = clean.last() {
                    if e.logical < last.logical + last.len {
                        continue;
                    }
                }
                clean.push(e);
            }
            Ok(FileMap::Extents(clean))
        } else {
            let mut b = ExtentBuilder::default();
            let ptrs: Vec<u64> = (0..15).map(|i| u64::from(le32(&inode.i_block, i * 4))).collect();
            let per = self.block_size / 4;
            for (i, &p) in ptrs.iter().take(12).enumerate() {
                self.walk_indirect(p, 0, i as u64, nblocks, &mut b)?;
            }
            self.walk_indirect(ptrs[12], 1, 12, nblocks, &mut b)?;
            self.walk_indirect(ptrs[13], 2, 12 + per, nblocks, &mut b)?;
            self.walk_indirect(ptrs[14], 3, 12 + per + per * per, nblocks, &mut b)?;
            Ok(FileMap::Extents(b.out))
        }
    }

    /// Walk an extent (sub)tree. `expect_depth` is the depth the parent
    /// implies (None at the root); `seen` stops corrupt trees that share or
    /// loop back to nodes from being walked more than once.
    fn walk_extent_node(
        &self,
        node: &[u8],
        expect_depth: Option<u16>,
        seen: &mut HashSet<u64>,
        out: &mut Vec<Extent>,
    ) -> Result<()> {
        if node.len() < 12 || le16(node, 0) != 0xF30A {
            return corrupt("bad extent header magic");
        }
        let entries = usize::from(le16(node, 2));
        let depth = le16(node, 6);
        if depth > 5 || expect_depth.is_some_and(|d| d != depth) {
            return corrupt(format!("bad extent tree depth {depth}"));
        }
        if 12 + entries * 12 > node.len() {
            return corrupt("extent node overflows its block");
        }
        for i in 0..entries {
            let e = &node[12 + i * 12..24 + i * 12];
            if depth == 0 {
                let raw_len = le16(e, 4);
                let (len, uninit) = if raw_len > 32768 { (raw_len - 32768, true) } else { (raw_len, false) };
                let physical = u64::from(le32(e, 8)) | (u64::from(le16(e, 6)) << 32);
                if len == 0 {
                    continue;
                }
                if physical + u64::from(len) > self.sb.blocks_count {
                    return corrupt(format!("extent points beyond end of filesystem ({physical})"));
                }
                out.push(Extent { logical: u64::from(le32(e, 0)), physical, len: u64::from(len), uninit });
            } else {
                let leaf = u64::from(le32(e, 4)) | (u64::from(le16(e, 8)) << 32);
                if !seen.insert(leaf) {
                    return corrupt(format!("extent tree node {leaf} referenced twice"));
                }
                let child = self.block(leaf)?;
                self.walk_extent_node(&child, Some(depth - 1), seen, out)?;
            }
        }
        Ok(())
    }

    fn walk_indirect(&self, ptr: u64, level: u32, lstart: u64, nblocks: u64, b: &mut ExtentBuilder) -> Result<()> {
        if ptr == 0 || lstart >= nblocks {
            return Ok(());
        }
        if ptr >= self.sb.blocks_count {
            return corrupt(format!("block pointer {ptr} beyond end of filesystem"));
        }
        if level == 0 {
            b.push(lstart, ptr);
            return Ok(());
        }
        if !b.seen.insert(ptr) {
            return corrupt(format!("indirect block {ptr} referenced twice"));
        }
        let per = self.block_size / 4;
        let span = per.pow(level - 1);
        let data = self.block(ptr)?;
        for i in 0..per {
            let child_start = lstart + i * span;
            if child_start >= nblocks {
                break;
            }
            let child = u64::from(le32(&data, (i * 4) as usize));
            self.walk_indirect(child, level - 1, child_start, nblocks, b)?;
        }
        Ok(())
    }

    fn inline_data(&self, inode: &Inode) -> Vec<u8> {
        let mut v = inode.i_block.to_vec();
        if let Some(extra) = inode.inline_xattr(7, b"data") {
            v.extend_from_slice(extra);
        }
        v
    }

    /// Read file data at `offset` into `buf`; returns bytes read (0 at EOF).
    pub fn read_at(&self, inode: &Inode, map: &FileMap, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if inode.is_regular() && inode.has_flag(inode::FL_ENCRYPT) {
            return Err(Error::Encrypted);
        }
        if offset >= inode.size {
            return Ok(0);
        }
        let end = inode.size.min(offset.saturating_add(buf.len() as u64));
        let total = (end - offset) as usize;
        let buf = &mut buf[..total];
        match map {
            FileMap::Inline(data) => {
                // i_size may (corruptly) exceed the inline data: zero-fill the rest.
                let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
                let avail = (data.len() - start).min(total);
                buf[..avail].copy_from_slice(&data[start..start + avail]);
                buf[avail..].fill(0);
            }
            FileMap::Extents(exts) => {
                let bs = self.block_size;
                let mut pos = offset;
                let mut done = 0usize;
                while done < total {
                    let lblk = pos / bs;
                    let within = pos % bs;
                    let idx = exts.partition_point(|e| e.logical <= lblk);
                    let hit = idx.checked_sub(1).map(|i| &exts[i]).filter(|e| lblk < e.logical + e.len);
                    let n;
                    match hit {
                        Some(e) => {
                            let run = (e.logical + e.len - lblk) * bs - within;
                            n = (run.min((total - done) as u64)) as usize;
                            if e.uninit {
                                buf[done..done + n].fill(0);
                            } else {
                                let phys = (e.physical + (lblk - e.logical)) * bs + within;
                                self.read_bytes(phys, &mut buf[done..done + n])?;
                            }
                        }
                        None => {
                            let next = exts.get(idx).map(|e| e.logical * bs).unwrap_or(u64::MAX);
                            n = ((next.min(end)) - pos) as usize;
                            buf[done..done + n].fill(0);
                        }
                    }
                    done += n;
                    pos += n as u64;
                }
            }
        }
        Ok(total)
    }

    /// Read a whole file into memory.
    pub fn read_all(&self, inode: &Inode) -> Result<Vec<u8>> {
        let map = self.file_map(inode)?;
        let len = usize::try_from(inode.size).map_err(|_| Error::Unsupported("file too large".into()))?;
        let mut v = vec![0u8; len];
        let n = self.read_at(inode, &map, 0, &mut v)?;
        v.truncate(n);
        Ok(v)
    }

    // ------------------------------------------------------ directories

    /// List a directory, including "." and ".." entries.
    pub fn read_dir(&self, inode: &Inode) -> Result<Vec<DirEntry>> {
        if inode.has_flag(inode::FL_ENCRYPT) && inode.is_dir() {
            // Names are ciphertext without the key; refuse like Linux tools do.
            return Err(Error::Encrypted);
        }
        self.read_dir_raw(inode)
    }

    /// Like `read_dir`, but also lists encrypted directories (names stay
    /// ciphertext). Used by consistency checks, which only need inode numbers.
    pub(crate) fn read_dir_raw(&self, inode: &Inode) -> Result<Vec<DirEntry>> {
        if !inode.is_dir() {
            return Err(Error::NotADirectory);
        }
        let ftype = self.sb.has_incompat(INCOMPAT_FILETYPE);
        let mut out = Vec::new();
        if inode.has_flag(inode::FL_INLINE_DATA) {
            let data = self.inline_data(inode);
            let parent = le32(&data, 0);
            out.push(DirEntry { inode: inode.ino, name: b".".to_vec(), file_type: FileType::Directory });
            out.push(DirEntry { inode: parent, name: b"..".to_vec(), file_type: FileType::Directory });
            dir::parse_block(&data[4..60], ftype, self.block_size, &mut out);
            if data.len() > 60 {
                dir::parse_block(&data[60..], ftype, self.block_size, &mut out);
            }
            return Ok(out);
        }
        // Read only blocks that are actually mapped, so a corrupt i_size
        // cannot make us allocate or scan gigabytes of holes.
        let bs = self.block_size;
        let nblocks = inode.size.div_ceil(bs);
        let FileMap::Extents(exts) = self.file_map(inode)? else { unreachable!() };
        let mut buf = Vec::new();
        for e in exts.iter().filter(|e| !e.uninit && e.logical < nblocks) {
            let len = e.len.min(nblocks - e.logical);
            let mut i = 0;
            while i < len {
                let n = (len - i).min(256); // up to 256 blocks per I/O
                buf.resize((n * bs) as usize, 0);
                self.read_bytes((e.physical + i) * bs, &mut buf)?;
                for chunk in buf.chunks(bs as usize) {
                    dir::parse_block(chunk, ftype, bs, &mut out);
                }
                i += n;
            }
        }
        Ok(out)
    }

    /// Find one entry in a directory by exact name.
    pub fn lookup(&self, dir: &Inode, name: &[u8]) -> Result<Option<DirEntry>> {
        Ok(self.read_dir(dir)?.into_iter().find(|e| e.name == name))
    }

    /// Read a symlink's target.
    pub fn read_link(&self, inode: &Inode) -> Result<Vec<u8>> {
        if !inode.is_symlink() {
            return Err(Error::NotASymlink);
        }
        if inode.has_flag(inode::FL_ENCRYPT) {
            return Err(Error::Encrypted);
        }
        let len = inode.size as usize;
        if inode.has_flag(inode::FL_INLINE_DATA) {
            let mut d = self.inline_data(inode);
            d.truncate(len);
            return Ok(d);
        }
        let fast = self.is_fast_symlink(inode);
        if fast && !inode.has_flag(inode::FL_EXTENTS) {
            if len > 60 {
                return corrupt("fast symlink longer than 60 bytes");
            }
            return Ok(inode.i_block[..len].to_vec());
        }
        if len > 65536 {
            return corrupt("symlink target too long");
        }
        self.read_all(inode)
    }

    /// `ext4_inode_is_fast_symlink`: with the ea_inode *feature* the size
    /// decides; otherwise a symlink with no blocks (besides an xattr block).
    pub(crate) fn is_fast_symlink(&self, inode: &Inode) -> bool {
        if !inode.is_symlink() || inode.has_flag(inode::FL_INLINE_DATA) {
            return false;
        }
        if self.sb.has_incompat(INCOMPAT_EA_INODE) {
            return inode.size > 0 && inode.size < 60;
        }
        let ea_blocks = if inode.file_acl != 0 { self.block_size / 512 } else { 0 };
        inode.blocks_512.saturating_sub(ea_blocks) == 0
    }

    /// Resolve an absolute `/`-separated byte path to an inode number,
    /// following symlinks (including in the final component).
    pub fn resolve_path(&self, path: &[u8]) -> Result<u32> {
        let mut comps: Vec<Vec<u8>> = split_path(path).into_iter().rev().collect();
        let mut cur = ROOT_INO;
        let mut hops = 0;
        while let Some(c) = comps.pop() {
            let dir = self.read_inode(cur)?;
            if !dir.is_dir() {
                return Err(Error::NotADirectory);
            }
            let ent = self.lookup(&dir, &c)?.ok_or(Error::NotFound)?;
            let child = self.read_inode(ent.inode)?;
            if child.is_symlink() {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(Error::SymlinkLoop);
                }
                let target = self.read_link(&child)?;
                if target.first() == Some(&b'/') {
                    cur = ROOT_INO;
                }
                comps.extend(split_path(&target).into_iter().rev());
                continue;
            }
            cur = ent.inode;
        }
        Ok(cur)
    }
}

/// Split a path on '/' dropping empty components.
pub fn split_path(p: &[u8]) -> Vec<Vec<u8>> {
    p.split(|&c| c == b'/').filter(|c| !c.is_empty()).map(|c| c.to_vec()).collect()
}

#[derive(Default)]
struct ExtentBuilder {
    out: Vec<Extent>,
    seen: HashSet<u64>,
}

impl ExtentBuilder {
    fn push(&mut self, logical: u64, physical: u64) {
        if let Some(l) = self.out.last_mut() {
            if l.logical + l.len == logical && l.physical + l.len == physical {
                l.len += 1;
                return;
            }
        }
        self.out.push(Extent { logical, physical, len: 1, uninit: false });
    }
}
