//! Namespace operations: create, mkdir, symlink, link, unlink, rmdir, rename.
//!
//! Directory blocks are metadata and always go through the journal. Rules
//! followed (fs/ext4/namei.c):
//!
//! * entries are `{inode, rec_len, name_len, file_type, name}` padded to 4
//!   bytes; with metadata_csum every leaf block ends in a 12-byte checksum
//!   tail that is never handed out as free space;
//! * insertion reuses an empty entry, splits an entry's slack, or grows the
//!   directory by one block holding a single empty entry (plus tail);
//! * removal merges the entry into its predecessor (or clears the inode
//!   field of the first entry in a block);
//! * htree directories are de-indexed before an insertion: index blocks are
//!   rewritten as valid empty leaf blocks and EXT4_INDEX_FL is cleared, so
//!   the directory stays fully valid (linear lookups). Removal keeps the
//!   index, as the kernel does;
//! * link counts use the kernel's inc/dec rules incl. dir_nlink overflow.

use crate::error::{corrupt, Error, Result};
use crate::file::{put_time, Ext};
use crate::inode::{FileType, Inode, FL_ENCRYPT, FL_EXTENTS, FL_INDEX, FL_INLINE_DATA};
use crate::superblock::*;
use crate::util::*;
use crate::verify;
use crate::write::Transaction;
use crate::ROOT_INO;

const LINK_MAX: u16 = 65000;
const RO_COMPAT_DIR_NLINK: u32 = 0x20;
const FL_CASEFOLD: u32 = 0x40000000;
/// Flags a new inode inherits from its directory (subset of the kernel's
/// EXT4_FL_INHERITED: secrm, unrm, sync, nodump, noatime, journal_data,
/// notail, projinherit; dirsync only for directories).
const FL_INHERITED: u32 = 0x1 | 0x2 | 0x8 | 0x40 | 0x80 | 0x4000 | 0x8000 | 0x2000_0000;
const FL_DIRSYNC: u32 = 0x10000;

/// Directory entry file_type byte.
fn ftype_byte(mode: u16) -> u8 {
    match FileType::from_mode(mode) {
        FileType::Regular => 1,
        FileType::Directory => 2,
        FileType::CharDevice => 3,
        FileType::BlockDevice => 4,
        FileType::Fifo => 5,
        FileType::Socket => 6,
        FileType::Symlink => 7,
        FileType::Unknown => 0,
    }
}

fn rec_len_from_disk(raw: u16, bs: usize) -> usize {
    let len = usize::from(raw);
    if bs < 65536 {
        return len;
    }
    if raw == 65535 || raw == 0 {
        return bs;
    }
    (len & 65532) | ((len & 3) << 16)
}

fn rec_len_to_disk(len: usize, bs: usize) -> u16 {
    if bs < 65536 {
        return len as u16;
    }
    if len == 65536 {
        return 65535;
    }
    ((len & 65532) | ((len >> 16) & 3)) as u16
}

fn entry_size(name_len: usize) -> usize {
    (8 + name_len + 3) & !3
}

fn validate_name(name: &[u8]) -> Result<()> {
    if name.is_empty() || name.len() > 255 {
        return Err(Error::InvalidName("name must be 1 to 255 bytes".into()));
    }
    if name.contains(&b'/') || name.contains(&0) {
        return Err(Error::InvalidName("name contains '/' or NUL".into()));
    }
    if name == b"." || name == b".." {
        return Err(Error::InvalidName("'.' and '..' are reserved".into()));
    }
    Ok(())
}

fn random_u32() -> u32 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
    let mut x = t ^ CTR.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    x ^= x >> 33;
    x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    x ^= x >> 33;
    x as u32
}

/// Where an entry lives.
#[derive(Debug, Clone, Copy)]
struct Slot {
    phys: u64,
    lblk: u64,
    off: usize,
    prev: Option<usize>,
    ino: u32,
}

/// Owner and permissions for a new inode.
#[derive(Debug, Clone, Copy)]
pub struct NewInode {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
}

impl<'a> Transaction<'a> {
    fn csum_on(&self) -> bool {
        self.fs.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM)
    }

    fn tail_len(&self) -> usize {
        if self.csum_on() {
            12
        } else {
            0
        }
    }

    fn has_filetype(&self) -> bool {
        self.fs.sb.has_incompat(INCOMPAT_FILETYPE)
    }

    /// A directory we can modify.
    fn writable_dir(&mut self, dir: u32) -> Result<Inode> {
        let d = self.inode(dir)?;
        if !d.is_dir() {
            return Err(Error::NotADirectory);
        }
        if d.has_flag(FL_ENCRYPT) {
            return Err(Error::Encrypted);
        }
        if d.has_flag(FL_CASEFOLD) {
            return Err(Error::Unsupported("modifying case-insensitive (casefold) directories is not supported".into()));
        }
        if d.has_flag(FL_INLINE_DATA) {
            return Err(Error::Unsupported("modifying inline-data directories is not supported yet".into()));
        }
        if !d.has_flag(FL_EXTENTS) {
            return Err(Error::Unsupported("modifying block-mapped (ext2/ext3-style) directories is not supported yet".into()));
        }
        if d.links_count == 0 {
            return Err(Error::NotFound);
        }
        Ok(d)
    }

    /// (logical block, physical block) of every directory block.
    fn dir_blocks(&mut self, dir: u32) -> Result<Vec<(u64, u64)>> {
        let d = self.inode(dir)?;
        if !d.is_dir() {
            return Err(Error::NotADirectory);
        }
        if d.has_flag(FL_INLINE_DATA) {
            return Err(Error::Unsupported("inline-data directories are not supported for writing yet".into()));
        }
        let size = d.size;
        let nblocks = size.div_ceil(self.fs.block_size);
        let (exts, _) = self.file_extents(dir)?;
        let mut v = Vec::new();
        for e in exts.iter().filter(|e| !e.uninit) {
            for i in 0..e.len {
                if e.l + i < nblocks {
                    v.push((e.l + i, e.p + i));
                }
            }
        }
        Ok(v)
    }

    /// Iterate live entries of one block: (offset, prev offset, inode, rec_len, name).
    fn block_entries(&mut self, phys: u64) -> Result<Vec<(usize, Option<usize>, u32, usize, Vec<u8>)>> {
        let bs = self.fs.block_size as usize;
        let limit = bs - self.tail_len();
        let ft = self.has_filetype();
        let b = self.block(phys)?.to_vec();
        let mut out = Vec::new();
        let mut off = 0;
        let mut prev = None;
        while off + 8 <= limit {
            let ino = le32(&b, off);
            let rl = rec_len_from_disk(le16(&b, off + 4), bs);
            let nl = if ft { usize::from(b[off + 6]) } else { usize::from(le16(&b, off + 6)) };
            if rl < 8 || off + rl > bs || 8 + nl > rl {
                return corrupt(format!("directory block {phys}: bad entry at offset {off}"));
            }
            out.push((off, prev, ino, rl, b[off + 8..off + 8 + nl].to_vec()));
            prev = Some(off);
            off += rl;
            if off >= limit {
                break;
            }
        }
        Ok(out)
    }

    fn find_slot(&mut self, dir: u32, name: &[u8]) -> Result<Option<Slot>> {
        for (lblk, phys) in self.dir_blocks(dir)? {
            for (off, prev, ino, _, n) in self.block_entries(phys)? {
                if ino != 0 && n == name {
                    return Ok(Some(Slot { phys, lblk, off, prev, ino }));
                }
            }
        }
        Ok(None)
    }

    /// Look up `name` in directory `dir` (this transaction's view).
    pub fn lookup(&mut self, dir: u32, name: &[u8]) -> Result<Option<u32>> {
        Ok(self.find_slot(dir, name)?.map(|s| s.ino))
    }

    /// Names in `dir` other than "." and "..".
    pub fn list_dir(&mut self, dir: u32) -> Result<Vec<(Vec<u8>, u32)>> {
        let mut v = Vec::new();
        for (_, phys) in self.dir_blocks(dir)? {
            for (_, _, ino, _, n) in self.block_entries(phys)? {
                if ino != 0 && n != b"." && n != b".." {
                    v.push((n, ino));
                }
            }
        }
        Ok(v)
    }

    fn dir_iseed(&mut self, dir: u32) -> Result<Option<u32>> {
        let Some(seed) = self.fs.csum_seed() else { return Ok(None) };
        let gen = le32(&self.inode(dir)?.raw, 0x64);
        Ok(Some(verify::inode_seed(seed, dir, gen)))
    }

    /// Restamp a directory block (leaf tail, or htree node for indexed dirs).
    fn restamp_dir_block(&mut self, dir: u32, lblk: u64, phys: u64) -> Result<()> {
        let Some(iseed) = self.dir_iseed(dir)? else { return Ok(()) };
        let indexed = self.inode(dir)?.has_flag(FL_INDEX);
        let bs = self.fs.block_size as usize;
        let b = self.block_mut(phys)?;
        let dx = if indexed && lblk == 0 {
            Some(0x18 + usize::from(b[0x18 + 5]))
        } else if indexed && le32(b, 0) == 0 && rec_len_from_disk(le16(b, 4), bs) == bs {
            Some(8)
        } else {
            None
        };
        match dx {
            Some(co) => {
                let (t, c) = verify::compute_dx_node(iseed, b, co).ok_or_else(|| Error::Corrupt("bad htree node".into()))?;
                b[t + 4..t + 8].copy_from_slice(&c.to_le_bytes());
            }
            None => {
                if !verify::dir_leaf_has_tail(b) {
                    return corrupt(format!("directory block {phys} has no checksum tail"));
                }
                verify::stamp_dir_leaf(iseed, b);
            }
        }
        Ok(())
    }

    /// Fill a whole block as one empty entry (+ checksum tail).
    fn init_empty_dir_block(&mut self, phys: u64, iseed: Option<u32>) -> Result<()> {
        let bs = self.fs.block_size as usize;
        let tail = self.tail_len();
        let b = self.block_mut(phys)?;
        b.fill(0);
        b[4..6].copy_from_slice(&rec_len_to_disk(bs - tail, bs).to_le_bytes());
        if tail > 0 {
            let t = bs - 12;
            b[t + 4..t + 6].copy_from_slice(&12u16.to_le_bytes());
            b[t + 7] = 0xDE;
            if let Some(s) = iseed {
                verify::stamp_dir_leaf(s, b);
            }
        }
        Ok(())
    }

    /// Turn an htree directory into a plain linear one (valid ext4).
    fn deindex(&mut self, dir: u32) -> Result<()> {
        if !self.inode(dir)?.has_flag(FL_INDEX) {
            return Ok(());
        }
        let bs = self.fs.block_size as usize;
        let tail = self.tail_len();
        let blocks = self.dir_blocks(dir)?;
        let mut to_reset = Vec::new();
        let mut root = None;
        for &(lblk, phys) in &blocks {
            let b = self.block(phys)?;
            if lblk == 0 {
                root = Some((phys, le32(b, 0), le32(b, 12)));
            } else if le32(b, 0) == 0 && rec_len_from_disk(le16(b, 4), bs) == bs {
                to_reset.push(phys);
            }
        }
        // Clear the flag first so restamping treats blocks as leaves.
        self.update_inode(dir, |raw| {
            let f = le32(raw, 0x20) & !FL_INDEX;
            raw[0x20..0x24].copy_from_slice(&f.to_le_bytes());
        })?;
        let iseed = self.dir_iseed(dir)?;
        for phys in to_reset {
            self.init_empty_dir_block(phys, iseed)?;
        }
        if let Some((phys, dot, dotdot)) = root {
            let ft = self.has_filetype();
            let b = self.block_mut(phys)?;
            b.fill(0);
            b[0..4].copy_from_slice(&dot.to_le_bytes());
            b[4..6].copy_from_slice(&12u16.to_le_bytes());
            b[6] = 1;
            b[7] = if ft { 2 } else { 0 };
            b[8] = b'.';
            b[12..16].copy_from_slice(&dotdot.to_le_bytes());
            b[16..18].copy_from_slice(&rec_len_to_disk(bs - 12 - tail, bs).to_le_bytes());
            b[18] = 2;
            b[19] = if ft { 2 } else { 0 };
            b[20] = b'.';
            b[21] = b'.';
            if tail > 0 {
                let t = bs - 12;
                b[t + 4..t + 6].copy_from_slice(&12u16.to_le_bytes());
                b[t + 7] = 0xDE;
                if let Some(s) = iseed {
                    verify::stamp_dir_leaf(s, b);
                }
            }
        }
        Ok(())
    }

    fn touch_dir(&mut self, dir: u32) -> Result<()> {
        let (s, ns) = now();
        self.update_inode(dir, |raw| {
            put_time(raw, 0x10, 0x88, s, ns);
            put_time(raw, 0x0C, 0x84, s, ns);
        })
    }

    /// Add `name -> ino` to `dir`.
    fn add_entry(&mut self, dir: u32, name: &[u8], ino: u32, mode: u16) -> Result<()> {
        validate_name(name)?;
        self.writable_dir(dir)?;
        if self.find_slot(dir, name)?.is_some() {
            return Err(Error::Exists);
        }
        self.deindex(dir)?;
        let bs = self.fs.block_size as usize;
        let need = entry_size(name.len());
        let ftb = if self.has_filetype() { ftype_byte(mode) } else { 0 };
        let write_entry = |b: &mut [u8], off: usize, rl: usize| {
            b[off..off + 4].copy_from_slice(&ino.to_le_bytes());
            b[off + 4..off + 6].copy_from_slice(&rec_len_to_disk(rl, bs).to_le_bytes());
            b[off + 6] = name.len() as u8;
            b[off + 7] = ftb;
            b[off + 8..off + 8 + name.len()].copy_from_slice(name);
            for x in &mut b[off + 8 + name.len()..off + entry_size(name.len()).min(rl)] {
                *x = 0;
            }
        };
        for (lblk, phys) in self.dir_blocks(dir)? {
            for (off, _, eino, rl, n) in self.block_entries(phys)? {
                if eino == 0 && rl >= need && !(lblk == 0 && off == 0) {
                    let b = self.block_mut(phys)?;
                    write_entry(b, off, rl);
                    self.restamp_dir_block(dir, lblk, phys)?;
                    return self.touch_dir(dir);
                }
                let used = if eino == 0 { 0 } else { entry_size(n.len()) };
                if eino != 0 && rl >= used + need {
                    let b = self.block_mut(phys)?;
                    b[off + 4..off + 6].copy_from_slice(&rec_len_to_disk(used, bs).to_le_bytes());
                    write_entry(b, off + used, rl - used);
                    self.restamp_dir_block(dir, lblk, phys)?;
                    return self.touch_dir(dir);
                }
            }
        }
        // Grow the directory by one block.
        let size = self.inode(dir)?.size;
        let lblk = size.div_ceil(bs as u64);
        let (mut exts, nodes) = self.file_extents(dir)?;
        let goal = exts.last().map(|e| e.p + e.len).unwrap_or_else(|| self.inode_goal(dir));
        let (p, _) = self.alloc_blocks(goal, 1)?[0];
        exts.push(Ext { l: lblk, p, len: 1, uninit: false });
        self.store_extents(dir, exts, nodes, (lblk + 1) * bs as u64)?;
        let iseed = self.dir_iseed(dir)?;
        self.init_empty_dir_block(p, iseed)?;
        let tail = self.tail_len();
        let b = self.block_mut(p)?;
        write_entry(b, 0, bs - tail);
        self.restamp_dir_block(dir, lblk, p)?;
        self.touch_dir(dir)
    }

    /// Remove the entry `name` from `dir`; returns its inode.
    fn remove_entry(&mut self, dir: u32, name: &[u8]) -> Result<u32> {
        self.writable_dir(dir)?;
        let s = self.find_slot(dir, name)?.ok_or(Error::NotFound)?;
        let bs = self.fs.block_size as usize;
        let b = self.block_mut(s.phys)?;
        let rl = rec_len_from_disk(le16(b, s.off + 4), bs);
        match s.prev {
            Some(p) => {
                let prl = rec_len_from_disk(le16(b, p + 4), bs);
                b[p + 4..p + 6].copy_from_slice(&rec_len_to_disk(prl + rl, bs).to_le_bytes());
                b[s.off..s.off + 8].fill(0);
            }
            None => b[s.off..s.off + 4].fill(0),
        }
        self.restamp_dir_block(dir, s.lblk, s.phys)?;
        self.touch_dir(dir)?;
        Ok(s.ino)
    }

    fn set_links(&mut self, ino: u32, links: u16) -> Result<()> {
        let (s, ns) = now();
        self.update_inode(ino, |raw| {
            raw[0x1A..0x1C].copy_from_slice(&links.to_le_bytes());
            put_time(raw, 0x0C, 0x84, s, ns);
        })
    }

    /// ext4_inc_count for a directory gaining a subdirectory.
    fn inc_dir_links(&mut self, dir: u32) -> Result<()> {
        let n = self.inode(dir)?.links_count;
        let dir_nlink = self.fs.sb.has_ro_compat(RO_COMPAT_DIR_NLINK);
        if n == 1 && dir_nlink {
            return Ok(()); // already "many"
        }
        if n + 1 >= LINK_MAX {
            if dir_nlink {
                return self.set_links(dir, 1);
            }
            return Err(Error::TooManyLinks);
        }
        self.set_links(dir, n + 1)
    }

    /// ext4_dec_count for a directory losing a subdirectory.
    fn dec_dir_links(&mut self, dir: u32) -> Result<()> {
        let n = self.inode(dir)?.links_count;
        if n > 2 {
            self.set_links(dir, n - 1)?;
        }
        Ok(())
    }

    /// Initialise a freshly allocated inode.
    fn init_inode(&mut self, ino: u32, parent: &Inode, mode: u16, uid: u32, gid: u32, links: u16) -> Result<()> {
        let (s, ns) = now();
        let gen = random_u32();
        let extents = self.fs.sb.has_incompat(INCOMPAT_EXTENTS);
        let dir_only = if mode & 0xF000 == 0x4000 { parent.flags & FL_DIRSYNC } else { 0 };
        let flags = (parent.flags & FL_INHERITED) | dir_only | if extents { FL_EXTENTS } else { 0 };
        self.update_inode(ino, |raw| {
            raw[0x00..0x02].copy_from_slice(&mode.to_le_bytes());
            raw[0x02..0x04].copy_from_slice(&(uid as u16).to_le_bytes());
            raw[0x78..0x7A].copy_from_slice(&((uid >> 16) as u16).to_le_bytes());
            raw[0x18..0x1A].copy_from_slice(&(gid as u16).to_le_bytes());
            raw[0x7A..0x7C].copy_from_slice(&((gid >> 16) as u16).to_le_bytes());
            raw[0x1A..0x1C].copy_from_slice(&links.to_le_bytes());
            raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
            raw[0x64..0x68].copy_from_slice(&gen.to_le_bytes());
            put_time(raw, 0x08, 0x8C, s, ns); // atime
            put_time(raw, 0x0C, 0x84, s, ns); // ctime
            put_time(raw, 0x10, 0x88, s, ns); // mtime
            put_time(raw, 0x90, 0x94, s, ns); // crtime
            if extents {
                raw[0x28..0x2A].copy_from_slice(&0xF30Au16.to_le_bytes());
                raw[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes());
            }
        })
    }

    fn new_inode(&mut self, dir: u32, ni: NewInode, links: u16) -> Result<u32> {
        let parent = self.writable_dir(dir)?;
        if !self.fs.sb.has_incompat(INCOMPAT_EXTENTS) {
            return Err(Error::Unsupported("creating files needs the extents feature (ext4)".into()));
        }
        let is_dir = ni.mode & 0xF000 == 0x4000;
        let ino = self.alloc_inode(dir, is_dir)?;
        self.init_inode(ino, &parent, ni.mode, ni.uid, ni.gid, links)?;
        Ok(ino)
    }

    /// Create an empty regular file.
    pub fn create(&mut self, dir: u32, name: &[u8], ni: NewInode) -> Result<u32> {
        validate_name(name)?;
        if self.lookup(dir, name)?.is_some() {
            return Err(Error::Exists);
        }
        let mode = 0x8000 | (ni.mode & 0o7777);
        let ino = self.new_inode(dir, NewInode { mode, ..ni }, 1)?;
        self.add_entry(dir, name, ino, mode)?;
        Ok(ino)
    }

    /// Create a directory.
    pub fn mkdir(&mut self, dir: u32, name: &[u8], ni: NewInode) -> Result<u32> {
        validate_name(name)?;
        if self.lookup(dir, name)?.is_some() {
            return Err(Error::Exists);
        }
        let mode = 0x4000 | (ni.mode & 0o7777);
        let ino = self.new_inode(dir, NewInode { mode, ..ni }, 2)?;
        let bs = self.fs.block_size as usize;
        let goal = self.inode_goal(ino);
        let (p, _) = self.alloc_blocks(goal, 1)?[0];
        self.store_extents(ino, vec![Ext { l: 0, p, len: 1, uninit: false }], Vec::new(), bs as u64)?;
        let iseed = self.dir_iseed(ino)?;
        let tail = self.tail_len();
        let ft = self.has_filetype();
        let b = self.block_mut(p)?;
        b.fill(0);
        b[0..4].copy_from_slice(&ino.to_le_bytes());
        b[4..6].copy_from_slice(&12u16.to_le_bytes());
        b[6] = 1;
        b[7] = if ft { 2 } else { 0 };
        b[8] = b'.';
        b[12..16].copy_from_slice(&dir.to_le_bytes());
        b[16..18].copy_from_slice(&rec_len_to_disk(bs - 12 - tail, bs).to_le_bytes());
        b[18] = 2;
        b[19] = if ft { 2 } else { 0 };
        b[20] = b'.';
        b[21] = b'.';
        if tail > 0 {
            let t = bs - 12;
            b[t + 4..t + 6].copy_from_slice(&12u16.to_le_bytes());
            b[t + 7] = 0xDE;
            if let Some(s) = iseed {
                verify::stamp_dir_leaf(s, b);
            }
        }
        self.add_entry(dir, name, ino, mode)?;
        self.inc_dir_links(dir)?;
        Ok(ino)
    }

    /// Create a symbolic link. Targets under 60 bytes are stored in the
    /// inode ("fast" symlink); longer ones in a data block.
    pub fn symlink(&mut self, dir: u32, name: &[u8], target: &[u8], ni: NewInode) -> Result<u32> {
        validate_name(name)?;
        if target.is_empty() || target.len() >= self.fs.block_size as usize || target.contains(&0) {
            return Err(Error::InvalidName("bad symlink target".into()));
        }
        if self.lookup(dir, name)?.is_some() {
            return Err(Error::Exists);
        }
        let mode = 0xA000 | 0o777;
        let ino = self.new_inode(dir, NewInode { mode, ..ni }, 1)?;
        if target.len() < 60 {
            let (s, ns) = now();
            self.update_inode(ino, |raw| {
                let f = le32(raw, 0x20) & !FL_EXTENTS;
                raw[0x20..0x24].copy_from_slice(&f.to_le_bytes());
                raw[0x28..0x64].fill(0);
                raw[0x28..0x28 + target.len()].copy_from_slice(target);
                raw[0x04..0x08].copy_from_slice(&(target.len() as u32).to_le_bytes());
                put_time(raw, 0x10, 0x88, s, ns);
            })?;
        } else {
            let goal = self.inode_goal(ino);
            let (p, _) = self.alloc_blocks(goal, 1)?[0];
            let mut blk = vec![0u8; self.fs.block_size as usize];
            blk[..target.len()].copy_from_slice(target);
            self.put_data(p, blk)?;
            self.store_extents(ino, vec![Ext { l: 0, p, len: 1, uninit: false }], Vec::new(), target.len() as u64)?;
        }
        self.add_entry(dir, name, ino, mode)?;
        Ok(ino)
    }

    /// Add another name for a non-directory inode.
    pub fn link(&mut self, ino: u32, dir: u32, name: &[u8]) -> Result<()> {
        let inode = self.inode(ino)?;
        if inode.is_dir() {
            return Err(Error::IsADirectory);
        }
        if inode.links_count == 0 {
            return Err(Error::NotFound);
        }
        if inode.links_count >= LINK_MAX {
            return Err(Error::TooManyLinks);
        }
        self.add_entry(dir, name, ino, inode.mode)?;
        self.set_links(ino, inode.links_count + 1)
    }

    /// Free an inode whose last link is gone: blocks, tree, xattr block.
    fn release_inode(&mut self, ino: u32) -> Result<()> {
        let inode = self.inode(ino)?;
        if inode.has_flag(FL_EXTENTS) {
            let (exts, nodes) = self.file_extents(ino)?;
            for e in exts {
                self.free_blocks(e.p, e.len)?;
            }
            for n in nodes {
                self.free_blocks(n, 1)?;
            }
        } else if !(inode.is_symlink() || inode.has_flag(FL_INLINE_DATA)) || inode.blocks_512 > 0 {
            let (data, meta) = self.fs.inode_blocks(&inode)?;
            for b in data.into_iter().chain(meta) {
                self.free_blocks(b, 1)?;
            }
        }
        if inode.file_acl != 0 {
            self.release_xattr_block(inode.file_acl)?;
        }
        let (s, _) = now();
        let extents = inode.has_flag(FL_EXTENTS);
        self.update_inode(ino, |raw| {
            raw[0x1A..0x1C].fill(0); // links
            raw[0x14..0x18].copy_from_slice(&(s as u32).to_le_bytes()); // dtime
            raw[0x04..0x08].fill(0);
            raw[0x6C..0x70].fill(0);
            raw[0x1C..0x20].fill(0);
            raw[0x74..0x76].fill(0);
            raw[0x68..0x6C].fill(0);
            raw[0x76..0x78].fill(0);
            raw[0x28..0x64].fill(0);
            if extents {
                raw[0x28..0x2A].copy_from_slice(&0xF30Au16.to_le_bytes());
                raw[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes());
            }
        })?;
        self.free_inode(ino, inode.is_dir())
    }

    fn release_xattr_block(&mut self, blk: u64) -> Result<()> {
        let seed = self.fs.csum_seed();
        let b = self.block_mut(blk)?;
        if le32(b, 0) != 0xEA02_0000 {
            return corrupt(format!("xattr block {blk} has a bad magic"));
        }
        let refs = le32(b, 4);
        if refs <= 1 {
            return self.free_blocks(blk, 1);
        }
        b[4..8].copy_from_slice(&(refs - 1).to_le_bytes());
        if let Some(seed) = seed {
            b[0x10..0x14].fill(0);
            let c = crate::checksum::crc32c(crate::checksum::crc32c(seed, &blk.to_le_bytes()), b);
            b[0x10..0x14].copy_from_slice(&c.to_le_bytes());
        }
        Ok(())
    }

    /// Drop one link of a non-directory, freeing it on the last one.
    fn drop_link(&mut self, ino: u32) -> Result<()> {
        let n = self.inode(ino)?.links_count;
        if n <= 1 {
            self.release_inode(ino)
        } else {
            self.set_links(ino, n - 1)
        }
    }

    /// Remove a non-directory name.
    pub fn unlink(&mut self, dir: u32, name: &[u8]) -> Result<()> {
        let ino = self.lookup(dir, name)?.ok_or(Error::NotFound)?;
        if self.inode(ino)?.is_dir() {
            return Err(Error::IsADirectory);
        }
        self.remove_entry(dir, name)?;
        self.drop_link(ino)
    }

    fn is_empty_dir(&mut self, ino: u32) -> Result<bool> {
        Ok(self.list_dir(ino)?.is_empty())
    }

    /// Remove an empty directory.
    pub fn rmdir(&mut self, dir: u32, name: &[u8]) -> Result<()> {
        let ino = self.lookup(dir, name)?.ok_or(Error::NotFound)?;
        if !self.inode(ino)?.is_dir() {
            return Err(Error::NotADirectory);
        }
        if !self.is_empty_dir(ino)? {
            return Err(Error::NotEmpty);
        }
        self.remove_entry(dir, name)?;
        self.dec_dir_links(dir)?;
        self.release_inode(ino)
    }

    /// The parent recorded in a directory's ".." entry.
    fn dotdot(&mut self, dir: u32) -> Result<(u64, u64, usize, u32)> {
        let blocks = self.dir_blocks(dir)?;
        let &(lblk, phys) = blocks.first().ok_or_else(|| Error::Corrupt("directory without blocks".into()))?;
        for (off, _, ino, _, n) in self.block_entries(phys)? {
            if n == b".." {
                return Ok((lblk, phys, off, ino));
            }
        }
        corrupt(format!("directory {dir} has no '..' entry"))
    }

    /// Rename `src_dir/name` to `dst_dir/new_name`. With `replace`, an
    /// existing target is removed (POSIX rename); otherwise it is an error.
    pub fn rename(&mut self, src_dir: u32, name: &[u8], dst_dir: u32, new_name: &[u8], replace: bool) -> Result<()> {
        validate_name(new_name)?;
        let ino = self.lookup(src_dir, name)?.ok_or(Error::NotFound)?;
        let inode = self.inode(ino)?;
        let is_dir = inode.is_dir();
        if src_dir == dst_dir && name == new_name {
            return Ok(());
        }
        self.writable_dir(dst_dir)?;
        if is_dir && src_dir != dst_dir {
            // Refuse to move a directory into its own subtree.
            let mut cur = dst_dir;
            for _ in 0..4096 {
                if cur == ino {
                    return Err(Error::InvalidName("cannot move a directory into itself".into()));
                }
                if cur == ROOT_INO {
                    break;
                }
                cur = self.dotdot(cur)?.3;
            }
        }
        if let Some(target) = self.lookup(dst_dir, new_name)? {
            if target == ino {
                // Hard links to the same inode: POSIX says do nothing.
                return Ok(());
            }
            if !replace {
                return Err(Error::Exists);
            }
            let t = self.inode(target)?;
            if t.is_dir() != is_dir {
                return Err(if t.is_dir() { Error::IsADirectory } else { Error::NotADirectory });
            }
            if t.is_dir() {
                if !self.is_empty_dir(target)? {
                    return Err(Error::NotEmpty);
                }
                self.remove_entry(dst_dir, new_name)?;
                self.dec_dir_links(dst_dir)?;
                self.release_inode(target)?;
            } else {
                self.remove_entry(dst_dir, new_name)?;
                self.drop_link(target)?;
            }
        }
        self.add_entry(dst_dir, new_name, ino, inode.mode)?;
        self.remove_entry(src_dir, name)?;
        let (s, ns) = now();
        self.update_inode(ino, |raw| put_time(raw, 0x0C, 0x84, s, ns))?;
        if is_dir && src_dir != dst_dir {
            let (lblk, phys, off, _) = self.dotdot(ino)?;
            self.block_mut(phys)?[off..off + 4].copy_from_slice(&dst_dir.to_le_bytes());
            self.restamp_dir_block(ino, lblk, phys)?;
            self.dec_dir_links(src_dir)?;
            self.inc_dir_links(dst_dir)?;
        }
        Ok(())
    }
}

fn now() -> (i64, u32) {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

/// Attribute changes for `Transaction::set_attr`. `None` leaves a field alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct SetAttr {
    /// Permission bits (the file type is never changed).
    pub perm: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<crate::Timestamp>,
    pub mtime: Option<crate::Timestamp>,
    pub crtime: Option<crate::Timestamp>,
}

impl<'a> Transaction<'a> {
    /// chmod/chown/utimes. ctime is set to now, as the kernel does.
    pub fn set_attr(&mut self, ino: u32, a: SetAttr) -> Result<()> {
        let inode = self.inode(ino)?;
        if inode.links_count == 0 {
            return Err(Error::NotFound);
        }
        let (s, ns) = now();
        self.update_inode(ino, |raw| {
            if let Some(p) = a.perm {
                let mode = (le16(raw, 0) & 0xF000) | (p & 0o7777);
                raw[0..2].copy_from_slice(&mode.to_le_bytes());
            }
            if let Some(u) = a.uid {
                raw[0x02..0x04].copy_from_slice(&(u as u16).to_le_bytes());
                raw[0x78..0x7A].copy_from_slice(&((u >> 16) as u16).to_le_bytes());
            }
            if let Some(g) = a.gid {
                raw[0x18..0x1A].copy_from_slice(&(g as u16).to_le_bytes());
                raw[0x7A..0x7C].copy_from_slice(&((g >> 16) as u16).to_le_bytes());
            }
            if let Some(t) = a.atime {
                put_time(raw, 0x08, 0x8C, t.secs, t.nsecs);
            }
            if let Some(t) = a.mtime {
                put_time(raw, 0x10, 0x88, t.secs, t.nsecs);
            }
            if let Some(t) = a.crtime {
                put_time(raw, 0x90, 0x94, t.secs, t.nsecs);
            }
            put_time(raw, 0x0C, 0x84, s, ns);
        })
    }
}
