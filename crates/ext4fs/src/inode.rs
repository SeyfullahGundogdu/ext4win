//! Inode decoding.

use crate::util::*;

pub const ROOT_INO: u32 = 2;

// i_flags
pub const FL_ENCRYPT: u32 = 0x800;
#[allow(dead_code)]
pub const FL_INDEX: u32 = 0x1000;
pub const FL_HUGE_FILE: u32 = 0x40000;
pub const FL_EXTENTS: u32 = 0x80000;
pub const FL_EA_INODE: u32 = 0x200000;
pub const FL_INLINE_DATA: u32 = 0x10000000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    Regular,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
    Unknown,
}

impl FileType {
    pub fn from_mode(mode: u16) -> Self {
        match mode & 0xF000 {
            0x8000 => FileType::Regular,
            0x4000 => FileType::Directory,
            0xA000 => FileType::Symlink,
            0x2000 => FileType::CharDevice,
            0x6000 => FileType::BlockDevice,
            0x1000 => FileType::Fifo,
            0xC000 => FileType::Socket,
            _ => FileType::Unknown,
        }
    }

    /// Directory entry `file_type` byte.
    pub fn from_dirent(t: u8) -> Self {
        match t {
            1 => FileType::Regular,
            2 => FileType::Directory,
            3 => FileType::CharDevice,
            4 => FileType::BlockDevice,
            5 => FileType::Fifo,
            6 => FileType::Socket,
            7 => FileType::Symlink,
            _ => FileType::Unknown,
        }
    }
}

/// Seconds + nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timestamp {
    pub secs: i64,
    pub nsecs: u32,
}

impl Timestamp {
    /// From a Windows FILETIME (100ns ticks since 1601-01-01).
    pub fn from_filetime(ft: u64) -> Timestamp {
        const EPOCH_DIFF: i64 = 11_644_473_600;
        Timestamp { secs: (ft / 10_000_000) as i64 - EPOCH_DIFF, nsecs: ((ft % 10_000_000) * 100) as u32 }
    }

    /// Convert to a Windows FILETIME (100ns ticks since 1601-01-01).
    pub fn to_filetime(self) -> u64 {
        const EPOCH_DIFF: i64 = 11_644_473_600;
        let t = (self.secs + EPOCH_DIFF) as i128 * 10_000_000 + i128::from(self.nsecs / 100);
        t.clamp(0, i128::from(u64::MAX)) as u64
    }
}

#[derive(Debug, Clone)]
pub struct Inode {
    pub ino: u32,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub links_count: u16,
    pub flags: u32,
    pub atime: Timestamp,
    pub ctime: Timestamp,
    pub mtime: Timestamp,
    pub crtime: Option<Timestamp>,
    /// i_blocks in 512-byte units (already scaled for huge_file).
    pub blocks_512: u64,
    pub file_acl: u64,
    pub i_block: [u8; 60],
    pub extra_isize: u16,
    pub(crate) raw: Vec<u8>,
}

impl Inode {
    pub(crate) fn parse(ino: u32, raw: Vec<u8>, block_size: u64, huge_file_feature: bool) -> Inode {
        let b = &raw;
        let extra_isize = if b.len() > 128 { le16(b, 0x80).min((b.len() - 128) as u16) } else { 0 };
        let limit = 128 + usize::from(extra_isize);
        let has = |off: usize| off + 4 <= limit;
        let ts = |base: usize, extra: usize| {
            let mut t = Timestamp { secs: i64::from(le32(b, base) as i32), nsecs: 0 };
            if has(extra) {
                let e = le32(b, extra);
                t.secs += i64::from(e & 3) << 32;
                t.nsecs = e >> 2;
            }
            t
        };
        let flags = le32(b, 0x20);
        let mut blocks_512 = u64::from(le32(b, 0x1C)) | (u64::from(le16(b, 0x74)) << 32);
        if huge_file_feature && flags & FL_HUGE_FILE != 0 {
            blocks_512 *= block_size / 512;
        }
        Inode {
            ino,
            mode: le16(b, 0x00),
            uid: u32::from(le16(b, 0x02)) | (u32::from(le16(b, 0x78)) << 16),
            gid: u32::from(le16(b, 0x18)) | (u32::from(le16(b, 0x7A)) << 16),
            size: u64::from(le32(b, 0x04)) | (u64::from(le32(b, 0x6C)) << 32),
            links_count: le16(b, 0x1A),
            flags,
            atime: ts(0x08, 0x8C),
            ctime: ts(0x0C, 0x84),
            mtime: ts(0x10, 0x88),
            crtime: if has(0x90) { Some(ts(0x90, 0x94)) } else { None },
            blocks_512,
            file_acl: u64::from(le32(b, 0x68)) | (u64::from(le16(b, 0x76)) << 32),
            i_block: b[0x28..0x64].try_into().unwrap(),
            extra_isize,
            raw,
        }
    }

    pub fn file_type(&self) -> FileType {
        FileType::from_mode(self.mode)
    }
    pub fn is_dir(&self) -> bool {
        self.file_type() == FileType::Directory
    }
    pub fn is_symlink(&self) -> bool {
        self.file_type() == FileType::Symlink
    }
    pub fn is_regular(&self) -> bool {
        self.file_type() == FileType::Regular
    }
    pub fn permissions(&self) -> u16 {
        self.mode & 0o7777
    }
    pub fn has_flag(&self, f: u32) -> bool {
        self.flags & f != 0
    }

    /// Look up an extended attribute stored in the inode body.
    pub(crate) fn inline_xattr(&self, name_index: u8, name: &[u8]) -> Option<&[u8]> {
        let raw = &self.raw;
        let start = 128 + usize::from(self.extra_isize);
        if start + 4 > raw.len() || le32(raw, start) != 0xEA02_0000 {
            return None;
        }
        let base = start + 4;
        let mut p = base;
        while p + 16 <= raw.len() {
            if le32(raw, p) == 0 {
                break;
            }
            let name_len = usize::from(raw[p]);
            let idx = raw[p + 1];
            let value_offs = usize::from(le16(raw, p + 2));
            let value_inum = le32(raw, p + 4);
            let value_size = le32(raw, p + 8) as usize;
            let ename = raw.get(p + 16..p + 16 + name_len)?;
            if idx == name_index && ename == name && value_inum == 0 {
                let vs = base + value_offs;
                return raw.get(vs..vs.checked_add(value_size)?);
            }
            p += (16 + name_len + 3) & !3;
        }
        None
    }
}

/// Remove one extended attribute stored in the inode body (ibody), like
/// the removal path of the kernel's ext4_xattr_set_entry: values stored
/// below the removed one move up, their offsets are adjusted, and the entry
/// list is compacted. Returns whether the attribute existed.
pub(crate) fn ibody_remove_xattr(raw: &mut [u8], name_index: u8, name: &[u8]) -> bool {
    use crate::util::{le16, le32};
    let extra = if raw.len() > 128 { usize::from(le16(raw, 0x80)) } else { return false };
    let start = 128 + extra;
    if start + 4 > raw.len() || le32(raw, start) != 0xEA02_0000 {
        return false;
    }
    let base = start + 4; // value offsets are relative to the first entry
    let end = raw.len();
    // Locate entries.
    let mut entries = Vec::new(); // (offset, len)
    let mut p = base;
    while p + 4 <= end && le32(raw, p) != 0 {
        if p + 16 > end {
            return false;
        }
        let nl = usize::from(raw[p]);
        let len = (16 + nl + 3) & !3;
        if p + len > end {
            return false;
        }
        entries.push((p, len));
        p += len;
    }
    let last = p; // terminator position
    let Some(&(here, here_len)) = entries.iter().find(|&&(e, _)| {
        let nl = usize::from(raw[e]);
        raw[e + 1] == name_index && raw.get(e + 16..e + 16 + nl) == Some(name)
    }) else {
        return false;
    };
    let offs = usize::from(le16(raw, here + 2));
    let inum = le32(raw, here + 4);
    let size = le32(raw, here + 8) as usize;
    if inum == 0 && size > 0 {
        let old = (size + 3) & !3;
        // Lowest value offset among entries holding in-inode values.
        let min_offs = entries
            .iter()
            .filter(|&&(e, _)| le32(raw, e + 4) == 0 && le32(raw, e + 8) > 0)
            .map(|&(e, _)| usize::from(le16(raw, e + 2)))
            .min()
            .unwrap_or(offs);
        let first_val = base + min_offs;
        let val = base + offs;
        if val + old <= end && first_val <= val {
            raw.copy_within(first_val..val, first_val + old);
            raw[first_val..first_val + old].fill(0);
            for &(e, _) in &entries {
                let o = usize::from(le16(raw, e + 2));
                if le32(raw, e + 4) == 0 && le32(raw, e + 8) > 0 && o < offs {
                    raw[e + 2..e + 4].copy_from_slice(&((o + old) as u16).to_le_bytes());
                }
            }
        }
    }
    // Drop the entry: move the rest (and the terminator) down.
    raw.copy_within(here + here_len..last + 4, here);
    let new_last = last - here_len;
    raw[new_last + 4..last + 4].fill(0);
    true
}
