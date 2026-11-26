//! Directory entry parsing. htree (dir_index) directories are read
//! linearly: their index nodes look like empty entries to a linear reader.

use crate::inode::FileType;
use crate::util::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub inode: u32,
    /// Raw name bytes (usually UTF-8, but Linux does not enforce it).
    pub name: Vec<u8>,
    /// Type from the directory entry; `Unknown` without the filetype feature.
    pub file_type: FileType,
}

impl DirEntry {
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
}

/// Decode ext4's rec_len (handles 64 KiB blocks).
fn rec_len(raw: u16, block_size: u64) -> usize {
    let len = u64::from(raw);
    if block_size < 65536 {
        return len as usize;
    }
    if raw == 65535 || raw == 0 {
        return block_size as usize;
    }
    ((len & 65532) | ((len & 3) << 16)) as usize
}

/// Parse entries in one directory block (or inline-data region).
pub fn parse_block(b: &[u8], has_filetype: bool, block_size: u64, out: &mut Vec<DirEntry>) {
    let mut off = 0usize;
    while off + 8 <= b.len() {
        let inode = le32(b, off);
        let rl = rec_len(le16(b, off + 4), block_size);
        let (name_len, ftype) = if has_filetype {
            (usize::from(b[off + 6]), b[off + 7])
        } else {
            (usize::from(le16(b, off + 6)), 0)
        };
        if rl < 8 || off + rl > b.len() {
            break; // corrupt block: keep what we have
        }
        if inode != 0 && name_len > 0 && 8 + name_len <= rl {
            out.push(DirEntry {
                inode,
                name: b[off + 8..off + 8 + name_len].to_vec(),
                file_type: FileType::from_dirent(ftype),
            });
        }
        off += rl;
    }
}
