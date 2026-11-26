//! MBR and GPT partition table parsing, plus ext superblock probing.

use std::io;

use crate::device::BlockDevice;
use crate::superblock::{Superblock, SUPERBLOCK_OFFSET};
use crate::util::*;

#[derive(Debug, Clone)]
pub struct Partition {
    /// 1-based partition number (GPT entry index, or MBR slot / logical >= 5).
    pub number: u32,
    /// Byte offset on the disk.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
    /// Type: GPT type GUID or "mbr:0xNN".
    pub type_id: String,
    /// GPT partition name (empty for MBR).
    pub name: String,
}

pub const LINUX_FS_GUID: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";

/// Read the partition table of a whole disk.
pub fn read_partitions(dev: &dyn BlockDevice, sector: u64) -> io::Result<Vec<Partition>> {
    let mut mbr = vec![0u8; sector as usize];
    dev.read_exact_at(0, &mut mbr)?;
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Ok(Vec::new());
    }
    let is_gpt = (0..4).any(|i| mbr[0x1BE + i * 16 + 4] == 0xEE);
    if is_gpt {
        if let Some(v) = read_gpt(dev, sector)? {
            return Ok(v);
        }
    }
    read_mbr(dev, sector, &mbr)
}

fn read_gpt(dev: &dyn BlockDevice, sector: u64) -> io::Result<Option<Vec<Partition>>> {
    let mut hdr = vec![0u8; sector as usize];
    dev.read_exact_at(sector, &mut hdr)?;
    if &hdr[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let entries_lba = u64::from(le32(&hdr, 0x48)) | (u64::from(le32(&hdr, 0x4C)) << 32);
    let count = le32(&hdr, 0x50).min(1024) as usize;
    let esz = le32(&hdr, 0x54) as usize;
    if !(128..=4096).contains(&esz) {
        return Ok(None);
    }
    let mut tbl = vec![0u8; (count * esz).div_ceil(sector as usize) * sector as usize];
    dev.read_exact_at(entries_lba * sector, &mut tbl)?;
    let mut out = Vec::new();
    for i in 0..count {
        let e = &tbl[i * esz..(i + 1) * esz];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64::from(le32(e, 0x20)) | (u64::from(le32(e, 0x24)) << 32);
        let last = u64::from(le32(e, 0x28)) | (u64::from(le32(e, 0x2C)) << 32);
        if last < first {
            continue;
        }
        let name_u16: Vec<u16> = (0..36).map(|k| le16(e, 0x38 + k * 2)).take_while(|&c| c != 0).collect();
        out.push(Partition {
            number: i as u32 + 1,
            offset: first * sector,
            len: (last - first + 1) * sector,
            type_id: guid_string(&e[0..16]),
            name: String::from_utf16_lossy(&name_u16),
        });
    }
    Ok(Some(out))
}

fn read_mbr(dev: &dyn BlockDevice, sector: u64, mbr: &[u8]) -> io::Result<Vec<Partition>> {
    let mut out = Vec::new();
    let mut ext_base = None;
    for i in 0..4 {
        let e = &mbr[0x1BE + i * 16..0x1BE + (i + 1) * 16];
        let ptype = e[4];
        let start = u64::from(le32(e, 8));
        let len = u64::from(le32(e, 12));
        if ptype == 0 || len == 0 {
            continue;
        }
        if matches!(ptype, 0x05 | 0x0F | 0x85) {
            ext_base = Some(start);
            continue;
        }
        out.push(Partition {
            number: i as u32 + 1,
            offset: start * sector,
            len: len * sector,
            type_id: format!("mbr:{ptype:#04x}"),
            name: String::new(),
        });
    }
    if let Some(base) = ext_base {
        let mut ebr_lba = base;
        let mut n = 5;
        let mut buf = vec![0u8; sector as usize];
        for _ in 0..128 {
            dev.read_exact_at(ebr_lba * sector, &mut buf)?;
            if buf[510] != 0x55 || buf[511] != 0xAA {
                break;
            }
            let e1 = &buf[0x1BE..0x1CE];
            if e1[4] != 0 && le32(e1, 12) != 0 {
                out.push(Partition {
                    number: n,
                    offset: (ebr_lba + u64::from(le32(e1, 8))) * sector,
                    len: u64::from(le32(e1, 12)) * sector,
                    type_id: format!("mbr:{:#04x}", e1[4]),
                    name: String::new(),
                });
                n += 1;
            }
            let e2 = &buf[0x1CE..0x1DE];
            let next = u64::from(le32(e2, 8));
            if next == 0 {
                break;
            }
            ebr_lba = base + next;
        }
    }
    Ok(out)
}

fn guid_string(g: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        le32(g, 0),
        le16(g, 4),
        le16(g, 6),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

/// Check whether an ext2/3/4 superblock sits at `offset`.
pub fn probe_ext(dev: &dyn BlockDevice, offset: u64) -> Option<Superblock> {
    let mut raw = [0u8; 1024];
    dev.read_exact_at(offset + SUPERBLOCK_OFFSET, &mut raw).ok()?;
    Superblock::parse(&raw).ok()
}
