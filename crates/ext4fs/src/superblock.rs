//! ext2/3/4 superblock parsing.

use crate::error::{corrupt, Error, Result};
use crate::util::*;

pub const SUPERBLOCK_OFFSET: u64 = 1024;
pub const EXT4_MAGIC: u16 = 0xEF53;

// feature_compat
pub const COMPAT_HAS_JOURNAL: u32 = 0x4;
pub const COMPAT_SPARSE_SUPER2: u32 = 0x200;

// feature_incompat
pub const INCOMPAT_COMPRESSION: u32 = 0x1;
pub const INCOMPAT_FILETYPE: u32 = 0x2;
pub const INCOMPAT_RECOVER: u32 = 0x4;
pub const INCOMPAT_JOURNAL_DEV: u32 = 0x8;
pub const INCOMPAT_META_BG: u32 = 0x10;
pub const INCOMPAT_EXTENTS: u32 = 0x40;
pub const INCOMPAT_64BIT: u32 = 0x80;
pub const INCOMPAT_MMP: u32 = 0x100;
pub const INCOMPAT_FLEX_BG: u32 = 0x200;
pub const INCOMPAT_EA_INODE: u32 = 0x400;
pub const INCOMPAT_DIRDATA: u32 = 0x1000;
pub const INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub const INCOMPAT_LARGEDIR: u32 = 0x4000;
pub const INCOMPAT_INLINE_DATA: u32 = 0x8000;
pub const INCOMPAT_ENCRYPT: u32 = 0x10000;
pub const INCOMPAT_CASEFOLD: u32 = 0x20000;

/// Incompatible features this reader understands.
const INCOMPAT_SUPPORTED: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_META_BG
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_MMP
    | INCOMPAT_FLEX_BG
    | INCOMPAT_EA_INODE
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGEDIR
    | INCOMPAT_INLINE_DATA
    | INCOMPAT_ENCRYPT
    | INCOMPAT_CASEFOLD;

// feature_ro_compat
pub const RO_COMPAT_SPARSE_SUPER: u32 = 0x1;
pub const RO_COMPAT_HUGE_FILE: u32 = 0x8;
#[allow(dead_code)]
pub const RO_COMPAT_METADATA_CSUM: u32 = 0x400;

#[derive(Debug, Clone)]
pub struct Superblock {
    pub inodes_count: u32,
    pub blocks_count: u64,
    pub free_blocks_count: u64,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub log_block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub mtime: u32,
    pub wtime: u32,
    pub state: u16,
    pub rev_level: u32,
    pub first_ino: u32,
    pub inode_size: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub volume_name: [u8; 16],
    pub last_mounted: [u8; 64],
    pub journal_inum: u32,
    pub desc_size: u16,
    pub first_meta_bg: u32,
    pub mkfs_time: u32,
    pub backup_bgs: [u32; 2],
}

impl Superblock {
    /// Parse a 1024-byte superblock.
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 1024 {
            return corrupt("short superblock");
        }
        if le16(b, 0x38) != EXT4_MAGIC {
            return corrupt("bad superblock magic (not an ext2/3/4 filesystem)");
        }
        let rev_level = le32(b, 0x4C);
        let (first_ino, inode_size) = if rev_level == 0 {
            (11, 128)
        } else {
            (le32(b, 0x54), le16(b, 0x58))
        };
        let feature_incompat = le32(b, 0x60);
        let is64 = feature_incompat & INCOMPAT_64BIT != 0;
        let hi = |off: usize| if is64 { u64::from(le32(b, off)) << 32 } else { 0 };
        let sb = Superblock {
            inodes_count: le32(b, 0x00),
            blocks_count: u64::from(le32(b, 0x04)) | hi(0x150),
            free_blocks_count: u64::from(le32(b, 0x0C)) | hi(0x158),
            free_inodes_count: le32(b, 0x10),
            first_data_block: le32(b, 0x14),
            log_block_size: le32(b, 0x18),
            blocks_per_group: le32(b, 0x20),
            inodes_per_group: le32(b, 0x28),
            mtime: le32(b, 0x2C),
            wtime: le32(b, 0x30),
            state: le16(b, 0x3A),
            rev_level,
            first_ino,
            inode_size,
            feature_compat: le32(b, 0x5C),
            feature_incompat,
            feature_ro_compat: le32(b, 0x64),
            uuid: b[0x68..0x78].try_into().unwrap(),
            volume_name: b[0x78..0x88].try_into().unwrap(),
            last_mounted: b[0x88..0xC8].try_into().unwrap(),
            journal_inum: le32(b, 0xE0),
            desc_size: le16(b, 0xFE),
            first_meta_bg: le32(b, 0x104),
            mkfs_time: le32(b, 0x108),
            backup_bgs: [le32(b, 0x24C), le32(b, 0x250)],
        };
        sb.validate()?;
        Ok(sb)
    }

    fn validate(&self) -> Result<()> {
        if self.log_block_size > 6 {
            return corrupt(format!("block size 2^{} KiB is invalid", self.log_block_size));
        }
        let bs = self.block_size();
        if self.blocks_per_group == 0 || self.inodes_per_group == 0 {
            return corrupt("zero blocks or inodes per group");
        }
        let isz = u64::from(self.inode_size);
        if isz < 128 || !isz.is_power_of_two() || isz > bs {
            return corrupt(format!("invalid inode size {isz}"));
        }
        if self.feature_incompat & INCOMPAT_64BIT != 0
            && (self.desc_size < 64 || !self.desc_size.is_power_of_two() || u64::from(self.desc_size) > bs)
        {
            return corrupt(format!("invalid group descriptor size {}", self.desc_size));
        }
        if self.blocks_count <= u64::from(self.first_data_block) {
            return corrupt("block count smaller than first data block");
        }
        let unknown = self.feature_incompat & !INCOMPAT_SUPPORTED;
        if unknown != 0 {
            let mut names = Vec::new();
            if unknown & INCOMPAT_COMPRESSION != 0 {
                names.push("compression".to_string());
            }
            if unknown & INCOMPAT_JOURNAL_DEV != 0 {
                names.push("journal_dev (this is an external journal device)".to_string());
            }
            if unknown & INCOMPAT_DIRDATA != 0 {
                names.push("dirdata".to_string());
            }
            let rest = unknown & !(INCOMPAT_COMPRESSION | INCOMPAT_JOURNAL_DEV | INCOMPAT_DIRDATA);
            if rest != 0 {
                names.push(format!("unknown incompat flags {rest:#x}"));
            }
            return Err(Error::Unsupported(names.join(", ")));
        }
        Ok(())
    }

    pub fn block_size(&self) -> u64 {
        1024u64 << self.log_block_size
    }

    pub fn group_count(&self) -> u64 {
        (self.blocks_count - u64::from(self.first_data_block)).div_ceil(u64::from(self.blocks_per_group))
    }

    pub fn desc_size(&self) -> u64 {
        if self.feature_incompat & INCOMPAT_64BIT != 0 {
            u64::from(self.desc_size)
        } else {
            32
        }
    }

    pub fn has_incompat(&self, f: u32) -> bool {
        self.feature_incompat & f != 0
    }
    pub fn has_compat(&self, f: u32) -> bool {
        self.feature_compat & f != 0
    }
    pub fn has_ro_compat(&self, f: u32) -> bool {
        self.feature_ro_compat & f != 0
    }

    /// Volume label as a string (may be empty).
    pub fn label(&self) -> String {
        cstr_lossy(&self.volume_name)
    }

    pub fn last_mounted_path(&self) -> String {
        cstr_lossy(&self.last_mounted)
    }

    pub fn uuid_string(&self) -> String {
        let u = &self.uuid;
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        )
    }

    /// "ext2", "ext3" or "ext4", judged by features, like blkid does.
    pub fn kind(&self) -> &'static str {
        let ext4_only = INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG | INCOMPAT_INLINE_DATA | INCOMPAT_META_BG;
        if self.feature_incompat & ext4_only != 0 || self.feature_ro_compat & !0x7 != 0 {
            "ext4"
        } else if self.has_compat(COMPAT_HAS_JOURNAL) {
            "ext3"
        } else {
            "ext2"
        }
    }

    /// Does block group `g` carry a superblock backup (and thus GDT copy)?
    pub fn group_has_super(&self, g: u64) -> bool {
        if g == 0 {
            return true;
        }
        if self.has_compat(COMPAT_SPARSE_SUPER2) {
            return g == u64::from(self.backup_bgs[0]) || g == u64::from(self.backup_bgs[1]);
        }
        if g <= 1 || !self.has_ro_compat(RO_COMPAT_SPARSE_SUPER) {
            return true;
        }
        if g % 2 == 0 {
            return false;
        }
        is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7)
    }

    /// Feature flags, human readable (for `info` output).
    pub fn feature_names(&self) -> Vec<&'static str> {
        const COMPAT: &[(u32, &str)] = &[
            (0x1, "dir_prealloc"),
            (0x2, "imagic_inodes"),
            (0x4, "has_journal"),
            (0x8, "ext_attr"),
            (0x10, "resize_inode"),
            (0x20, "dir_index"),
            (0x200, "sparse_super2"),
            (0x400, "fast_commit"),
            (0x1000, "orphan_file"),
        ];
        const INCOMPAT: &[(u32, &str)] = &[
            (0x1, "compression"),
            (0x2, "filetype"),
            (0x4, "needs_recovery"),
            (0x8, "journal_dev"),
            (0x10, "meta_bg"),
            (0x40, "extent"),
            (0x80, "64bit"),
            (0x100, "mmp"),
            (0x200, "flex_bg"),
            (0x400, "ea_inode"),
            (0x1000, "dirdata"),
            (0x2000, "metadata_csum_seed"),
            (0x4000, "large_dir"),
            (0x8000, "inline_data"),
            (0x10000, "encrypt"),
            (0x20000, "casefold"),
        ];
        const RO: &[(u32, &str)] = &[
            (0x1, "sparse_super"),
            (0x2, "large_file"),
            (0x8, "huge_file"),
            (0x10, "uninit_bg"),
            (0x20, "dir_nlink"),
            (0x40, "extra_isize"),
            (0x100, "quota"),
            (0x200, "bigalloc"),
            (0x400, "metadata_csum"),
            (0x1000, "read-only"),
            (0x2000, "project"),
            (0x4000, "shared_blocks"),
            (0x8000, "verity"),
            (0x10000, "orphan_present"),
        ];
        let mut v = Vec::new();
        for (set, table) in [(self.feature_compat, COMPAT), (self.feature_incompat, INCOMPAT), (self.feature_ro_compat, RO)] {
            for &(bit, name) in table {
                if set & bit != 0 {
                    v.push(name);
                }
            }
        }
        v
    }
}

fn is_power_of(mut n: u64, base: u64) -> bool {
    while n % base == 0 {
        n /= base;
    }
    n == 1
}
