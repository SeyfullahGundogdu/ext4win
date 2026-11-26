//! Robustness: corrupt random metadata bytes and make sure the reader
//! returns errors instead of panicking, hanging, or allocating wildly.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ext4fs::{BlockDevice, Ext4};

fn load_image(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.bin.zst", env!("CARGO_MANIFEST_DIR"));
    let f = std::fs::File::open(&path).unwrap();
    let mut dec = ruzstd::StreamingDecoder::new(std::io::BufReader::new(f)).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

/// The base image with some bytes replaced.
struct Patched {
    base: Arc<Vec<u8>>,
    patch: HashMap<u64, u8>,
}

impl BlockDevice for Patched {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.base.read_exact_at(offset, buf)?;
        if !self.patch.is_empty() {
            for (i, b) in buf.iter_mut().enumerate() {
                if let Some(&p) = self.patch.get(&(offset + i as u64)) {
                    *b = p;
                }
            }
        }
        Ok(())
    }
    fn len(&self) -> u64 {
        self.base.len() as u64
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

/// Walk the whole tree by inode (not by path), bounded, touching every API.
fn walk_all(fs: &Ext4) {
    let mut seen = HashSet::new();
    let mut stack = vec![ext4fs::ROOT_INO];
    let mut budget = 50_000;
    let mut buf = vec![0u8; 64 * 1024];
    while let Some(ino) = stack.pop() {
        if !seen.insert(ino) || budget == 0 {
            continue;
        }
        budget -= 1;
        let Ok(inode) = fs.read_inode(ino) else { continue };
        if inode.is_dir() {
            if let Ok(ents) = fs.read_dir(&inode) {
                stack.extend(ents.iter().map(|e| e.inode));
            }
        } else if inode.is_symlink() {
            let _ = fs.read_link(&inode);
        } else if let Ok(map) = fs.file_map(&inode) {
            let _ = fs.read_at(&inode, &map, 0, &mut buf);
            let _ = fs.read_at(&inode, &map, inode.size.saturating_sub(10), &mut buf);
            let _ = fs.read_at(&inode, &map, u64::MAX - 5, &mut buf);
        }
    }
    for p in ["/", "/dir1/dir2/sym_abs_dir", "/sym_loop_a", "/big_dir/42", "/small_file"] {
        let _ = fs.resolve_path(p.as_bytes());
    }
}

fn fuzz(name: &str, region: u64, rounds: u32, flips: u32) {
    // EXT4FS_FUZZ_SCALE=N runs N times as many rounds (default 1).
    let scale: u32 = std::env::var("EXT4FS_FUZZ_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let rounds = rounds * scale.max(1);
    let base = Arc::new(load_image(name));
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ region);
    let mut opened = 0;
    let mut slowest = Duration::ZERO;
    for round in 0..rounds {
        let mut patch = HashMap::new();
        for _ in 0..flips {
            let off = rng.next() % region;
            let val = match rng.next() % 4 {
                0 => 0,
                1 => 0xFF,
                _ => (rng.next() & 0xFF) as u8,
            };
            patch.insert(off, val);
        }
        let dev: Arc<dyn BlockDevice> = Arc::new(Patched { base: base.clone(), patch });
        let t = Instant::now();
        let r = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(fs) = Ext4::open(dev) {
                walk_all(&fs);
                true
            } else {
                false
            }
        }));
        let el = t.elapsed();
        slowest = slowest.max(el);
        match r {
            Ok(true) => opened += 1,
            Ok(false) => {}
            Err(_) => panic!("{name}: panic in round {round}"),
        }
        assert!(el < Duration::from_secs(20), "{name}: round {round} took {el:?}");
    }
    eprintln!("{name}: {rounds} rounds, {opened} opened despite corruption, slowest {slowest:?}");
}

#[test]
fn fuzz_ext4_metadata() {
    // flex_bg packs all inode tables, bitmaps and early directories near the start.
    fuzz("test_disk1", 6 << 20, 150, 40);
}

#[test]
fn fuzz_ext2_metadata() {
    fuzz("test_disk_ext2", 2 << 20, 150, 40);
}

#[test]
fn fuzz_journal_image() {
    // Includes the journal superblock/log region at the start of a 4K-block image.
    fuzz("test_disk_4k_block_journal", 8 << 20, 100, 40);
}

#[test]
fn fuzz_superblock_only() {
    // Concentrated hits on superblock + group descriptors.
    fuzz("test_disk1", 4096, 300, 6);
}
