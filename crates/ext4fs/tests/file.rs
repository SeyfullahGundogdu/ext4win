//! Phase 4: file data writes (write, truncate, fallocate) on extent files.

use std::io::Read;
use std::sync::Arc;

use ext4fs::{CrashDevice, Error, Ext4, MemDevice};

fn load_image(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.bin.zst", env!("CARGO_MANIFEST_DIR"));
    let f = std::fs::File::open(&path).unwrap();
    let mut dec = ruzstd::StreamingDecoder::new(std::io::BufReader::new(f)).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

fn open_rw(name: &str) -> (Arc<MemDevice>, Ext4) {
    let dev = Arc::new(MemDevice::new(load_image(name)));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    (dev, fs)
}

fn ino(fs: &Ext4, p: &str) -> u32 {
    fs.resolve_path(p.as_bytes()).unwrap()
}

fn content(fs: &Ext4, i: u32) -> Vec<u8> {
    fs.read_all(&fs.read_inode(i).unwrap()).unwrap()
}

fn assert_clean(fs: &Ext4, ctx: &str) {
    let r = fs.check().unwrap();
    assert!(r.is_clean(), "{ctx}: {:#?}", &r.problems[..r.problems.len().min(20)]);
}

/// Independent oracle: ext4-view (verifies extent/inode/dir checksums).
fn oracle(img: Vec<u8>, path: &str) -> Vec<u8> {
    let fs = ext4_view::Ext4::load(Box::new(img)).unwrap_or_else(|e| panic!("ext4-view load: {e}"));
    fs.read(path).unwrap_or_else(|e| panic!("ext4-view read {path}: {e}"))
}

fn closed_image(dev: &MemDevice, fs: Ext4) -> Vec<u8> {
    fs.close().unwrap();
    drop(fs);
    dev.snapshot()
}

fn pattern(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[test]
fn overwrite_in_place() {
    let (dev, fs) = open_rw("test_disk1");
    let f = ino(&fs, "/small_file");
    let mut t = fs.begin().unwrap();
    t.write_file(f, 7, b"WORLD").unwrap();
    fs.commit(t).unwrap();
    assert_eq!(content(&fs, f), b"hello, WORLD!");
    assert_clean(&fs, "overwrite");
    let img = closed_image(&dev, fs);
    assert_eq!(oracle(img, "/small_file"), b"hello, WORLD!");
}

#[test]
fn append_large_file_and_read_back() {
    let (dev, fs) = open_rw("test_disk1");
    let f = ino(&fs, "/empty_file");
    let data = pattern(3 << 20, 1);
    // Several transactions, unaligned chunk sizes.
    let mut off = 0usize;
    for (i, chunk) in data.chunks(777_777).enumerate() {
        let mut t = fs.begin().unwrap();
        t.write_file(f, off as u64, chunk).unwrap();
        fs.commit(t).unwrap();
        off += chunk.len();
        assert_eq!(content(&fs, f), &data[..off], "after chunk {i}");
    }
    let inode = fs.read_inode(f).unwrap();
    assert_eq!(inode.size, data.len() as u64);
    let ext4fs::FileMap::Extents(e) = fs.file_map(&inode).unwrap() else { panic!() };
    eprintln!("3 MiB file -> {} extents", e.len());
    assert!(e.len() <= 8, "too fragmented: {}", e.len());
    assert_clean(&fs, "append");
    let img = closed_image(&dev, fs);
    assert!(oracle(img, "/empty_file") == data, "ext4-view disagrees");
}

#[test]
fn deep_extent_tree_grows_and_shrinks() {
    let (dev, fs) = open_rw("test_disk1");
    let f = ino(&fs, "/empty_file");
    let bs = fs.block_size() as usize;
    let n = 1500usize;
    let mut model = vec![0u8; (2 * n - 1) * bs];
    // Every other block: 1500 separate extents -> 18 leaves -> depth 2 on 1 KiB blocks.
    let mut t = fs.begin().unwrap();
    for k in 0..n {
        let b = pattern(bs, k as u32);
        let off = 2 * k * bs;
        model[off..off + bs].copy_from_slice(&b);
        t.write_file(f, off as u64, &b).unwrap();
    }
    fs.commit(t).unwrap();
    let inode = fs.read_inode(f).unwrap();
    let depth = u16::from_le_bytes([inode.i_block[6], inode.i_block[7]]);
    eprintln!("{n} extents -> tree depth {depth}");
    assert!(depth >= 2, "depth {depth}");
    assert!(content(&fs, f) == model);
    let v = fs.verify_checksums().unwrap();
    eprintln!("extent blocks checksummed: {}", v.extent_blocks);
    assert!(v.extent_blocks > 15 && v.failures.is_empty(), "{:?}", v.failures);
    assert_clean(&fs, "deep tree");
    let img = dev.snapshot();
    assert!(oracle(img, "/empty_file") == model, "ext4-view disagrees on the deep tree");

    // Fill the holes: extents merge, the tree collapses, node blocks are freed.
    let free_before = fs.free_counts().unwrap().0;
    let mut t = fs.begin().unwrap();
    for k in 0..n - 1 {
        let b = pattern(bs, 100_000 + k as u32);
        let off = (2 * k + 1) * bs;
        model[off..off + bs].copy_from_slice(&b);
        t.write_file(f, off as u64, &b).unwrap();
    }
    fs.commit(t).unwrap();
    assert!(content(&fs, f) == model);
    assert_clean(&fs, "holes filled");
    assert!(oracle(dev.snapshot(), "/empty_file") == model);

    // Truncate to 3 blocks: the tree collapses into the inode and every
    // tree block is freed (the checker would report any leak).
    let mut t = fs.begin().unwrap();
    t.truncate(f, 3 * bs as u64).unwrap();
    fs.commit(t).unwrap();
    model.truncate(3 * bs);
    let inode = fs.read_inode(f).unwrap();
    let depth = u16::from_le_bytes([inode.i_block[6], inode.i_block[7]]);
    eprintln!("after truncate: depth {depth}, free blocks {} -> {}", free_before, fs.free_counts().unwrap().0);
    assert_eq!(depth, 0);
    assert_eq!(inode.blocks_512, 3 * (bs as u64 / 512));
    assert!(content(&fs, f) == model);
    assert_clean(&fs, "collapsed tree");
    let img = closed_image(&dev, fs);
    assert!(oracle(img, "/empty_file") == model);
}

#[test]
fn truncate_shrink_and_grow() {
    let (dev, fs) = open_rw("test_disk1");
    let f = ino(&fs, "/empty_file");
    let data = pattern(50_000, 7);
    let mut t = fs.begin().unwrap();
    t.write_file(f, 0, &data).unwrap();
    fs.commit(t).unwrap();
    let free_full = fs.free_counts().unwrap().0;

    let mut t = fs.begin().unwrap();
    t.truncate(f, 10_500).unwrap(); // mid-block
    fs.commit(t).unwrap();
    assert_eq!(content(&fs, f), &data[..10_500]);
    assert!(fs.free_counts().unwrap().0 > free_full);
    // Grow again: the old tail must read as zeros, not old data.
    let mut t = fs.begin().unwrap();
    t.truncate(f, 30_000).unwrap();
    fs.commit(t).unwrap();
    let c = content(&fs, f);
    assert_eq!(&c[..10_500], &data[..10_500]);
    assert!(c[10_500..].iter().all(|&b| b == 0), "grown region not zero");
    // Writing past EOF leaves a zero gap too.
    let mut t = fs.begin().unwrap();
    t.write_file(f, 40_000, b"end").unwrap();
    fs.commit(t).unwrap();
    let c = content(&fs, f);
    assert_eq!(c.len(), 40_003);
    assert!(c[10_500..40_000].iter().all(|&b| b == 0));
    assert_clean(&fs, "truncate");
    let mut t = fs.begin().unwrap();
    t.truncate(f, 0).unwrap();
    fs.commit(t).unwrap();
    assert_eq!(content(&fs, f), b"");
    assert_eq!(fs.read_inode(f).unwrap().blocks_512, 0);
    assert_clean(&fs, "truncate to zero");
    let img = closed_image(&dev, fs);
    assert_eq!(oracle(img, "/empty_file"), b"");
}

#[test]
fn fallocate_and_unwritten_conversion() {
    let (dev, fs) = open_rw("test_disk1");
    let f = ino(&fs, "/empty_file");
    let mut t = fs.begin().unwrap();
    t.fallocate(f, 0, 64 * 1024, false).unwrap();
    fs.commit(t).unwrap();
    assert_eq!(content(&fs, f), vec![0u8; 65536]);
    // Write into the middle: splits the unwritten extent in three.
    let mut t = fs.begin().unwrap();
    t.write_file(f, 20_000, b"inside").unwrap();
    fs.commit(t).unwrap();
    let mut model = vec![0u8; 65536];
    model[20_000..20_006].copy_from_slice(b"inside");
    assert_eq!(content(&fs, f), model);
    let inode = fs.read_inode(f).unwrap();
    let ext4fs::FileMap::Extents(e) = fs.file_map(&inode).unwrap() else { panic!() };
    eprintln!("after write into unwritten range: {e:?}");
    assert_eq!(e.iter().filter(|x| x.uninit).count(), 2);
    // KEEP_SIZE preallocation beyond EOF does not change the size.
    let mut t = fs.begin().unwrap();
    t.fallocate(f, 65536, 32 * 1024, true).unwrap();
    fs.commit(t).unwrap();
    assert_eq!(fs.read_inode(f).unwrap().size, 65536);
    assert_clean(&fs, "fallocate");
    let img = closed_image(&dev, fs);
    assert_eq!(oracle(img, "/empty_file"), model);
}

#[test]
fn random_writes_and_truncates_match_model_and_ext4_view() {
    random_ops(false);
}

/// With preallocation too. ext4-view 0.9.3 ignores the "unwritten" bit of
/// extents (it reads the raw blocks instead of zeros), so it cannot be the
/// oracle here; the model and fsck-lite still check everything.
#[test]
fn random_ops_with_fallocate_match_model() {
    random_ops(true);
}

fn random_ops(with_fallocate: bool) {
    let (dev, fs) = open_rw("test_disk1");
    let files = [ino(&fs, "/empty_file"), ino(&fs, "/small_file")];
    let mut models: Vec<Vec<u8>> = files.iter().map(|&f| content(&fs, f)).collect();
    let mut rng = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n.max(1)
    };
    for round in 0..300 {
        let mut t = fs.begin().unwrap();
        for _ in 0..1 + next(3) {
            let k = next(2) as usize;
            let (f, m) = (files[k], &mut models[k]);
            let op = if with_fallocate { next(10) } else { next(8) };
            match op {
                0..=5 => {
                    let off = next(600_000) as usize;
                    let len = 1 + next(20_000) as usize;
                    let d = pattern(len, round * 10 + k as u32);
                    t.write_file(f, off as u64, &d).unwrap();
                    if m.len() < off + len {
                        m.resize(off + len, 0);
                    }
                    m[off..off + len].copy_from_slice(&d);
                }
                6..=7 => {
                    let n = next(650_000) as usize;
                    t.truncate(f, n as u64).unwrap();
                    m.resize(n, 0);
                }
                _ => {
                    let off = next(600_000);
                    let len = 1 + next(40_000);
                    let keep = next(2) == 0;
                    t.fallocate(f, off, len, keep).unwrap();
                    if !keep && (m.len() as u64) < off + len {
                        m.resize((off + len) as usize, 0);
                    }
                }
            }
        }
        fs.commit(t).unwrap();
        for (k, &f) in files.iter().enumerate() {
            assert!(content(&fs, f) == models[k], "round {round}: file {k} differs from model");
        }
        if round % 60 == 59 {
            assert_clean(&fs, &format!("round {round}"));
        }
    }
    assert_clean(&fs, "after random ops");
    let img = closed_image(&dev, fs);
    if !with_fallocate {
        let o = oracle(img.clone(), "/empty_file");
        if o != models[0] {
            let fs = Ext4::open(Arc::new(img.clone())).unwrap();
            let inode = fs.read_inode(files[0]).unwrap();
            let ext4fs::FileMap::Extents(e) = fs.file_map(&inode).unwrap() else { panic!() };
            let first = o.iter().zip(models[0].iter()).position(|(a, b)| a != b);
            let bs = fs.block_size() as usize;
            panic!(
                "ext4-view len {} vs model {}; first diff at {:?} (block {:?}); size {}; depth {}; extents ({}): {:?}",
                o.len(), models[0].len(), first, first.map(|x| x / bs), inode.size,
                u16::from_le_bytes([inode.i_block[6], inode.i_block[7]]), e.len(),
                e.iter().filter(|x| first.is_some_and(|f| (f / bs) as u64 >= x.logical.saturating_sub(2) && ((f / bs) as u64) < x.logical + x.len + 2)).collect::<Vec<_>>()
            );
        }
        assert!(oracle(img, "/small_file") == models[1]);
    }
}

#[test]
fn append_is_crash_safe() {
    let img = load_image("test_disk1");
    let data = pattern(200_000, 3);
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            let f = fs.resolve_path(b"/empty_file").unwrap();
            if let Ok(mut t) = fs.begin() {
                if t.write_file(f, 0, &data).is_ok() {
                    let _ = fs.commit(t);
                }
            }
            let _ = fs.close();
        }
        dev
    };
    let w = run(usize::MAX).write_count();
    let mut seen = Vec::new();
    for n in 0..=w {
        for keep_all in [true, false] {
            let mut flip = false;
            let out = run(n).power_loss(|_| {
                flip = !flip;
                keep_all || flip
            });
            let fs = Ext4::open(Arc::new(out)).unwrap();
            let c = content(&fs, fs.resolve_path(b"/empty_file").unwrap());
            let state = if c.is_empty() {
                0
            } else if c == data {
                1
            } else {
                panic!("crash {n}: torn append ({} bytes)", c.len())
            };
            assert_clean(&fs, &format!("crash {n} keep_all={keep_all}"));
            seen.push(state);
        }
    }
    eprintln!("{w} writes; states: {seen:?}");
    assert!(seen.contains(&0) && seen.contains(&1));
}

/// ext3-style block-mapped files: writes go through the indirect map
/// (direct, single, double indirect), and the result must be clean.
#[test]
fn block_mapped_files_on_ext3() {
    let (dev, fs) = open_rw("test_disk_ext3");
    let f = ino(&fs, "/medium_dir/5");
    assert!(!fs.read_inode(f).unwrap().has_flag(0x80000), "expected a block-mapped file");
    let bs = fs.block_size() as usize;
    // Grow across direct (12) and single-indirect (256 at 1 KiB) into
    // double-indirect territory, with a hole in the middle.
    let a = pattern(20 * bs, 11);
    let b = pattern(5000, 12);
    let far = (12 + 256 + 300) * bs;
    let mut t = fs.begin().unwrap();
    t.write_file(f, 0, &a).unwrap();
    t.write_file(f, far as u64, &b).unwrap();
    fs.commit(t).unwrap();
    let mut model = a.clone();
    model.resize(far, 0);
    model.extend_from_slice(&b);
    assert!(content(&fs, f) == model);
    assert!(!fs.read_inode(f).unwrap().has_flag(0x80000), "must stay block-mapped");
    assert_clean(&fs, "ext3 grow");
    // Shrink back below the indirect blocks: they must all be freed.
    let mut t = fs.begin().unwrap();
    t.truncate(f, 7 * bs as u64 + 3).unwrap();
    fs.commit(t).unwrap();
    model.truncate(7 * bs + 3);
    assert!(content(&fs, f) == model);
    let i = fs.read_inode(f).unwrap();
    let acl = u64::from(i.file_acl != 0); // an xattr block counts too
    eprintln!("after truncate: i_blocks {}, xattr block {}", i.blocks_512, i.file_acl);
    assert_eq!(i.blocks_512, (8 + acl) * (bs as u64 / 512));
    assert_clean(&fs, "ext3 shrink");
    // fallocate is not possible without extents (EOPNOTSUPP in the kernel).
    let mut t = fs.begin().unwrap();
    assert!(matches!(t.fallocate(f, 0, 10, false), Err(Error::Unsupported(_))));
    drop(t);
    // New files and directories on ext3 are block-mapped too.
    let ni = ext4fs::NewInode { mode: 0o644, uid: 0, gid: 0 };
    let mut t = fs.begin().unwrap();
    let d = t.mkdir(ext4fs::ROOT_INO, b"ext3dir", ext4fs::NewInode { mode: 0o755, ..ni }).unwrap();
    let g = t.create(d, b"newfile", ni).unwrap();
    t.write_file(g, 0, &pattern(100_000, 13)).unwrap();
    t.unlink(ino(&fs, "/medium_dir"), b"7").unwrap();
    fs.commit(t).unwrap();
    assert!(!fs.read_inode(g).unwrap().has_flag(0x80000));
    assert_eq!(content(&fs, g), pattern(100_000, 13));
    assert_clean(&fs, "ext3 create");
    let img = closed_image(&dev, fs);
    assert!(oracle(img.clone(), "/medium_dir/5") == model);
    assert_eq!(oracle(img, "/ext3dir/newfile"), pattern(100_000, 13));
}

#[test]
fn sparse_file_beyond_4_gib() {
    for name in ["test_disk1", "test_disk_ext3"] {
        let (dev, fs) = open_rw(name);
        let ro_before = fs.superblock().feature_ro_compat;
        let f = ino(&fs, if name == "test_disk1" { "/empty_file" } else { "/medium_dir/9" });
        let off: u64 = 5 << 30; // 5 GiB
        let mut t = fs.begin().unwrap();
        t.write_file(f, off, b"far away").unwrap();
        fs.commit(t).unwrap();
        let i = fs.read_inode(f).unwrap();
        assert_eq!(i.size, off + 8, "{name}");
        let map = fs.file_map(&i).unwrap();
        let mut buf = vec![0xFFu8; 4096];
        let n = fs.read_at(&i, &map, off - 4000, &mut buf).unwrap();
        assert_eq!(n, 4008);
        assert!(buf[..4000].iter().all(|&b| b == 0), "{name}: hole not zero");
        assert_eq!(&buf[4000..4008], b"far away");
        assert_clean(&fs, &format!("{name} sparse 5 GiB"));
        let img = closed_image(&dev, fs);
        let fs = Ext4::open(Arc::new(img)).unwrap();
        eprintln!("{name}: ro_compat {ro_before:#x} -> {:#x}, i_blocks {}", fs.superblock().feature_ro_compat, i.blocks_512);
        assert!(fs.superblock().has_ro_compat(0x2), "{name}: large_file not set");
    }
}

#[test]
fn large_file_feature_is_set_on_first_big_file() {
    let mut img = load_image("test_disk_ext3");
    let ro = u32::from_le_bytes(img[1024 + 0x64..1024 + 0x68].try_into().unwrap()) & !0x2;
    img[1024 + 0x64..1024 + 0x68].copy_from_slice(&ro.to_le_bytes());
    let dev = Arc::new(MemDevice::new(img));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    assert!(!fs.superblock().has_ro_compat(0x2));
    let f = ino(&fs, "/medium_dir/9");
    let mut t = fs.begin().unwrap();
    t.write_file(f, 3 << 30, b"x").unwrap();
    fs.commit(t).unwrap();
    let img = closed_image(&dev, fs);
    let fs = Ext4::open(Arc::new(img)).unwrap();
    assert!(fs.superblock().has_ro_compat(0x2), "large_file must be set by a 3 GiB file");
    assert_clean(&fs, "after large_file");
}

/// Build an inline-data file in a copy of test_disk1 exactly as the kernel
/// lays it out (INCOMPAT_INLINE_DATA, EXT4_INLINE_DATA_FL, bytes in i_block,
/// a "system.data" ibody xattr), plus an unrelated "user.keep" xattr that
/// must survive the conversion.
fn inline_image() -> (Vec<u8>, u32) {
    let mut img = load_image("test_disk1");
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    let ino = fs.resolve_path(b"/empty_file").unwrap();
    let (blk, off) = fs.inode_location(ino).unwrap();
    let seed = fs.csum_seed().unwrap();
    let bs = fs.block_size() as usize;
    let isz = fs.superblock().inode_size as usize;
    drop(fs);
    let at = blk as usize * bs + off;
    let raw = &mut img[at..at + isz];
    let flags = (u32::from_le_bytes(raw[0x20..0x24].try_into().unwrap()) & !0x80000) | 0x1000_0000;
    raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
    raw[0x28..0x64].fill(0);
    raw[0x28..0x2F].copy_from_slice(b"inline!");
    raw[0x04..0x08].copy_from_slice(&7u32.to_le_bytes());
    let extra = u16::from_le_bytes([raw[0x80], raw[0x81]]) as usize;
    let start = 128 + extra;
    let base = start + 4;
    raw[start..isz].fill(0);
    raw[start..start + 4].copy_from_slice(&0xEA02_0000u32.to_le_bytes());
    // entry 1: system.data, empty value
    let e1 = base;
    raw[e1] = 4;
    raw[e1 + 1] = 7;
    raw[e1 + 16..e1 + 20].copy_from_slice(b"data");
    // entry 2: user.keep = "value", value stored at the end of the ibody
    let e2 = e1 + 20;
    let voff = isz - 8 - base;
    raw[e2] = 4;
    raw[e2 + 1] = 1;
    raw[e2 + 2..e2 + 4].copy_from_slice(&(voff as u16).to_le_bytes());
    raw[e2 + 8..e2 + 12].copy_from_slice(&5u32.to_le_bytes());
    raw[e2 + 16..e2 + 20].copy_from_slice(b"keep");
    raw[base + voff..base + voff + 5].copy_from_slice(b"value");
    ext4fs::verify::stamp_inode(seed, ino, raw);
    // Superblock: INCOMPAT_INLINE_DATA.
    let sb = &mut img[1024..2048];
    let inc = u32::from_le_bytes(sb[0x60..0x64].try_into().unwrap()) | 0x8000;
    sb[0x60..0x64].copy_from_slice(&inc.to_le_bytes());
    ext4fs::verify::stamp_superblock(sb);
    (img, ino)
}

/// "user.keep"'s value as stored in the raw inode, if present.
fn keep_xattr(img: &[u8], ino: u32) -> Option<Vec<u8>> {
    let fs = Ext4::open(Arc::new(img.to_vec())).unwrap();
    let (blk, off) = fs.inode_location(ino).unwrap();
    let at = blk as usize * fs.block_size() as usize + off;
    let raw = &img[at..at + fs.superblock().inode_size as usize];
    let extra = u16::from_le_bytes([raw[0x80], raw[0x81]]) as usize;
    let base = 128 + extra + 4;
    let mut p = base;
    while u32::from_le_bytes(raw[p..p + 4].try_into().unwrap()) != 0 {
        let nl = raw[p] as usize;
        if raw[p + 1] == 1 && &raw[p + 16..p + 16 + nl] == b"keep" {
            let vo = u16::from_le_bytes([raw[p + 2], raw[p + 3]]) as usize;
            let vs = u32::from_le_bytes(raw[p + 8..p + 12].try_into().unwrap()) as usize;
            return Some(raw[base + vo..base + vo + vs].to_vec());
        }
        if raw[p + 1] == 7 && &raw[p + 16..p + 16 + nl] == b"data" {
            panic!("system.data still present");
        }
        p += (16 + nl + 3) & !3;
    }
    None
}

#[test]
fn inline_data_file_is_converted_on_write() {
    let (img, ino) = inline_image();
    // The synthetic inline file reads back and checks clean.
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    assert_eq!(content(&fs, ino), b"inline!");
    assert_clean(&fs, "synthetic inline file");
    drop(fs);
    let dev = Arc::new(MemDevice::new(img));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    let mut t = fs.begin().unwrap();
    t.write_file(ino, 7, b" and more").unwrap();
    fs.commit(t).unwrap();
    assert_eq!(content(&fs, ino), b"inline! and more");
    let i = fs.read_inode(ino).unwrap();
    assert!(!i.has_flag(0x1000_0000) && i.has_flag(0x80000), "now extent-mapped");
    assert_clean(&fs, "after inline conversion");
    let out = closed_image(&dev, fs);
    assert_eq!(keep_xattr(&out, ino).as_deref(), Some(&b"value"[..]), "other xattr lost");
}
