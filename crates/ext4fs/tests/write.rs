//! Phase 2 write tests: journaled transactions, recovery, crash safety.
//!
//! The "operation" used throughout changes two different metadata blocks
//! that must change together: it renames `/dir1/dir2` to `/dir1/dirX`
//! (a directory block) and sets a marker mtime on `/small_file` (an inode
//! table block). After any crash, both changes or neither must be visible.

use std::io::Read;
use std::sync::Arc;

use ext4fs::{BlockDevice, CrashDevice, Error, Ext4, FileMap, MemDevice, OpenOptions};

const MARK: u32 = 0x5EED_0000;

fn load_image(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.bin.zst", env!("CARGO_MANIFEST_DIR"));
    let f = std::fs::File::open(&path).unwrap();
    let mut dec = ruzstd::StreamingDecoder::new(std::io::BufReader::new(f)).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

/// Physical block and in-block offset of directory entry `name` in `dir`.
fn find_dirent(fs: &Ext4, dir: &str, name: &[u8]) -> (u64, usize) {
    let ino = fs.resolve_path(dir.as_bytes()).unwrap();
    let inode = fs.read_inode(ino).unwrap();
    let FileMap::Extents(exts) = fs.file_map(&inode).unwrap() else { panic!("inline dir") };
    let bs = fs.block_size() as usize;
    let mut buf = vec![0u8; bs];
    for e in exts {
        for i in 0..e.len {
            let blk = e.physical + i;
            read_block(fs, blk, &mut buf);
            let mut off = 0;
            while off + 8 <= bs {
                let rec = u16::from_le_bytes([buf[off + 4], buf[off + 5]]) as usize;
                let nlen = buf[off + 6] as usize;
                if rec < 8 {
                    break;
                }
                if &buf[off + 8..off + 8 + nlen] == name {
                    return (blk, off);
                }
                off += rec;
            }
        }
    }
    panic!("{dir}: no entry {:?}", String::from_utf8_lossy(name));
}

fn read_block(fs: &Ext4, blk: u64, buf: &mut [u8]) {
    // Raw block read through the device registered for this test.
    let bs = fs.block_size();
    fs_device(fs).read_exact_at(blk * bs, buf).unwrap();
}

thread_local! {
    /// Crash images whose journal held a committed transaction.
    static DIRTY_SEEN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DEV: std::cell::RefCell<Option<Arc<dyn BlockDevice>>> = const { std::cell::RefCell::new(None) };
}
fn fs_device(_fs: &Ext4) -> Arc<dyn BlockDevice> {
    DEV.with(|d| d.borrow().clone().expect("device registered"))
}
fn register(dev: Arc<dyn BlockDevice>) {
    DEV.with(|d| *d.borrow_mut() = Some(dev));
}

/// The two-block operation.
fn apply_op(fs: &Ext4) -> ext4fs::Result<()> {
    let (blk, off) = find_dirent(fs, "/dir1", b"dir2");
    let dir1 = fs.resolve_path(b"/dir1")?;
    let small = fs.resolve_path(b"/small_file")?;
    let mut t = fs.begin()?;
    t.block_mut(blk)?[off + 8..off + 12].copy_from_slice(b"dirX");
    t.restamp_dir_leaf(dir1, blk)?;
    t.update_inode(small, |raw| raw[0x10..0x14].copy_from_slice(&MARK.to_le_bytes()))?;
    fs.commit(t)
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum State {
    Old,
    New,
}

/// Which state does this image show (with journal replay, like a mount)?
fn state_of(fs: &Ext4) -> State {
    let dir1 = fs.read_inode(fs.resolve_path(b"/dir1").unwrap()).unwrap();
    let names: Vec<Vec<u8>> = fs.read_dir(&dir1).unwrap().into_iter().map(|e| e.name).collect();
    let renamed = names.iter().any(|n| n == b"dirX");
    let original = names.iter().any(|n| n == b"dir2");
    assert!(renamed != original, "directory shows both/neither names: {names:?}");
    let small = fs.read_inode(fs.resolve_path(b"/small_file").unwrap()).unwrap();
    let marked = small.mtime.secs as u32 == MARK;
    assert_eq!(renamed, marked, "TORN: rename={renamed} but mtime-mark={marked}");
    if renamed {
        State::New
    } else {
        State::Old
    }
}

fn assert_checksums_clean(fs: &Ext4, ctx: &str) {
    let r = fs.verify_checksums().unwrap();
    assert!(r.failures.is_empty(), "{ctx}: {:?}", &r.failures[..r.failures.len().min(10)]);
}

/// Independent oracle: ext4-view must load the image and agree on dir1.
fn oracle_dir1(img: &[u8]) -> Vec<String> {
    let fs = ext4_view::Ext4::load(Box::new(img.to_vec())).expect("ext4-view loads image");
    let mut v: Vec<String> = fs
        .read_dir("/dir1")
        .unwrap()
        .map(|e| e.unwrap().file_name().as_str().unwrap().to_string())
        .filter(|n| n != "." && n != "..")
        .collect();
    v.sort();
    v
}

fn ro(img: Vec<u8>) -> (Ext4, Arc<dyn BlockDevice>) {
    let dev: Arc<dyn BlockDevice> = Arc::new(img);
    register(dev.clone());
    (Ext4::open(dev.clone()).unwrap(), dev)
}

#[test]
fn open_rw_and_close_cleanly() {
    let img = load_image("test_disk1");
    let before = Ext4::open(Arc::new(img.clone())).unwrap().superblock().clone();
    let dev = Arc::new(MemDevice::new(img));
    {
        let fs = Ext4::open_rw(dev.clone()).unwrap();
        assert!(fs.is_writable());
        // While mounted the on-disk flags say "in use".
        let live = Ext4::open(Arc::new(dev.snapshot())).unwrap();
        assert!(live.journal_report().needed_recovery);
        assert_eq!(live.superblock().state & 1, 0);
        fs.close().unwrap();
    }
    let out = dev.snapshot();
    let (fs, _) = ro(out.clone());
    let sb = fs.superblock();
    assert!(!fs.journal_report().needed_recovery);
    assert_eq!(sb.state, before.state);
    assert_eq!(sb.feature_incompat, before.feature_incompat);
    assert_checksums_clean(&fs, "after close");
    assert_eq!(oracle_dir1(&out), vec!["dir2"]);
}

#[test]
fn commit_is_visible_and_valid() {
    let dev = Arc::new(MemDevice::new(load_image("test_disk1")));
    register(dev.clone());
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    assert_eq!(state_of(&fs), State::Old);
    apply_op(&fs).unwrap();
    // Visible immediately through the same handle (cache updated).
    assert_eq!(state_of(&fs), State::New);
    fs.close().unwrap();
    drop(fs);

    let out = dev.snapshot();
    let (fs, _) = ro(out.clone());
    assert_eq!(state_of(&fs), State::New);
    assert!(!fs.journal_report().needed_recovery);
    assert_checksums_clean(&fs, "after commit");
    assert_eq!(oracle_dir1(&out), vec!["dirX"]);
    // Paths through the renamed directory still resolve, symlinks included.
    let ino = fs.resolve_path(b"/dir1/dirX/sym_rel").unwrap();
    assert_eq!(fs.read_all(&fs.read_inode(ino).unwrap()).unwrap(), b"hello, world!");
    let view = ext4_view::Ext4::load(Box::new(out)).unwrap();
    assert_eq!(view.read("/dir1/dirX/sym_rel").unwrap(), b"hello, world!");
}

/// Run open_rw + op + close on a crashing device; return the device.
fn run_crashing(img: &[u8], crash_at: usize) -> Arc<CrashDevice> {
    let dev = Arc::new(CrashDevice::new(img.to_vec(), crash_at));
    register(dev.clone());
    if let Ok(fs) = Ext4::open_rw(dev.clone()) {
        let _ = apply_op(&fs);
        let _ = fs.close();
    }
    dev
}

/// Check one post-crash image: consistent before and after recovery, and
/// recovery by us agrees with what a read-only (replaying) view shows.
fn check_crash_image(img: Vec<u8>, ctx: &str) -> State {
    let (fs, _) = ro(img.clone());
    let seen = state_of(&fs);
    let journal_dirty = fs.journal_report().transactions > 0;
    assert_checksums_clean(&fs, ctx);
    drop(fs);
    // Independent JBD2 implementation replays *our* journal as-is.
    let want = if seen == State::New { "dirX" } else { "dir2" };
    assert_eq!(oracle_dir1(&img), vec![want], "{ctx}: ext4-view replay of our journal disagrees (dirty={journal_dirty})");
    if journal_dirty {
        DIRTY_SEEN.with(|c| c.set(c.get() + 1));
    }

    let dev = Arc::new(MemDevice::new(img));
    register(dev.clone());
    let fs = Ext4::open_rw(dev.clone()).unwrap_or_else(|e| panic!("{ctx}: open_rw after crash: {e}"));
    assert_eq!(state_of(&fs), seen, "{ctx}: recovery disagrees with replayed view");
    fs.close().unwrap();
    drop(fs);
    let recovered = dev.snapshot();
    let (fs, _) = ro(recovered.clone());
    assert!(!fs.journal_report().needed_recovery, "{ctx}");
    assert_eq!(state_of(&fs), seen, "{ctx}");
    assert_checksums_clean(&fs, &format!("{ctx} (recovered)"));
    let want = if seen == State::New { "dirX" } else { "dir2" };
    assert_eq!(oracle_dir1(&recovered), vec![want], "{ctx}: ext4-view disagrees");
    seen
}

fn total_writes(img: &[u8]) -> usize {
    run_crashing(img, usize::MAX).write_count()
}

#[test]
fn crash_at_every_write_in_order() {
    let img = load_image("test_disk1");
    let w = total_writes(&img);
    let mut seen = Vec::new();
    for n in 0..=w {
        let dev = run_crashing(&img, n);
        let out = dev.power_loss(|_| true);
        seen.push(check_crash_image(out, &format!("crash after {n}/{w} writes")));
    }
    let dirty = DIRTY_SEEN.with(|c| c.get());
    eprintln!("{w} writes; states by crash point: {:?}; {dirty} images needed journal replay", seen);
    assert!(dirty > 0, "no crash point left a committed transaction in the journal");
    assert_eq!(seen.first(), Some(&State::Old));
    assert_eq!(seen.last(), Some(&State::New));
    // Once the new state is durable it never goes back.
    let first_new = seen.iter().position(|s| *s == State::New).unwrap();
    assert!(seen[first_new..].iter().all(|s| *s == State::New));
}

#[test]
fn crash_with_reordered_cache() {
    let img = load_image("test_disk1");
    let w = total_writes(&img);
    let mut rng = 0x1234_5678_9ABC_DEF1u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut counts = [0, 0];
    for n in 0..=w {
        for trial in 0..6 {
            let dev = run_crashing(&img, n);
            let mask = next();
            let out = dev.power_loss(|i| (mask >> (i % 64)) & 1 == 1);
            let s = check_crash_image(out, &format!("crash at {n}, reorder trial {trial}"));
            counts[(s == State::New) as usize] += 1;
        }
    }
    eprintln!("reordered crashes: {} old, {} new", counts[0], counts[1]);
}

#[test]
fn dirty_journal_is_recovered_to_disk() {
    let img = load_image("test_disk_4k_block_journal");
    let dev = Arc::new(MemDevice::new(img));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    let rep = fs.journal_report().clone();
    assert!(rep.needed_recovery && rep.transactions > 0, "{rep:?}");
    fs.close().unwrap();
    drop(fs);
    let out = dev.snapshot();
    // Without any replay of our own, the disk itself now has the data.
    let raw = Ext4::open_with(Arc::new(out.clone()), &OpenOptions { replay_journal: false, ..Default::default() }).unwrap();
    assert!(!raw.journal_report().needed_recovery);
    let root = raw.read_inode(ext4fs::ROOT_INO).unwrap();
    let dirs = raw.read_dir(&root).unwrap().iter().filter(|e| e.name.starts_with(b"dir")).count();
    assert_eq!(dirs, 773);
    assert_checksums_clean(&raw, "recovered journal image");
    let view = ext4_view::Ext4::load(Box::new(out)).unwrap_or_else(|e| panic!("ext4-view: {e:?}"));
    assert_eq!(view.read_dir("/").unwrap().filter(|e| e.as_ref().unwrap().file_name().as_str().unwrap().starts_with("dir")).count(), 773);
}

#[test]
fn blocks_that_look_like_journal_blocks_are_escaped() {
    // Write a data block whose first word is the JBD2 magic, crash at every
    // point, and check replay restores the magic (it is zeroed in the log).
    let img = load_image("test_disk1");
    let (fs, _) = ro(img.clone());
    let holes = fs.read_inode(fs.resolve_path(b"/holes").unwrap()).unwrap();
    let FileMap::Extents(exts) = fs.file_map(&holes).unwrap() else { panic!() };
    let e = exts.iter().find(|e| e.logical == 2).unwrap();
    let blk = e.physical;
    drop(fs);
    let mut new = vec![0xa1u8; 1024];
    new[..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());

    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            if let Ok(mut t) = fs.begin() {
                t.block_mut(blk).unwrap().copy_from_slice(&new);
                let _ = fs.commit(t);
            }
            let _ = fs.close();
        }
        dev
    };
    let w = run(usize::MAX).write_count();
    let mut saw_new = false;
    for n in 0..=w {
        let out = run(n).power_loss(|_| true);
        let (fs, _) = ro(out);
        let holes = fs.read_inode(holes.ino).unwrap();
        let data = fs.read_all(&holes).unwrap();
        let b = &data[2048..3072];
        if b == new.as_slice() {
            saw_new = true;
        } else {
            assert!(b.iter().all(|&x| x == 0xa1), "crash {n}: block is neither old nor new: {:02x?}", &b[..8]);
        }
    }
    assert!(saw_new);
}

#[test]
fn ext3_journal_without_checksums() {
    // ext3 image: 1 KiB blocks, 32-bit journal tags, no journal checksums.
    let img = load_image("test_disk_ext3");
    let rename = |fs: &Ext4| -> ext4fs::Result<()> {
        let root = fs.read_inode(ext4fs::ROOT_INO)?;
        assert!(!root.has_flag(0x1000), "root is not expected to be htree-indexed");
        let FileMap::Extents(exts) = fs.file_map(&root)? else { panic!() };
        let blk = exts[0].physical;
        let mut t = fs.begin()?;
        let b = t.block_mut(blk)?;
        let pos = b.windows(10).position(|w| w == b"medium_dir").unwrap();
        b[pos..pos + 10].copy_from_slice(b"MEDIUM_DIR");
        fs.commit(t)
    };
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            let _ = rename(&fs);
            let _ = fs.close();
        }
        dev
    };
    let w = run(usize::MAX).write_count();
    let mut states = Vec::new();
    for n in 0..=w {
        let out = run(n).power_loss(|_| true);
        let fs = Ext4::open(Arc::new(out.clone())).unwrap();
        let old = fs.resolve_path(b"/medium_dir").is_ok();
        let new = fs.resolve_path(b"/MEDIUM_DIR").is_ok();
        assert!(old != new, "crash {n}: old={old} new={new}");
        states.push(new);
        if new {
            assert_eq!(fs.read_dir(&fs.read_inode(fs.resolve_path(b"/MEDIUM_DIR").unwrap()).unwrap()).unwrap().len(), 1002);
        }
    }
    assert!(!states[0] && *states.last().unwrap());
}

#[test]
fn oversized_transaction_is_refused_without_damage() {
    let dev = Arc::new(MemDevice::new(load_image("test_disk1")));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    let cap = fs.transaction_capacity();
    assert!(cap > 100, "capacity {cap}");
    let mut t = fs.begin().unwrap();
    // Touch cap+1 distinct blocks of a big file's data area (no real change).
    let mut n = 0;
    let mut blk = 20_000;
    while n <= cap {
        if t.block_mut(blk).is_ok() {
            n += 1;
        }
        blk += 1;
    }
    assert!(fs.commit(t).is_err());
    // Still usable and consistent.
    register(dev.clone());
    apply_op(&fs).unwrap();
    fs.close().unwrap();
    drop(fs);
    let (fs, _) = ro(dev.snapshot());
    assert_eq!(state_of(&fs), State::New);
    assert_checksums_clean(&fs, "after refused txn");
}

#[test]
fn refuses_rw_without_journal() {
    let dev = Arc::new(MemDevice::new(load_image("test_disk_ext2")));
    match Ext4::open_rw(dev) {
        Err(Error::Unsupported(m)) => assert!(m.contains("journal"), "{m}"),
        other => panic!("expected refusal, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn transactions_cannot_touch_the_journal() {
    let dev = Arc::new(MemDevice::new(load_image("test_disk1")));
    let fs = Ext4::open_rw(dev).unwrap();
    let j = fs.read_inode(fs.superblock().journal_inum).unwrap();
    let FileMap::Extents(exts) = fs.file_map(&j).unwrap() else { panic!() };
    let mut t = fs.begin().unwrap();
    assert!(t.block_mut(exts[0].physical + 3).is_err());
}

// ----------------------------------------------------------- group commit

fn ni() -> ext4fs::NewInode {
    ext4fs::NewInode { mode: 0o644, uid: 0, gid: 0 }
}

#[test]
fn group_commit_defers_durability_but_not_visibility() {
    let dev = Arc::new(MemDevice::new(load_image("test_disk1")));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    fs.set_group_commit(Some(std::time::Duration::from_secs(3600))).unwrap();
    let before = dev.snapshot();
    for k in 0..20 {
        let mut t = fs.begin().unwrap();
        let f = t.create(ext4fs::ROOT_INO, format!("g{k}").as_bytes(), ni()).unwrap();
        t.write_file(f, 0, &vec![k as u8; 5000]).unwrap();
        fs.commit(t).unwrap();
    }
    // Visible to this handle (and fully consistent through it)...
    let f = fs.resolve_path(b"/g7").unwrap();
    assert_eq!(fs.read_all(&fs.read_inode(f).unwrap()).unwrap(), vec![7u8; 5000]);
    assert!(fs.check().unwrap().is_clean());
    // ...but nothing has reached the disk yet.
    assert!(dev.snapshot() == before, "group commit wrote before sync");
    fs.sync().unwrap();
    let durable = Ext4::open(Arc::new(dev.snapshot())).unwrap();
    assert!(durable.resolve_path(b"/g19").is_ok());
    assert!(durable.check().unwrap().is_clean());
    fs.close().unwrap();
}

#[test]
fn group_commit_never_reuses_blocks_freed_in_the_open_group() {
    let img = load_image("test_disk1");
    // Old file X; in one group: delete X, then create Y with new data.
    // If Y reused X's blocks before the group is durable, a crash would
    // leave the (still present) old X pointing at Y's data.
    let probe = Ext4::open(Arc::new(img.clone())).unwrap();
    let x = probe.resolve_path(b"/holes").unwrap();
    let x_data = probe.read_all(&probe.read_inode(x).unwrap()).unwrap();
    drop(probe);
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            fs.set_group_commit(Some(std::time::Duration::from_secs(3600))).unwrap();
            let r = (|| -> ext4fs::Result<()> {
                let mut t = fs.begin()?;
                t.unlink(ext4fs::ROOT_INO, b"holes")?;
                fs.commit(t)?;
                let mut t = fs.begin()?;
                let y = t.create(ext4fs::ROOT_INO, b"y", ni())?;
                t.write_file(y, 0, &vec![0x5A; 200_000])?;
                fs.commit(t)?;
                fs.sync()
            })();
            let _ = r;
            let _ = fs.close();
        }
        dev
    };
    let w = run(usize::MAX).write_count();
    let mut states = Vec::new();
    for n in 0..=w {
        for keep_all in [true, false] {
            let mut flip = false;
            let out = run(n).power_loss(|_| {
                flip = !flip;
                keep_all || flip
            });
            let fs = Ext4::open(Arc::new(out)).unwrap();
            let r = fs.check().unwrap();
            assert!(r.is_clean(), "crash {n}: {:?}", &r.problems[..r.problems.len().min(5)]);
            match fs.resolve_path(b"/holes") {
                Ok(i) => {
                    // Old state: X must be intact.
                    assert_eq!(fs.read_all(&fs.read_inode(i).unwrap()).unwrap(), x_data, "crash {n}: X clobbered");
                    assert!(fs.resolve_path(b"/y").is_err());
                    states.push(0);
                }
                Err(_) => {
                    let y = fs.resolve_path(b"/y").unwrap();
                    assert_eq!(fs.read_all(&fs.read_inode(y).unwrap()).unwrap(), vec![0x5A; 200_000]);
                    states.push(1);
                }
            }
        }
    }
    eprintln!("{w} writes; states {states:?}");
    assert!(states.contains(&0) && states.contains(&1));
}

#[test]
fn group_commit_crash_gives_a_prefix_of_groups() {
    let img = load_image("test_disk1");
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            fs.set_group_commit(Some(std::time::Duration::from_secs(3600))).unwrap();
            let _ = (|| -> ext4fs::Result<()> {
                for k in 0..12 {
                    let mut t = fs.begin()?;
                    let f = t.create(ext4fs::ROOT_INO, format!("p{k}").as_bytes(), ni())?;
                    t.write_file(f, 0, &vec![k as u8; 3000])?;
                    fs.commit(t)?;
                    if k == 5 {
                        fs.sync()?; // group boundary
                    }
                }
                fs.sync()
            })();
            let _ = fs.close();
        }
        dev
    };
    let w = run(usize::MAX).write_count();
    let mut seen = std::collections::BTreeSet::new();
    for n in 0..=w {
        let out = run(n).power_loss(|_| true);
        let fs = Ext4::open(Arc::new(out)).unwrap();
        assert!(fs.check().unwrap().is_clean(), "crash {n}");
        let present: Vec<bool> = (0..12).map(|k| fs.resolve_path(format!("/p{k}").as_bytes()).is_ok()).collect();
        let count = present.iter().filter(|&&p| p).count();
        assert!(present.iter().take(count).all(|&p| p), "crash {n}: not a prefix: {present:?}");
        assert!(count == 0 || count == 6 || count == 12, "crash {n}: {count} files - group boundary not respected");
        for k in 0..count {
            let f = fs.resolve_path(format!("/p{k}").as_bytes()).unwrap();
            assert_eq!(fs.read_all(&fs.read_inode(f).unwrap()).unwrap(), vec![k as u8; 3000]);
        }
        seen.insert(count);
    }
    eprintln!("{w} writes; outcomes {seen:?}");
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![0, 6, 12]);
}

// ------------------------------------------------- real-disk device stack

/// The device stack used for physical disks: a partition window
/// (SliceDevice) over a sector-aligned device (AlignedDevice, 4 KiB
/// sectors). With 1 KiB filesystem blocks almost every write is unaligned
/// and goes through read-modify-write. Everything must stay byte-exact.
#[test]
fn writes_through_partition_and_4k_sector_stack() {
    use ext4fs::{AlignedDevice, BlockDeviceMut, SliceDevice};
    let fsimg = load_image("test_disk1");
    // A "disk": 1 MiB before the partition, the filesystem, 1 MiB after.
    let pre = 1 << 20;
    let mut disk = vec![0xEEu8; pre];
    disk.extend_from_slice(&fsimg);
    disk.extend(vec![0xDDu8; 1 << 20]);
    let raw = Arc::new(MemDevice::new(disk));
    let aligned: Arc<dyn BlockDeviceMut> = Arc::new(AlignedDevice::new(raw.clone(), 4096));
    let part: Arc<dyn BlockDeviceMut> = Arc::new(SliceDevice::new(aligned, pre as u64, fsimg.len() as u64));
    let fs = Ext4::open_rw(part).unwrap();
    let mut t = fs.begin().unwrap();
    let d = t.mkdir(ext4fs::ROOT_INO, b"viadisk", ext4fs::NewInode { mode: 0o755, uid: 0, gid: 0 }).unwrap();
    let mut data = Vec::new();
    for k in 0..50u32 {
        let f = t.create(d, format!("f{k}").as_bytes(), ni()).unwrap();
        let content: Vec<u8> = (0..(k as usize * 777 + 13)).map(|i| (i as u32 ^ k) as u8).collect();
        t.write_file(f, 0, &content).unwrap();
        data.push(content);
    }
    fs.commit(t).unwrap();
    let mut t = fs.begin().unwrap();
    for k in (0..50u32).step_by(3) {
        t.unlink(d, format!("f{k}").as_bytes()).unwrap();
    }
    fs.commit(t).unwrap();
    fs.close().unwrap();
    drop(fs);
    let disk = raw.snapshot();
    // Nothing outside the partition was touched.
    assert!(disk[..pre].iter().all(|&b| b == 0xEE), "wrote before the partition");
    assert!(disk[pre + fsimg.len()..].iter().all(|&b| b == 0xDD), "wrote after the partition");
    let out = disk[pre..pre + fsimg.len()].to_vec();
    let fs = Ext4::open(Arc::new(out.clone())).unwrap();
    assert!(fs.check().unwrap().is_clean());
    for k in 0..50u32 {
        let p = format!("/viadisk/f{k}");
        if k % 3 == 0 {
            assert!(fs.resolve_path(p.as_bytes()).is_err());
        } else {
            let i = fs.resolve_path(p.as_bytes()).unwrap();
            assert_eq!(fs.read_all(&fs.read_inode(i).unwrap()).unwrap(), data[k as usize], "{p}");
        }
    }
    let view = ext4_view::Ext4::load(Box::new(out)).unwrap();
    assert_eq!(view.read("/viadisk/f49").unwrap(), data[49]);
}

#[test]
fn unjournaled_ext2_writes_when_allowed() {
    let img = load_image("test_disk_ext2");
    let dev = Arc::new(MemDevice::new(img));
    assert!(Ext4::open_rw(dev.clone()).is_err(), "must refuse by default");
    let opts = ext4fs::RwOptions { allow_no_journal: true };
    let fs = Ext4::open_rw_with(dev.clone(), &opts).unwrap();
    // While mounted the state is "not clean" (e2fsck would check it).
    assert_eq!(Ext4::open(Arc::new(dev.snapshot())).unwrap().superblock().state & 1, 0);
    let big = fs.resolve_path(b"/big_file").unwrap();
    let mut t = fs.begin().unwrap();
    t.write_file(big, 5_000_000, b"ext2 write").unwrap();
    let f = t.create(ext4fs::ROOT_INO, b"new_on_ext2", ni()).unwrap();
    t.write_file(f, 0, &vec![3u8; 70_000]).unwrap();
    t.unlink(ext4fs::ROOT_INO, b"holes").unwrap();
    fs.commit(t).unwrap();
    fs.close().unwrap();
    drop(fs);
    let out = dev.snapshot();
    let fs = Ext4::open(Arc::new(out.clone())).unwrap();
    assert_eq!(fs.superblock().state & 1, 1, "clean again after close");
    assert!(fs.check().unwrap().is_clean());
    let view = ext4_view::Ext4::load(Box::new(out)).unwrap();
    assert_eq!(view.read("/new_on_ext2").unwrap(), vec![3u8; 70_000]);
    let b = view.read("/big_file").unwrap();
    assert_eq!(&b[5_000_000..5_000_010], b"ext2 write");
}

#[test]
fn group_commit_forced_flush_keeps_deferred_frees() {
    // Frees queued in the open group are applied when it is written. A
    // transaction too big to batch forces that write; it was built from the
    // group's (pre-free) bitmaps, so writing it afterwards used to undo the
    // frees: descriptor and bitmap counts disagreed and blocks leaked.
    let dev = Arc::new(MemDevice::new(load_image("test_disk1")));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    let cap = fs.transaction_capacity();
    let sb = fs.superblock().clone();
    let per_block = (fs.block_size() / u64::from(sb.inode_size)) as usize;
    let mut t = fs.begin().unwrap();
    let d = t.mkdir(ext4fs::ROOT_INO, b"many", ext4fs::NewInode { mode: 0o755, uid: 0, gid: 0 }).unwrap();
    fs.commit(t).unwrap();
    fs.set_group_commit(Some(std::time::Duration::from_secs(3600))).unwrap();
    let mut t = fs.begin().unwrap();
    t.unlink(ext4fs::ROOT_INO, b"holes").unwrap();
    fs.commit(t).unwrap();
    // Enough new directories (an inode and a directory block each) to
    // exceed half the journal in one transaction.
    let n = (cap / 2 + 50) * per_block / (per_block + 1) + 50;
    assert!(n < sb.free_inodes_count as usize, "test image too small");
    let mut t = fs.begin().unwrap();
    for k in 0..n {
        t.mkdir(d, format!("d{k}").as_bytes(), ext4fs::NewInode { mode: 0o755, uid: 0, gid: 0 }).unwrap();
    }
    fs.commit(t).unwrap();
    fs.close().unwrap();
    let out = Ext4::open(Arc::new(dev.snapshot())).unwrap();
    let r = out.check().unwrap();
    assert!(r.is_clean(), "{n} dirs: {:?}", &r.problems[..r.problems.len().min(5)]);
    assert!(out.resolve_path(b"/holes").is_err());
}

#[test]
fn group_commit_forced_flush_is_crash_consistent() {
    // Same shape as above, with power cuts during the group write and the
    // big transaction: every crash point must be fully clean (no leaks).
    let img = load_image("test_disk1");
    let nd = || ext4fs::NewInode { mode: 0o755, uid: 0, gid: 0 };
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            let cap = fs.transaction_capacity();
            let per_block = (fs.block_size() / u64::from(fs.superblock().inode_size)) as usize;
            let _ = (|| -> ext4fs::Result<()> {
                fs.set_group_commit(Some(std::time::Duration::from_secs(3600)))?;
                let mut t = fs.begin()?;
                t.unlink(ext4fs::ROOT_INO, b"holes")?;
                let d = t.mkdir(ext4fs::ROOT_INO, b"many", nd())?;
                fs.commit(t)?;
                let n = (cap / 2 + 50) * per_block / (per_block + 1) + 50;
                let mut t = fs.begin()?;
                for k in 0..n {
                    t.mkdir(d, format!("d{k}").as_bytes(), nd())?;
                }
                fs.commit(t)?;
                fs.sync()
            })();
            let _ = fs.close();
        }
        dev
    };
    let w = run(usize::MAX).write_count();
    let mut seen = std::collections::BTreeSet::new();
    for n in (0..=w).step_by((w / 40).max(1)).chain([w]) {
        for keep_all in [true, false] {
            let mut flip = false;
            let out = run(n).power_loss(|_| {
                flip = !flip;
                keep_all || flip
            });
            let fs = Ext4::open(Arc::new(out)).unwrap();
            let r = fs.check().unwrap();
            assert!(r.is_clean(), "crash {n}/{w}: {:?}", &r.problems[..r.problems.len().min(5)]);
            seen.insert((fs.resolve_path(b"/holes").is_ok(), fs.resolve_path(b"/many/d0").is_ok()));
        }
    }
    eprintln!("{w} writes; states {seen:?}");
    assert!(seen.contains(&(false, true)), "final state never reached");
}

#[test]
fn lifetime_writes_are_counted_in_the_superblock() {
    let kib = |img: &[u8]| u64::from_le_bytes(img[1024 + 0x178..1024 + 0x180].try_into().unwrap());
    let img = load_image("test_disk1");
    let before = kib(&img);
    let dev = Arc::new(MemDevice::new(img));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    let mut t = fs.begin().unwrap();
    let f = t.create(ext4fs::ROOT_INO, b"lifetime", ni()).unwrap();
    t.write_file(f, 0, &vec![7u8; 1 << 20]).unwrap();
    fs.commit(t).unwrap();
    fs.close().unwrap();
    let after = kib(&dev.snapshot());
    // 1 MiB of data plus journal and metadata blocks.
    assert!(after >= before + 1024 && after < before + 1024 + 512, "{before} -> {after}");
    assert!(Ext4::open(Arc::new(dev.snapshot())).unwrap().verify_checksums().unwrap().failures.is_empty());
}

#[test]
fn orphans_that_only_appear_after_journal_replay_refuse_rw() {
    // A committed but not yet checkpointed transaction sets s_last_orphan.
    // The on-disk superblock says "no orphans"; only after replay are there
    // pending deletions, which Linux would process at mount and we cannot.
    // open_rw must look at the replayed state (as e2fsck does).
    let img = load_image("test_disk1");
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            let _ = (|| -> ext4fs::Result<()> {
                let mut t = fs.begin()?;
                let ino = fs.resolve_path(b"/small_file")?;
                let sb = t.block_mut(1024 / fs.block_size())?; // superblock block
                let off = (1024 % fs.block_size()) as usize;
                sb[off + 0xE8..off + 0xEC].copy_from_slice(&ino.to_le_bytes());
                fs.commit(t)
            })();
            std::mem::forget(fs); // power cut: no clean unmount
        }
        dev
    };
    let last_orphan = |img: &[u8]| u32::from_le_bytes(img[1024 + 0xE8..1024 + 0xEC].try_into().unwrap());
    let w = run(usize::MAX).write_count();
    let mut tested = 0;
    for n in 0..=w {
        let out = run(n).power_loss(|_| true);
        if last_orphan(&out) != 0 {
            continue; // already checkpointed: the plain pre-replay check applies
        }
        // open_rw replays the journal to disk before deciding, so the device
        // afterwards shows whether the replayed state has the orphan.
        let dev = Arc::new(MemDevice::new(out));
        let r = Ext4::open_rw(dev.clone());
        if last_orphan(&dev.snapshot()) != 0 {
            tested += 1;
            assert!(r.is_err(), "crash {n}: rw open accepted pending orphans hidden in the journal");
        }
    }
    assert!(tested > 0, "no crash point left the orphan only in the journal");
}
