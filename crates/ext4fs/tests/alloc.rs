//! Phase 3: fsck-lite and the block/inode allocators.

use std::io::Read;
use std::sync::Arc;

use ext4fs::{CrashDevice, Error, Ext4, MemDevice, OpenOptions};

fn load_image(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.bin.zst", env!("CARGO_MANIFEST_DIR"));
    let f = std::fs::File::open(&path).unwrap();
    let mut dec = ruzstd::StreamingDecoder::new(std::io::BufReader::new(f)).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

fn report(fs: &Ext4, ctx: &str) -> ext4fs::CheckReport {
    let r = fs.check().unwrap();
    eprintln!(
        "{ctx}: {} inodes, {} dirs, {} blocks in use; {} problems, notes {:?}",
        r.inodes_in_use, r.directories, r.blocks_in_use, r.problems.len(), r.notes
    );
    r
}

fn assert_clean(fs: &Ext4, ctx: &str) {
    let r = report(fs, ctx);
    assert!(r.is_clean(), "{ctx}: {:#?}", &r.problems[..r.problems.len().min(25)]);
}

fn open_rw(name: &str) -> (Arc<MemDevice>, Ext4) {
    let dev = Arc::new(MemDevice::new(load_image(name)));
    let fs = Ext4::open_rw(dev.clone()).unwrap();
    (dev, fs)
}

/// Effective block bitmaps of every group (uninit groups computed).
fn bitmaps(fs: &Ext4) -> Vec<Vec<u8>> {
    (0..fs.superblock().group_count()).map(|g| fs.block_bitmap(g).unwrap()).collect()
}

fn reopen(dev: &MemDevice) -> Ext4 {
    Ext4::open_with(Arc::new(dev.snapshot()), &OpenOptions { replay_journal: false, ..Default::default() }).unwrap()
}

/// Problems that allocation alone may legitimately cause: blocks allocated
/// but not yet attached to a file, and inodes allocated but not yet written.
fn unexpected(problems: &[String]) -> Vec<&String> {
    problems
        .iter()
        .filter(|p| !p.contains("owned by nothing") && !p.contains("no mode") && !p.contains("directories, found"))
        .collect()
}

#[test]
fn checker_is_clean_on_pristine_images() {
    for name in ["test_disk1", "test_disk_ext2", "test_disk_ext3", "test_disk_4k_block_journal"] {
        let fs = Ext4::open(Arc::new(load_image(name))).unwrap();
        assert_clean(&fs, name);
    }
    // The dirty-journal image after recovery to disk, too.
    let dev = Arc::new(MemDevice::new(load_image("test_disk_4k_block_journal")));
    Ext4::open_rw(dev.clone()).unwrap().close().unwrap();
    assert_clean(&reopen(&dev), "journal image recovered");
}

#[test]
fn superblock_counters_recomputed_on_rw_open() {
    let (dev, fs) = open_rw("test_disk_4k_block_journal");
    fs.close().unwrap();
    let r = report(&reopen(&dev), "journal image after rw open");
    assert!(r.is_clean() && r.notes.is_empty(), "{:?} {:?}", r.problems, r.notes);
}

#[test]
fn alloc_then_free_restores_everything() {
    for name in ["test_disk1", "test_disk_ext3"] {
        let (dev, fs) = open_rw(name);
        let before = bitmaps(&fs);
        let counts = fs.free_counts().unwrap();
        let goal = fs.superblock().blocks_count / 2;

        let mut t = fs.begin().unwrap();
        let runs = t.alloc_blocks(goal, 300).unwrap();
        fs.commit(t).unwrap();
        let total: u64 = runs.iter().map(|r| r.1).sum();
        assert_eq!(total, 300);
        assert_eq!(fs.free_counts().unwrap().0, counts.0 - 300);
        eprintln!("{name}: 300 blocks from goal {goal} -> {} run(s), first {:?}", runs.len(), runs[0]);
        assert!(runs.len() <= 3, "{name}: too fragmented: {runs:?}");

        // The only problem now: exactly those blocks are allocated but unowned.
        let r = fs.check().unwrap();
        assert!(unexpected(&r.problems).is_empty(), "{name}: {:#?}", r.problems);

        let mut t = fs.begin().unwrap();
        for &(s, l) in &runs {
            t.free_blocks(s, l).unwrap();
        }
        fs.commit(t).unwrap();
        fs.close().unwrap();
        drop(fs);
        let fs = reopen(&dev);
        assert_clean(&fs, &format!("{name} after alloc+free"));
        assert_eq!(bitmaps(&fs), before, "{name}: bitmaps not restored");
        assert_eq!(fs.free_counts().unwrap(), counts);
    }
}

#[test]
fn uninitialised_groups_are_initialised_like_the_kernel() {
    let (dev, fs) = open_rw("test_disk1");
    let ng = fs.superblock().group_count();
    let flags: Vec<u16> = (0..ng).map(|g| fs.group_desc(g).unwrap().flags).collect();
    eprintln!("group flags: {flags:x?}");
    let g = (0..ng).rev().find(|&g| flags[g as usize] & 0x2 != 0).expect("a BLOCK_UNINIT group");
    let first = fs.group_first_block(g);
    let virtual_bm = fs.init_block_bitmap(g).unwrap();

    let mut t = fs.begin().unwrap();
    let runs = t.alloc_blocks(first, 10).unwrap();
    // A directory inode goes to the group with the most free inodes,
    // typically an INODE_UNINIT one.
    let ino = t.alloc_inode(2, true).unwrap();
    fs.commit(t).unwrap();
    assert!(runs.iter().all(|&(s, _)| fs.group_of_block(s) == g), "{runs:?}");
    let d = fs.group_desc(g).unwrap();
    assert_eq!(d.flags & 0x2, 0, "group {g} should now be initialised");
    // Real bitmap = what the kernel would have computed + our 10 blocks.
    let real = fs.block_bitmap(g).unwrap();
    let mut expect = virtual_bm.clone();
    for &(s, l) in &runs {
        for b in s..s + l {
            let i = (b - first) as usize;
            expect[i / 8] |= 1 << (i % 8);
        }
    }
    assert_eq!(real, expect);
    let ig = (u64::from(ino) - 1) / u64::from(fs.superblock().inodes_per_group);
    eprintln!("dir inode {ino} allocated in group {ig} (its flags were {:x})", flags[ig as usize]);

    let mut t = fs.begin().unwrap();
    for &(s, l) in &runs {
        t.free_blocks(s, l).unwrap();
    }
    t.free_inode(ino, true).unwrap();
    fs.commit(t).unwrap();
    fs.close().unwrap();
    drop(fs);
    assert_clean(&reopen(&dev), "after uninit group round trip");
}

#[test]
fn guards_against_misuse() {
    let (dev, fs) = open_rw("test_disk1");
    let (free, _) = fs.free_counts().unwrap();
    // No space: asking for everything ignores the root reserve.
    let mut t = fs.begin().unwrap();
    assert!(matches!(t.alloc_blocks(0, free), Err(Error::NoSpace)));
    drop(t);
    // Double free, freeing metadata, freeing reserved inodes: refused.
    let mut t = fs.begin().unwrap();
    let runs = t.alloc_blocks(0, 1).unwrap();
    t.free_blocks(runs[0].0, 1).unwrap();
    assert!(t.free_blocks(runs[0].0, 1).is_err(), "double free accepted");
    drop(t);
    let mut t = fs.begin().unwrap();
    let inode_table = fs.group_desc(0).unwrap().inode_table;
    assert!(t.free_blocks(inode_table, 1).is_err(), "freed an inode table block");
    assert!(t.free_inode(2, true).is_err(), "freed the root inode");
    drop(t);
    fs.close().unwrap();
    drop(fs);
    // Dropped transactions changed nothing.
    assert_clean(&reopen(&dev), "after refused operations");
}

#[test]
fn random_alloc_free_stress() {
    for name in ["test_disk1", "test_disk_ext3"] {
        let (dev, fs) = open_rw(name);
        let counts = fs.free_counts().unwrap();
        let before = bitmaps(&fs);
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let nb = fs.superblock().blocks_count;
        let mut held: Vec<(u64, u64)> = Vec::new();
        let mut inodes: Vec<(u32, bool)> = Vec::new();
        for round in 0..150 {
            let mut t = fs.begin().unwrap();
            for _ in 0..1 + next(4) {
                if next(3) > 0 || held.is_empty() {
                    held.extend(t.alloc_blocks(next(nb), 1 + next(400)).unwrap());
                } else {
                    let (s, l) = held.swap_remove(next(held.len() as u64) as usize);
                    t.free_blocks(s, l).unwrap();
                }
                match next(6) {
                    0 => {
                        let dir = next(2) == 0;
                        inodes.push((t.alloc_inode(2, dir).unwrap(), dir));
                    }
                    1 if !inodes.is_empty() => {
                        let (ino, dir) = inodes.swap_remove(next(inodes.len() as u64) as usize);
                        t.free_inode(ino, dir).unwrap();
                    }
                    _ => {}
                }
            }
            fs.commit(t).unwrap();
            if round % 50 == 49 {
                let r = fs.check().unwrap();
                let bad = unexpected(&r.problems);
                assert!(bad.is_empty(), "{name} round {round}: {bad:#?}");
            }
        }
        let mut t = fs.begin().unwrap();
        for (s, l) in held.drain(..) {
            t.free_blocks(s, l).unwrap();
        }
        for (ino, dir) in inodes.drain(..) {
            t.free_inode(ino, dir).unwrap();
        }
        fs.commit(t).unwrap();
        fs.close().unwrap();
        drop(fs);
        let fs = reopen(&dev);
        assert_clean(&fs, &format!("{name} after 150 random transactions"));
        assert_eq!(bitmaps(&fs), before, "{name}: block bitmaps not restored");
        assert_eq!(fs.free_counts().unwrap(), counts);
    }
}

#[test]
fn allocation_is_crash_safe() {
    let img = load_image("test_disk1");
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            if let Ok(mut t) = fs.begin() {
                if t.alloc_blocks(30_000, 500).is_ok() {
                    let _ = fs.commit(t);
                }
            }
            let _ = fs.close();
        }
        dev
    };
    let w = run(usize::MAX).write_count();
    let mut outcomes = Vec::new();
    for n in 0..=w {
        for keep_all in [true, false] {
            let dev = run(n);
            let mut flip = false;
            let out = dev.power_loss(|_| {
                flip = !flip;
                keep_all || flip
            });
            let fs = Ext4::open(Arc::new(out)).unwrap();
            let r = fs.check().unwrap();
            // Allowed: clean (old state), or exactly the 500 new blocks unowned.
            let bad: Vec<_> = r.problems.iter().filter(|p| !p.contains("owned by nothing")).collect();
            assert!(bad.is_empty(), "crash {n} keep_all={keep_all}: {bad:#?}");
            let leaked: usize = r
                .problems
                .iter()
                .filter_map(|p| p.split(':').nth(1)?.split_whitespace().next()?.parse::<usize>().ok())
                .sum();
            assert!(leaked == 0 || leaked == 500, "crash {n}: partial allocation of {leaked} blocks");
            outcomes.push(leaked);
        }
    }
    eprintln!("{w} writes; leaked-block counts by crash point: {outcomes:?}");
    assert!(outcomes.contains(&0) && outcomes.contains(&500));
}
