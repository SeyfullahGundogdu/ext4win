//! Phase 5: namespace operations (create, mkdir, symlink, link, unlink,
//! rmdir, rename), validated with fsck-lite, ext4-view and a model.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;

use ext4fs::{CrashDevice, Error, Ext4, MemDevice, NewInode, ROOT_INO};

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

const NI: NewInode = NewInode { mode: 0o644, uid: 1000, gid: 1000 };
const ND: NewInode = NewInode { mode: 0o755, uid: 1000, gid: 1000 };

fn assert_clean(fs: &Ext4, ctx: &str) {
    let r = fs.check().unwrap();
    assert!(r.is_clean(), "{ctx}: {:#?}", &r.problems[..r.problems.len().min(20)]);
}

fn ino(fs: &Ext4, p: &str) -> u32 {
    fs.resolve_path(p.as_bytes()).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn read(fs: &Ext4, p: &str) -> Vec<u8> {
    fs.read_all(&fs.read_inode(ino(fs, p)).unwrap()).unwrap()
}

fn names(fs: &Ext4, p: &str) -> Vec<String> {
    let d = fs.read_inode(ino(fs, p)).unwrap();
    let mut v: Vec<String> =
        fs.read_dir(&d).unwrap().into_iter().map(|e| e.name_lossy()).filter(|n| n != "." && n != "..").collect();
    v.sort();
    v
}

fn closed(dev: &MemDevice, fs: Ext4) -> Vec<u8> {
    fs.close().unwrap();
    drop(fs);
    dev.snapshot()
}

/// Full tree as seen by ext4-view: path -> (kind, content or target).
fn view_tree(img: Vec<u8>) -> BTreeMap<String, (char, Vec<u8>)> {
    let fs = ext4_view::Ext4::load(Box::new(img)).expect("ext4-view loads");
    let mut out = BTreeMap::new();
    let mut stack = vec!["/".to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(it) = fs.read_dir(dir.as_str()) else { continue }; // encrypted
        for e in it {
            let e = e.unwrap();
            let n = e.file_name().as_str().unwrap().to_string();
            if n == "." || n == ".." {
                continue;
            }
            let p = if dir == "/" { format!("/{n}") } else { format!("{dir}/{n}") };
            let md = fs.symlink_metadata(p.as_str()).unwrap();
            if md.is_dir() {
                out.insert(p.clone(), ('d', Vec::new()));
                stack.push(p);
            } else if md.is_symlink() {
                out.insert(p.clone(), ('l', fs.read_link(p.as_str()).unwrap().as_ref().to_vec()));
            } else {
                out.insert(p.clone(), ('f', fs.read(p.as_str()).unwrap_or_default()));
            }
        }
    }
    out
}

/// Same tree as seen by our reader.
fn our_tree(fs: &Ext4) -> BTreeMap<String, (char, Vec<u8>)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![("/".to_string(), ROOT_INO)];
    while let Some((dir, dino)) = stack.pop() {
        let d = fs.read_inode(dino).unwrap();
        let Ok(ents) = fs.read_dir(&d) else { continue };
        for e in ents {
            let n = e.name_lossy();
            if n == "." || n == ".." {
                continue;
            }
            let p = if dir == "/" { format!("/{n}") } else { format!("{dir}/{n}") };
            let i = fs.read_inode(e.inode).unwrap();
            if i.is_dir() {
                out.insert(p.clone(), ('d', Vec::new()));
                stack.push((p, e.inode));
            } else if i.is_symlink() {
                out.insert(p, ('l', fs.read_link(&i).unwrap()));
            } else {
                out.insert(p, ('f', fs.read_all(&i).unwrap_or_default()));
            }
        }
    }
    out
}

fn assert_views_agree(fs: &Ext4, img: Vec<u8>, ctx: &str) {
    let ours = our_tree(fs);
    let theirs = view_tree(img);
    assert_eq!(ours.keys().collect::<Vec<_>>(), theirs.keys().collect::<Vec<_>>(), "{ctx}: path sets differ");
    for (k, v) in &ours {
        assert!(theirs[k] == *v, "{ctx}: {k} differs");
    }
}

#[test]
fn create_write_and_read_back() {
    let (dev, fs) = open_rw("test_disk1");
    let mut t = fs.begin().unwrap();
    let f = t.create(ROOT_INO, b"new.txt", NI).unwrap();
    t.write_file(f, 0, b"brand new file\n").unwrap();
    let d = t.mkdir(ROOT_INO, b"newdir", ND).unwrap();
    let g = t.create(d, b"inner.bin", NI).unwrap();
    t.write_file(g, 0, &vec![7u8; 100_000]).unwrap();
    fs.commit(t).unwrap();
    assert_eq!(read(&fs, "/new.txt"), b"brand new file\n");
    assert_eq!(read(&fs, "/newdir/inner.bin"), vec![7u8; 100_000]);
    let i = fs.read_inode(f).unwrap();
    assert_eq!((i.mode, i.uid, i.gid, i.links_count), (0o100644, 1000, 1000, 1));
    assert!(i.crtime.is_some());
    let di = fs.read_inode(d).unwrap();
    assert_eq!(di.links_count, 2);
    assert_clean(&fs, "after create");
    // Same inode numbers through ".." and a fresh lookup.
    assert_eq!(ino(&fs, "/newdir/.."), ROOT_INO);
    let img = closed(&dev, fs);
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    assert_views_agree(&fs, img, "create");
}

#[test]
fn unlink_and_rmdir_free_everything() {
    let (dev, fs) = open_rw("test_disk1");
    let before = fs.free_counts().unwrap();
    let mut t = fs.begin().unwrap();
    let d = t.mkdir(ROOT_INO, b"tmp", ND).unwrap();
    for k in 0..50 {
        let f = t.create(d, format!("f{k}").as_bytes(), NI).unwrap();
        t.write_file(f, 0, &vec![k as u8; 3000 * (k + 1)]).unwrap();
    }
    fs.commit(t).unwrap();
    assert!(fs.free_counts().unwrap().0 < before.0);
    let mut t = fs.begin().unwrap();
    assert!(matches!(t.rmdir(ROOT_INO, b"tmp"), Err(Error::NotEmpty)));
    assert!(matches!(t.unlink(ROOT_INO, b"tmp"), Err(Error::IsADirectory)));
    drop(t);
    let mut t = fs.begin().unwrap();
    for k in 0..50 {
        t.unlink(d, format!("f{k}").as_bytes()).unwrap();
    }
    t.rmdir(ROOT_INO, b"tmp").unwrap();
    fs.commit(t).unwrap();
    assert_eq!(fs.free_counts().unwrap(), before, "space and inodes not fully returned");
    assert_clean(&fs, "after unlink/rmdir");
    assert!(fs.resolve_path(b"/tmp").is_err());
    let img = closed(&dev, fs);
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    assert_views_agree(&fs, img, "unlink");
}

#[test]
fn rename_cases() {
    let (dev, fs) = open_rw("test_disk1");
    let mut t = fs.begin().unwrap();
    let a = t.mkdir(ROOT_INO, b"a", ND).unwrap();
    let b = t.mkdir(a, b"b", ND).unwrap();
    let c = t.mkdir(ROOT_INO, b"c", ND).unwrap();
    let f = t.create(a, b"file", NI).unwrap();
    t.write_file(f, 0, b"payload").unwrap();
    let g = t.create(c, b"victim", NI).unwrap();
    t.write_file(g, 0, b"to be replaced").unwrap();
    fs.commit(t).unwrap();

    let mut t = fs.begin().unwrap();
    // Same dir rename.
    t.rename(a, b"file", a, b"renamed", false).unwrap();
    // Across dirs, replacing an existing file.
    assert!(matches!(t.rename(a, b"renamed", c, b"victim", false), Err(Error::Exists)));
    t.rename(a, b"renamed", c, b"victim", true).unwrap();
    // Directory into its own subtree: refused.
    assert!(matches!(t.rename(ROOT_INO, b"a", b, b"a2", false), Err(Error::InvalidName(_))));
    // Directory across parents: ".." and link counts follow.
    t.rename(a, b"b", c, b"b_moved", false).unwrap();
    fs.commit(t).unwrap();

    assert_eq!(read(&fs, "/c/victim"), b"payload");
    assert!(fs.resolve_path(b"/a/renamed").is_err());
    assert_eq!(ino(&fs, "/c/b_moved/.."), c);
    assert_eq!(fs.read_inode(a).unwrap().links_count, 2);
    assert_eq!(fs.read_inode(c).unwrap().links_count, 3);
    assert_eq!(ino(&fs, "/c/b_moved"), b);
    assert_clean(&fs, "after renames");
    let img = closed(&dev, fs);
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    assert_views_agree(&fs, img, "rename");
}

#[test]
fn symlinks_and_hard_links() {
    let (dev, fs) = open_rw("test_disk1");
    let long = "x/".repeat(100) + "target";
    let mut t = fs.begin().unwrap();
    t.symlink(ROOT_INO, b"fast", b"small_file", NI).unwrap();
    t.symlink(ROOT_INO, b"slow", long.as_bytes(), NI).unwrap();
    let f = ino(&fs, "/small_file");
    t.link(f, ROOT_INO, b"hardlink").unwrap();
    fs.commit(t).unwrap();
    assert_eq!(read(&fs, "/fast"), b"hello, world!");
    assert_eq!(read(&fs, "/hardlink"), b"hello, world!");
    assert_eq!(fs.read_inode(f).unwrap().links_count, 2);
    let slow = fs.read_inode(fs.lookup(&fs.read_inode(ROOT_INO).unwrap(), b"slow").unwrap().unwrap().inode).unwrap();
    assert_eq!(fs.read_link(&slow).unwrap(), long.as_bytes());
    // Removing one name keeps the data.
    let mut t = fs.begin().unwrap();
    t.unlink(ROOT_INO, b"small_file").unwrap();
    fs.commit(t).unwrap();
    assert_eq!(read(&fs, "/hardlink"), b"hello, world!");
    assert_eq!(fs.read_inode(f).unwrap().links_count, 1);
    assert_clean(&fs, "links");
    let img = closed(&dev, fs);
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    assert_views_agree(&fs, img, "links");
}

#[test]
fn inserting_into_an_htree_directory_keeps_the_index() {
    let (dev, fs) = open_rw("test_disk1");
    let big = ino(&fs, "/big_dir");
    assert!(fs.read_inode(big).unwrap().has_flag(0x1000));
    let mut t = fs.begin().unwrap();
    let f = t.create(big, b"newcomer", NI).unwrap();
    t.write_file(f, 0, b"hi").unwrap();
    t.unlink(big, b"5000").unwrap();
    fs.commit(t).unwrap();
    assert!(fs.read_inode(big).unwrap().has_flag(0x1000), "index must be kept");
    let n = names(&fs, "/big_dir");
    assert_eq!(n.len(), 10_000);
    assert!(n.contains(&"newcomer".to_string()) && !n.contains(&"5000".to_string()));
    assert_clean(&fs, "after htree insert"); // includes the hash-placement check
    let img = closed(&dev, fs);
    let view = ext4_view::Ext4::load(Box::new(img)).unwrap();
    assert_eq!(view.read("/big_dir/newcomer").unwrap(), b"hi"); // htree lookup
    assert_eq!(view.read("/big_dir/1234").unwrap(), b"1234");
    assert!(view.read("/big_dir/5000").is_err());
}

/// Many insertions: leaf splits, root growth from depth 0 to 1
/// (medium_dir) and interior-node splits (big_dir), all verified by the
/// hash-placement check and by ext4-view's htree lookups.
fn htree_bulk(image: &str, dir: &str, adds: usize, expect_levels_at_least: u8) {
    let (dev, fs) = open_rw(image);
    let d = ino(&fs, dir);
    // Names, not inodes, are what fills an index: hard links to one file.
    let mut t = fs.begin().unwrap();
    let target = t.create(ROOT_INO, b"link-target", NI).unwrap();
    t.write_file(target, 0, b"linked").unwrap();
    fs.commit(t).unwrap();
    let mut added = Vec::new();
    for batch in 0..adds.div_ceil(500) {
        let mut t = fs.begin().unwrap();
        for k in 0..500.min(adds - batch * 500) {
            let name = format!("bulk-{batch}-{k}-{}", "z".repeat((k * 7) % 50));
            t.link(target, d, name.as_bytes()).unwrap();
            added.push(name);
        }
        fs.commit(t).unwrap();
    }
    assert_eq!(fs.read_inode(target).unwrap().links_count as usize, adds + 1);
    let inode = fs.read_inode(d).unwrap();
    assert!(inode.has_flag(0x1000), "{image}{dir}: index lost");
    let ext4fs::FileMap::Extents(e) = fs.file_map(&inode).unwrap() else { panic!() };
    let _ = e;
    let levels = {
        let mut t = fs.begin().unwrap();
        let (exts, _) = t.file_extents(d).unwrap();
        let b = t.block(exts[0].p).unwrap().to_vec();
        b[0x1E]
    };
    eprintln!("{image}{dir}: +{adds} entries, {} bytes, htree levels {levels}", inode.size);
    assert!(levels >= expect_levels_at_least, "levels {levels}");
    assert_clean(&fs, &format!("{image}{dir} bulk insert"));
    let all = names(&fs, dir);
    for a in &added {
        assert!(all.binary_search(a).is_ok(), "{a} missing from listing");
    }
    let img = closed(&dev, fs);
    let view = ext4_view::Ext4::load(Box::new(img)).unwrap();
    for a in added.iter().step_by(97) {
        let p = format!("{dir}/{a}");
        assert!(view.read(p.as_str()).is_ok(), "ext4-view htree lookup failed for {p}");
    }
}

#[test]
fn htree_root_grows_a_level() {
    htree_bulk("test_disk1", "/medium_dir", 8000, 1);
}

#[test]
fn htree_interior_nodes_split() {
    htree_bulk("test_disk1", "/big_dir", 15000, 1);
}

#[test]
fn htree_insert_on_ext3_tea_hash() {
    // TEA hash, no metadata_csum, block-mapped directory. ext4-view can read
    // the clean image (no journal replay needed after close).
    htree_bulk("test_disk_ext3", "/medium_dir", 3000, 0);
}

#[test]
fn growing_and_shrinking_a_directory() {
    let (dev, fs) = open_rw("test_disk1");
    let mut t = fs.begin().unwrap();
    let d = t.mkdir(ROOT_INO, b"many", ND).unwrap();
    fs.commit(t).unwrap();
    let mut model: Vec<String> = Vec::new();
    for batch in 0..6 {
        let mut t = fs.begin().unwrap();
        for k in 0..500 {
            let name = format!("entry-{batch}-{k}-{}", "n".repeat(k % 40));
            t.create(d, name.as_bytes(), NI).unwrap();
            model.push(name);
        }
        fs.commit(t).unwrap();
    }
    // Remove every third, then add some back with new names.
    let mut t = fs.begin().unwrap();
    let mut kept = Vec::new();
    for (i, n) in model.iter().enumerate() {
        if i % 3 == 0 {
            t.unlink(d, n.as_bytes()).unwrap();
        } else {
            kept.push(n.clone());
        }
    }
    for k in 0..400 {
        let n = format!("again-{k}");
        t.create(d, n.as_bytes(), NI).unwrap();
        kept.push(n);
    }
    fs.commit(t).unwrap();
    kept.sort();
    assert_eq!(names(&fs, "/many"), kept);
    let di = fs.read_inode(d).unwrap();
    eprintln!("directory with {} entries: {} bytes", kept.len(), di.size);
    assert_clean(&fs, "big directory");
    let img = closed(&dev, fs);
    let view = ext4_view::Ext4::load(Box::new(img)).unwrap();
    let mut v: Vec<String> = view
        .read_dir("/many")
        .unwrap()
        .map(|e| e.unwrap().file_name().as_str().unwrap().to_string())
        .filter(|n| n != "." && n != "..")
        .collect();
    v.sort();
    assert_eq!(v, kept);
}

#[test]
fn name_validation() {
    let (_dev, fs) = open_rw("test_disk1");
    let mut t = fs.begin().unwrap();
    for bad in [&b""[..], b".", b"..", b"a/b", b"nul\0x", &[b'x'; 256][..]] {
        assert!(matches!(t.create(ROOT_INO, bad, NI), Err(Error::InvalidName(_))), "{bad:?}");
    }
    assert!(matches!(t.create(ROOT_INO, b"small_file", NI), Err(Error::Exists)));
    let f = ino(&fs, "/small_file");
    assert!(matches!(t.mkdir(f, b"x", ND), Err(Error::NotADirectory)));
    let enc = ino(&fs, "/encrypted_dir");
    let r = t.create(enc, b"x", NI);
    assert!(matches!(r, Err(Error::Encrypted)), "{:?}", r.map(|_| ()));
    // 255 bytes is fine.
    t.create(ROOT_INO, &[b'y'; 255], NI).unwrap();
}

#[test]
fn random_namespace_ops_match_model() {
    let (dev, fs) = open_rw("test_disk1");
    let mut rng = 0x1234_5678_9ABC_DEF0u64;
    let mut next = move |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n.max(1)
    };
    // Model: dirs (path -> ino) and files (path -> content).
    let mut dirs: BTreeMap<String, u32> = BTreeMap::new();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut t0 = fs.begin().unwrap();
    let base = t0.mkdir(ROOT_INO, b"r", ND).unwrap();
    fs.commit(t0).unwrap();
    dirs.insert("/r".into(), base);
    let parent_of = |p: &str| p.rsplit_once('/').map(|(a, _)| if a.is_empty() { "/".to_string() } else { a.to_string() }).unwrap();
    for round in 0..250 {
        let mut t = fs.begin().unwrap();
        for _ in 0..1 + next(4) {
            let dlist: Vec<(String, u32)> = dirs.iter().map(|(k, v)| (k.clone(), *v)).collect();
            let (dp, dino) = dlist[next(dlist.len() as u64) as usize].clone();
            let name = format!("n{}", next(40));
            let path = format!("{dp}/{name}");
            let exists = dirs.contains_key(&path) || files.contains_key(&path);
            match next(8) {
                0..=2 if !exists => {
                    let f = t.create(dino, name.as_bytes(), NI).unwrap();
                    let data = vec![(round % 251) as u8; next(5000) as usize];
                    t.write_file(f, 0, &data).unwrap();
                    files.insert(path, data);
                }
                3 if !exists && dirs.len() < 40 => {
                    let d = t.mkdir(dino, name.as_bytes(), ND).unwrap();
                    dirs.insert(path, d);
                }
                4 if files.contains_key(&path) => {
                    t.unlink(dino, name.as_bytes()).unwrap();
                    files.remove(&path);
                }
                5 if dirs.contains_key(&path) => {
                    let empty = !dirs.keys().any(|k| k.starts_with(&format!("{path}/"))) && !files.keys().any(|k| k.starts_with(&format!("{path}/")));
                    match t.rmdir(dino, name.as_bytes()) {
                        Ok(()) => {
                            assert!(empty);
                            dirs.remove(&path);
                        }
                        Err(Error::NotEmpty) => assert!(!empty),
                        Err(e) => panic!("rmdir {path}: {e}"),
                    }
                }
                6 | 7 if files.contains_key(&path) => {
                    // Rename a file somewhere else (replacing a file there).
                    let (tp, tino) = dlist[next(dlist.len() as u64) as usize].clone();
                    let tname = format!("n{}", next(40));
                    let tpath = format!("{tp}/{tname}");
                    if dirs.contains_key(&tpath) {
                        continue;
                    }
                    t.rename(dino, name.as_bytes(), tino, tname.as_bytes(), true).unwrap();
                    let data = files.remove(&path).unwrap();
                    files.insert(tpath, data);
                }
                _ => {}
            }
        }
        fs.commit(t).unwrap();
        if round % 50 == 49 {
            assert_clean(&fs, &format!("round {round}"));
            let ours = our_tree(&fs);
            for (p, data) in &files {
                assert!(ours.get(p).is_some_and(|v| v.1 == *data), "round {round}: {p} wrong or missing");
            }
            let under_r = ours.keys().filter(|k| k.starts_with("/r/")).count();
            let model_n = files.len() + dirs.len() - 1;
            assert_eq!(under_r, model_n, "round {round}: entry count");
            let _ = parent_of("/r/x");
        }
    }
    assert_clean(&fs, "end");
    let img = closed(&dev, fs);
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    assert_views_agree(&fs, img, "random namespace");
}

#[test]
fn namespace_ops_are_crash_safe() {
    let img = load_image("test_disk1");
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            if let Ok(mut t) = fs.begin() {
                let ok = (|| -> ext4fs::Result<()> {
                    let d = t.mkdir(ROOT_INO, b"crashdir", ND)?;
                    let f = t.create(d, b"file", NI)?;
                    t.write_file(f, 0, &vec![9u8; 40_000])?;
                    t.rename(ROOT_INO, b"small_file", d, b"moved", false)?;
                    Ok(())
                })();
                if ok.is_ok() {
                    let _ = fs.commit(t);
                }
            }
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
            let fs = Ext4::open(Arc::new(out.clone())).unwrap();
            let new = fs.resolve_path(b"/crashdir").is_ok();
            if new {
                assert_eq!(read(&fs, "/crashdir/file"), vec![9u8; 40_000]);
                assert_eq!(read(&fs, "/crashdir/moved"), b"hello, world!");
                assert!(fs.resolve_path(b"/small_file").is_err());
            } else {
                assert_eq!(read(&fs, "/small_file"), b"hello, world!");
            }
            assert_clean(&fs, &format!("crash {n} keep_all={keep_all}"));
            states.push(new as u8);
        }
    }
    eprintln!("{w} writes; states {states:?}");
    assert!(states.contains(&0) && states.contains(&1));
}

#[test]
fn set_attr_changes_mode_owner_and_times() {
    let (dev, fs) = open_rw("test_disk1");
    let f = ino(&fs, "/small_file");
    let ts = ext4fs::Timestamp { secs: 1_700_000_000, nsecs: 123_456_700 };
    // Beyond 2038: exercises the epoch bits of the extra timestamp fields.
    let far = ext4fs::Timestamp { secs: 5_000_000_000, nsecs: 5 };
    let mut t = fs.begin().unwrap();
    t.set_attr(f, ext4fs::SetAttr { perm: Some(0o600), uid: Some(70_000), gid: Some(42), mtime: Some(ts), atime: Some(far), ..Default::default() }).unwrap();
    fs.commit(t).unwrap();
    let i = fs.read_inode(f).unwrap();
    assert_eq!(i.mode, 0o100600);
    assert_eq!((i.uid, i.gid), (70_000, 42));
    assert_eq!(i.mtime, ts);
    assert_eq!(i.atime, far);
    assert_eq!(ext4fs::Timestamp::from_filetime(ts.to_filetime()), ts);
    assert_clean(&fs, "set_attr");
    let img = closed(&dev, fs);
    let view = ext4_view::Ext4::load(Box::new(img)).unwrap();
    let md = view.metadata("/small_file").unwrap();
    assert_eq!((md.mode(), md.uid(), md.gid()), (0o600, 70_000, 42));
}

#[test]
fn htree_splits_are_crash_safe() {
    let img = load_image("test_disk1");
    let run = |crash_at: usize| {
        let dev = Arc::new(CrashDevice::new(img.clone(), crash_at));
        if let Ok(fs) = Ext4::open_rw(dev.clone()) {
            let d = fs.resolve_path(b"/medium_dir").unwrap();
            let f = fs.resolve_path(b"/small_file").unwrap();
            if let Ok(mut t) = fs.begin() {
                let ok = (0..400).all(|k| t.link(f, d, format!("crash-link-{k}-{}", "q".repeat(k % 30)).as_bytes()).is_ok());
                if ok {
                    let _ = fs.commit(t);
                }
            }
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
            let count = names(&fs, "/medium_dir").len();
            assert!(count == 1000 || count == 1400, "crash {n}: {count} entries");
            assert_clean(&fs, &format!("crash {n} keep_all={keep_all}"));
            states.push((count == 1400) as u8);
        }
    }
    eprintln!("{w} writes; states {states:?}");
    assert!(states.contains(&0) && states.contains(&1));
}

#[test]
fn growing_directory_becomes_an_htree_like_the_kernel() {
    let (dev, fs) = open_rw("test_disk1");
    let mut t = fs.begin().unwrap();
    let d = t.mkdir(ROOT_INO, b"photos", ND).unwrap();
    let target = t.create(ROOT_INO, b"photo-target", NI).unwrap();
    t.write_file(target, 0, b"jpeg").unwrap();
    fs.commit(t).unwrap();
    let mut names_added = Vec::new();
    for batch in 0..6 {
        let mut t = fs.begin().unwrap();
        for k in 0..500 {
            let n = format!("IMG_{batch:02}{k:04}.JPG");
            t.link(target, d, n.as_bytes()).unwrap();
            names_added.push(n);
        }
        fs.commit(t).unwrap();
    }
    let di = fs.read_inode(d).unwrap();
    assert!(di.has_flag(0x1000), "directory should have been indexed");
    eprintln!("3000-entry directory: {} bytes, indexed", di.size);
    assert_clean(&fs, "make_indexed_dir"); // includes hash placement
    let img = closed(&dev, fs);
    let view = ext4_view::Ext4::load(Box::new(img)).unwrap();
    for n in names_added.iter().step_by(61) {
        assert_eq!(view.read(format!("/photos/{n}").as_str()).unwrap(), b"jpeg", "{n}");
    }
}
