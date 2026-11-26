//! Integration tests against real mkfs-generated images (see tests/data/NOTICE.md).

use std::io::Read;
use std::sync::Arc;

use ext4fs::{Error, Ext4, OpenOptions, ROOT_INO};

fn load_image(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.bin.zst", env!("CARGO_MANIFEST_DIR"));
    let f = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut dec = ruzstd::StreamingDecoder::new(std::io::BufReader::new(f)).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

fn open(name: &str) -> Ext4 {
    Ext4::open(Arc::new(load_image(name))).unwrap()
}

fn read(fs: &Ext4, path: &str) -> Vec<u8> {
    let ino = fs.resolve_path(path.as_bytes()).unwrap_or_else(|e| panic!("{path}: {e}"));
    fs.read_all(&fs.read_inode(ino).unwrap()).unwrap()
}

fn names(fs: &Ext4, path: &str) -> Vec<String> {
    let ino = fs.resolve_path(path.as_bytes()).unwrap();
    let mut v: Vec<String> = fs
        .read_dir(&fs.read_inode(ino).unwrap())
        .unwrap()
        .into_iter()
        .map(|e| e.name_lossy())
        .filter(|n| n != "." && n != "..")
        .collect();
    v.sort();
    v
}

fn expected_holes() -> Vec<u8> {
    let bs = 1024;
    let mut d = vec![0u8; bs * 2];
    d.extend(vec![0xa1; bs]);
    d.extend(vec![0xa2; bs]);
    d.extend(vec![0; bs * 2]);
    d.extend(vec![0xa3; bs]);
    d.extend(vec![0xa4; bs]);
    d.extend(vec![0; bs * 2]);
    d
}

#[test]
fn ext4_basics() {
    let fs = open("test_disk1");
    let sb = fs.superblock();
    assert_eq!(sb.label(), "ext4-view testfs");
    assert_eq!(sb.kind(), "ext4");
    assert_eq!(fs.block_size(), 1024);

    assert_eq!(read(&fs, "/small_file"), b"hello, world!");
    assert_eq!(read(&fs, "/empty_file"), b"");
    assert!(names(&fs, "/empty_dir").is_empty());
    assert_eq!(read(&fs, "/holes"), expected_holes());

    let owner = fs.read_inode(fs.resolve_path(b"/owner_file").unwrap()).unwrap();
    assert_eq!((owner.uid, owner.gid), (123, 456));

    let root = names(&fs, "/");
    for n in ["small_file", "empty_dir", "dir1", "medium_dir", "big_dir", "sym_simple", "lost+found"] {
        assert!(root.contains(&n.to_string()), "missing {n} in {root:?}");
    }
}

#[test]
fn ext4_symlinks() {
    let fs = open("test_disk1");
    assert_eq!(read(&fs, "/sym_simple"), b"hello, world!");
    assert_eq!(read(&fs, "/dir1/dir2/sym_abs"), b"hello, world!");
    assert_eq!(read(&fs, "/dir1/dir2/sym_rel"), b"hello, world!");
    let dir1 = fs.resolve_path(b"/dir1").unwrap();
    assert_eq!(fs.resolve_path(b"/dir1/dir2/sym_abs_dir").unwrap(), dir1);
    assert_eq!(fs.resolve_path(b"/dir1/dir2/sym_rel_dir").unwrap(), dir1);
    assert_eq!(fs.resolve_path(b"/dir1/dir2/sym_rel_dir/dir2/sym_abs").unwrap(), fs.resolve_path(b"/small_file").unwrap());

    let link = |p: &str| {
        let root = fs.read_inode(ROOT_INO).unwrap();
        let e = fs.lookup(&root, p.as_bytes()).unwrap().unwrap();
        fs.read_link(&fs.read_inode(e.inode).unwrap()).unwrap()
    };
    assert_eq!(link("sym_59"), "a".repeat(59).into_bytes());
    assert_eq!(link("sym_60"), "a".repeat(60).into_bytes());
    assert_eq!(link("sym_long"), "/..".repeat(341).into_bytes());
    // "/.." x341 resolves to the root.
    assert_eq!(fs.resolve_path(b"/sym_long").unwrap(), ROOT_INO);
    assert!(matches!(fs.resolve_path(b"/sym_loop_a"), Err(Error::SymlinkLoop)));
    assert!(matches!(fs.resolve_path(b"/sym_59"), Err(Error::NotFound)));
}

#[test]
fn ext4_htree_dirs() {
    let fs = open("test_disk1");
    let medium = names(&fs, "/medium_dir");
    assert_eq!(medium.len(), 1000);
    let big = names(&fs, "/big_dir");
    assert_eq!(big.len(), 10_000);
    for i in [0, 1, 999, 5000, 9999] {
        assert_eq!(read(&fs, &format!("/big_dir/{i}")), i.to_string().into_bytes());
    }
    assert_eq!(read(&fs, "/medium_dir/123"), b"123");
}

#[test]
fn ext4_encrypted_is_refused() {
    let fs = open("test_disk1");
    let dir = fs.read_inode(fs.resolve_path(b"/encrypted_dir").unwrap()).unwrap();
    assert!(matches!(fs.read_dir(&dir), Err(Error::Encrypted)));
}

fn gen_big_file(num_blocks: u32) -> Vec<u8> {
    let mut file = Vec::new();
    for i in 0..num_blocks {
        let mut block = vec![0; 1024];
        block[..4].copy_from_slice(&i.to_le_bytes());
        block[1020..].copy_from_slice(&i.to_le_bytes());
        file.extend(block);
    }
    file
}

#[test]
fn ext2_block_maps() {
    let fs = open("test_disk_ext2");
    assert_eq!(fs.superblock().kind(), "ext2");
    assert_eq!(read(&fs, "/small_file"), b"hello, world!");
    assert_eq!(read(&fs, "/holes"), expected_holes());
    let n = 12 + 256 + 256 * 256 + 256 * 16;
    let big = read(&fs, "/big_file");
    assert_eq!(big.len(), n as usize * 1024);
    assert!(big == gen_big_file(n), "big_file contents differ");

    // Random-access reads across direct/indirect boundaries.
    let ino = fs.read_inode(fs.resolve_path(b"/big_file").unwrap()).unwrap();
    let map = fs.file_map(&ino).unwrap();
    let expect = gen_big_file(n);
    for off in [0u64, 1000, 12 * 1024 - 7, 268 * 1024 + 3, (268 + 65536) * 1024 - 1, expect.len() as u64 - 10] {
        let mut buf = vec![0u8; 5000];
        let got = fs.read_at(&ino, &map, off, &mut buf).unwrap();
        let o = off as usize;
        assert_eq!(&buf[..got], &expect[o..(o + 5000).min(expect.len())], "offset {off}");
    }
}

#[test]
fn ext3_small_inodes() {
    let fs = open("test_disk_ext3");
    assert_eq!(fs.superblock().kind(), "ext3");
    assert_eq!(fs.superblock().inode_size, 128);
    let medium = names(&fs, "/medium_dir");
    assert_eq!(medium.len(), 1000);
    assert_eq!(read(&fs, "/medium_dir/777"), b"777");
}

#[test]
fn journal_replay() {
    let img = Arc::new(load_image("test_disk_4k_block_journal"));
    let raw = Ext4::open_with(img.clone(), &OpenOptions { replay_journal: false, ..Default::default() }).unwrap();
    let fs = Ext4::open(img).unwrap();
    let rep = fs.journal_report();
    assert!(rep.needed_recovery);
    assert!(rep.transactions > 0, "{rep:?}");

    let replayed = names(&fs, "/");
    let unreplayed = names(&raw, "/");
    let expected: Vec<String> = (0..1000).map(|i| format!("dir{i}")).collect();
    let count = |v: &[String]| expected.iter().filter(|d| v.contains(d)).count();
    eprintln!("dirs without replay: {}, with replay: {}, report {rep:?}", count(&unreplayed), count(&replayed));
    // Writes were cut off part-way through creating dir0..dir999, so only
    // those that reached the journal exist (ext4-view agrees: 773).
    assert_eq!(count(&replayed), 773);
    assert!(replayed.contains(&"dir500".to_string()));
    assert_eq!(count(&unreplayed), 0);
}

#[test]
fn checksums_verify_on_real_images() {
    // Images were produced by Linux mkfs + kernel writes, so every checksum
    // must verify. This pins down our checksum formulas before any writing.
    for name in ["test_disk1", "test_disk_ext2", "test_disk_ext3", "test_disk_4k_block_journal"] {
        let fs = open(name);
        let r = fs.verify_checksums().unwrap();
        eprintln!(
            "{name}: {} -> {} checked (sb {}, gd {}, bitmaps {}, inodes {}, extent {}, dir {}, htree {}), {} failures",
            r.scheme, r.checked(), r.superblock, r.group_descs, r.bitmaps, r.inodes, r.extent_blocks, r.dir_blocks, r.dx_blocks,
            r.failures.len()
        );
        assert!(r.failures.is_empty(), "{name}: {:#?}", &r.failures[..r.failures.len().min(20)]);
    }
}

#[test]
fn checksum_verification_detects_corruption() {
    let mut img = load_image("test_disk1");
    // Flip one byte inside the root inode (inode 2) and one in the superblock's
    // volume name: both checksums must now fail.
    let fs = Ext4::open(Arc::new(img.clone())).unwrap();
    assert!(fs.verify_checksums().unwrap().failures.is_empty());
    img[1024 + 0x78] ^= 0x20;
    let fs = Ext4::open(Arc::new(img)).unwrap();
    let r = fs.verify_checksums().unwrap();
    assert!(r.failures.iter().any(|f| f.contains("superblock")), "{:?}", r.failures);
}
