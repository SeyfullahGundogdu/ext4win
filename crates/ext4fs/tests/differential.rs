//! Differential test: walk every image with the independent `ext4-view`
//! crate and check that ext4fs sees exactly the same tree and bytes.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::Arc;

fn load_image(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.bin.zst", env!("CARGO_MANIFEST_DIR"));
    let f = std::fs::File::open(&path).unwrap();
    let mut dec = ruzstd::StreamingDecoder::new(std::io::BufReader::new(f)).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

struct Stats {
    dirs: usize,
    files: usize,
    links: usize,
    bytes: u64,
}

fn walk(theirs: &ext4_view::Ext4, ours: &ext4fs::Ext4, path: &str, st: &mut Stats) {
    st.dirs += 1;
    let ours_ino = ours.resolve_path(path.as_bytes()).unwrap();
    let ours_dir = ours.read_inode(ours_ino).unwrap();
    let our_names: BTreeSet<Vec<u8>> = ours
        .read_dir(&ours_dir)
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.name)
        .filter(|n| n != b"." && n != b"..")
        .collect();

    let mut their_names = BTreeSet::new();
    let entries = match theirs.read_dir(path) {
        Ok(it) => it,
        Err(ext4_view::Ext4Error::Encrypted) => {
            assert!(matches!(ours.read_dir(&ours_dir), Err(ext4fs::Error::Encrypted)));
            return;
        }
        Err(e) => panic!("{path}: {e}"),
    };
    for e in entries {
        let e = e.unwrap();
        let name = e.file_name().as_str().unwrap().to_string();
        if name == "." || name == ".." {
            continue;
        }
        their_names.insert(name.clone().into_bytes());
        let child = if path == "/" { format!("/{name}") } else { format!("{path}/{name}") };
        let md = theirs.symlink_metadata(child.as_str()).unwrap();

        let ent = ours.lookup(&ours_dir, name.as_bytes()).unwrap().unwrap();
        let inode = ours.read_inode(ent.inode).unwrap();
        assert_eq!(inode.permissions(), md.mode(), "{child}: mode");
        assert_eq!(inode.uid, md.uid(), "{child}: uid");

        if md.is_symlink() {
            st.links += 1;
            let t = theirs.read_link(child.as_str()).unwrap();
            assert_eq!(ours.read_link(&inode).unwrap(), t.as_ref() as &[u8], "{child}: link target");
        } else if md.is_dir() {
            walk(theirs, ours, &child, st);
        } else {
            st.files += 1;
            assert_eq!(inode.size, md.len(), "{child}: size");
            match theirs.read(child.as_str()) {
                Ok(data) => {
                    st.bytes += data.len() as u64;
                    assert!(ours.read_all(&inode).unwrap() == data, "{child}: contents differ");
                }
                Err(ext4_view::Ext4Error::Encrypted) => {
                    assert!(matches!(ours.read_all(&inode), Err(ext4fs::Error::Encrypted)));
                }
                Err(e) => panic!("{child}: reference failed: {e}"),
            }
        }
    }
    assert_eq!(our_names, their_names, "{path}: directory listing differs");
}

fn check(name: &str) {
    let img = load_image(name);
    let theirs = ext4_view::Ext4::load(Box::new(img.clone())).unwrap();
    let ours = ext4fs::Ext4::open(Arc::new(img)).unwrap();
    let mut st = Stats { dirs: 0, files: 0, links: 0, bytes: 0 };
    walk(&theirs, &ours, "/", &mut st);
    eprintln!("{name}: {} dirs, {} files, {} symlinks, {} bytes identical", st.dirs, st.files, st.links, st.bytes);
}

#[test]
fn same_as_ext4_view_disk1() {
    check("test_disk1");
}
#[test]
fn same_as_ext4_view_ext2() {
    check("test_disk_ext2");
}
#[test]
fn same_as_ext4_view_ext3() {
    check("test_disk_ext3");
}
#[test]
fn same_as_ext4_view_journal() {
    check("test_disk_4k_block_journal");
}
