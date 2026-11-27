//! Walk an image with the independent ext4-view crate and print a manifest
//! (path, kind, size, crc32c) so it can be diffed against our own reader.
//! `cargo run --example viewcheck -- image.img`
fn main() {
    let path = std::env::args().nth(1).expect("image path");
    let data = std::fs::read(&path).unwrap();
    let ours = ext4fs::Ext4::open(std::sync::Arc::new(data.clone())).unwrap();
    let fs = ext4_view::Ext4::load(Box::new(data)).expect("ext4-view loads the image");
    let mut stack = vec!["/".to_string()];
    let (mut files, mut dirs, mut bad, mut skipped) = (0, 0, 0, 0);
    while let Some(dir) = stack.pop() {
        let Ok(it) = fs.read_dir(dir.as_str()) else { continue };
        for e in it {
            let e = e.unwrap();
            let n = e.file_name().as_str().unwrap_or("?").to_string();
            if n == "." || n == ".." {
                continue;
            }
            let p = if dir == "/" { format!("/{n}") } else { format!("{dir}/{n}") };
            let md = fs.symlink_metadata(p.as_str()).unwrap();
            if md.is_dir() {
                dirs += 1;
                stack.push(p);
            } else if md.is_symlink() {
                files += 1;
            } else {
                files += 1;
                let theirs = fs.read(p.as_str()).unwrap_or_default();
                let ino = ours.resolve_path(p.as_bytes()).unwrap();
                let inode = ours.read_inode(ino).unwrap();
                let mine = ours.read_all(&inode).unwrap_or_default();
                // ext4-view 0.9 ignores the unwritten flag (reads raw blocks
                // instead of zeros), so it cannot judge such files.
                let unwritten = matches!(ours.file_map(&inode), Ok(ext4fs::FileMap::Extents(ref e)) if e.iter().any(|x| x.uninit));
                if theirs != mine && unwritten {
                    skipped += 1;
                } else if theirs != mine {
                    bad += 1;
                    println!("DIFF {p}: ext4-view {} bytes, ext4fs {} bytes", theirs.len(), mine.len());
                }
                println!("{p}\t{}\t{:08x}", theirs.len(), ext4fs::checksum::crc32c(!0, &theirs));
            }
        }
    }
    println!("ext4-view walked {dirs} dirs, {files} files; {bad} content differences ({skipped} files with unwritten extents not comparable)");
    if bad > 0 {
        std::process::exit(1);
    }
}
