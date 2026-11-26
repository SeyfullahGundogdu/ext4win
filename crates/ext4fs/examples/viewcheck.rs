//! Walk an image with the independent ext4-view crate and print a manifest
//! (path, kind, size, crc32c) so it can be diffed against our own reader.
//! `cargo run --example viewcheck -- image.img`
fn main() {
    let path = std::env::args().nth(1).expect("image path");
    let data = std::fs::read(&path).unwrap();
    let ours = ext4fs::Ext4::open(std::sync::Arc::new(data.clone())).unwrap();
    let fs = ext4_view::Ext4::load(Box::new(data)).expect("ext4-view loads the image");
    let mut stack = vec!["/".to_string()];
    let (mut files, mut dirs, mut bad) = (0, 0, 0);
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
                let mine = ours.read_all(&ours.read_inode(ino).unwrap()).unwrap_or_default();
                if theirs != mine {
                    bad += 1;
                    println!("DIFF {p}: ext4-view {} bytes, ext4fs {} bytes", theirs.len(), mine.len());
                }
                println!("{p}\t{}\t{:08x}", theirs.len(), ext4fs::checksum::crc32c(!0, &theirs));
            }
        }
    }
    println!("ext4-view walked {dirs} dirs, {files} files; {bad} content differences");
    if bad > 0 {
        std::process::exit(1);
    }
}
