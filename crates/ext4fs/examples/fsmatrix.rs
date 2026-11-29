//! Write-workload matrix over freshly made filesystems (one per mke2fs
//! feature combination). For each image: two read-write sessions of a
//! heavy workload, then fsck-lite, checksums and an ext4-view comparison.
//!
//! `cargo run --release --example fsmatrix -- img1 img2 ...`

use std::collections::BTreeMap;
use std::sync::Arc;

use ext4fs::{Ext4, MemDevice, NewInode, RwOptions, ROOT_INO};

const NF: NewInode = NewInode { mode: 0o644, uid: 1000, gid: 1000 };
const ND: NewInode = NewInode { mode: 0o755, uid: 1000, gid: 1000 };

fn pattern(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Session 1: tree of dirs/files, big file, sparse file, htree-sized dir.
fn session1(fs: &Ext4, model: &mut BTreeMap<String, Vec<u8>>) -> ext4fs::Result<()> {
    let mut t = fs.begin()?;
    let top = t.mkdir(ROOT_INO, b"matrix", ND)?;
    let mut dirs = vec![(top, "/matrix".to_string())];
    for k in 0..6 {
        let (p, pp) = dirs[k / 2].clone();
        let d = t.mkdir(p, format!("sub{k}").as_bytes(), ND)?;
        dirs.push((d, format!("{pp}/sub{k}")));
    }
    for (k, (d, dp)) in dirs.iter().enumerate() {
        for j in 0..15 {
            let data = pattern((k * 15 + j) * 997 % 40_000, (k * 100 + j) as u32);
            let f = t.create(*d, format!("file{j}.dat").as_bytes(), NF)?;
            t.write_file(f, 0, &data)?;
            model.insert(format!("{dp}/file{j}.dat"), data);
        }
    }
    fs.commit(t)?;
    // A larger file written in pieces, and a sparse one.
    let mut t = fs.begin()?;
    let big = t.create(top, b"big.bin", NF)?;
    fs.commit(t)?;
    let data = pattern(3 << 20, 7);
    for (i, c) in data.chunks(256 * 1024).enumerate() {
        let mut t = fs.begin()?;
        t.write_file(big, (i * 256 * 1024) as u64, c)?;
        fs.commit(t)?;
    }
    model.insert("/matrix/big.bin".into(), data);
    let mut t = fs.begin()?;
    let sp = t.create(top, b"sparse.bin", NF)?;
    t.write_file(sp, 9 << 20, b"tail")?;
    fs.commit(t)?;
    let mut s = vec![0u8; 9 << 20];
    s.extend_from_slice(b"tail");
    model.insert("/matrix/sparse.bin".into(), s);
    // A directory with enough names for an htree (or a long linear one).
    let mut t = fs.begin()?;
    let many = t.mkdir(top, b"many", ND)?;
    fs.commit(t)?;
    for b in 0..4 {
        let mut t = fs.begin()?;
        for k in 0..500 {
            let n = format!("entry-{b}-{k:04}-{}", "x".repeat(k % 37));
            let f = t.create(many, n.as_bytes(), NF)?;
            if k % 50 == 0 {
                t.write_file(f, 0, n.as_bytes())?;
                model.insert(format!("/matrix/many/{n}"), n.clone().into_bytes());
            } else {
                model.insert(format!("/matrix/many/{n}"), Vec::new());
            }
        }
        fs.commit(t)?;
    }
    Ok(())
}

/// Session 2 (after reopening): rename, delete, truncate, overwrite.
fn session2(fs: &Ext4, model: &mut BTreeMap<String, Vec<u8>>) -> ext4fs::Result<()> {
    let top = fs.resolve_path(b"/matrix")?;
    let sub1 = fs.resolve_path(b"/matrix/sub1")?;
    let many = fs.resolve_path(b"/matrix/many")?;
    let mut t = fs.begin()?;
    t.rename(top, b"sub0", sub1, b"moved0", false)?;
    let keys: Vec<String> = model.keys().filter(|k| k.starts_with("/matrix/sub0/")).cloned().collect();
    for k in keys {
        let v = model.remove(&k).unwrap();
        model.insert(k.replacen("/matrix/sub0/", "/matrix/sub1/moved0/", 1), v);
    }
    for k in 0..500 {
        let n = format!("entry-1-{k:04}-{}", "x".repeat(k % 37));
        t.unlink(many, n.as_bytes())?;
        model.remove(&format!("/matrix/many/{n}"));
    }
    let big = fs.resolve_path(b"/matrix/big.bin")?;
    t.truncate(big, 1_234_567)?;
    model.get_mut("/matrix/big.bin").unwrap().truncate(1_234_567);
    t.write_file(big, 1000, b"OVERWRITE")?;
    model.get_mut("/matrix/big.bin").unwrap()[1000..1009].copy_from_slice(b"OVERWRITE");
    fs.commit(t)?;
    Ok(())
}

fn ours(fs: &Ext4, model: &BTreeMap<String, Vec<u8>>) -> usize {
    let mut bad = 0;
    for (p, want) in model {
        match fs.resolve_path(p.as_bytes()).and_then(|i| fs.read_inode(i)).and_then(|i| fs.read_all(&i)) {
            Ok(got) if &got == want => {}
            _ => {
                bad += 1;
                if bad < 4 {
                    eprintln!("    mismatch {p}");
                }
            }
        }
    }
    bad
}

fn run(path: &str) -> String {
    let img = match std::fs::read(path) {
        Ok(i) => i,
        Err(e) => return format!("read: {e}"),
    };
    let features = Ext4::open(Arc::new(img.clone())).map(|f| f.superblock().feature_names().join(",")).unwrap_or_default();
    let dev = Arc::new(MemDevice::new(img));
    let opts = RwOptions { allow_no_journal: true };
    let mut model = BTreeMap::new();
    let fs = match Ext4::open_rw_with(dev.clone(), &opts) {
        Ok(f) => f,
        Err(e) => return format!("refused: {e}   [{features}]"),
    };
    if std::env::var("GROUP_COMMIT").is_ok() {
        fs.set_group_commit(Some(std::time::Duration::from_secs(3600))).unwrap();
    }
    if let Err(e) = session1(&fs, &mut model) {
        return format!("session1 FAILED: {e}");
    }
    fs.close().unwrap();
    drop(fs);
    let fs = Ext4::open_rw_with(dev.clone(), &opts).unwrap();
    if std::env::var("GROUP_COMMIT").is_ok() {
        fs.set_group_commit(Some(std::time::Duration::from_secs(3600))).unwrap();
    }
    if let Err(e) = session2(&fs, &mut model) {
        return format!("session2 FAILED: {e}");
    }
    fs.close().unwrap();
    drop(fs);
    let out = dev.snapshot();
    // OUT_DIR: keep the written image (e.g. for e2fsck).
    if let Some(d) = std::env::var_os("OUT_DIR") {
        let name = std::path::Path::new(path).file_name().unwrap();
        std::fs::write(std::path::Path::new(&d).join(name), &out).unwrap();
    }
    let fs = Ext4::open(Arc::new(out.clone())).unwrap();
    let c = fs.check().unwrap();
    let v = fs.verify_checksums().unwrap();
    let bad = ours(&fs, &model);
    let many = fs.read_inode(fs.resolve_path(b"/matrix/many").unwrap()).unwrap();
    let indexed = many.has_flag(0x1000);
    let view = match ext4_view::Ext4::load(Box::new(out)) {
        Ok(vfs) => {
            let mut d = 0;
            for (p, want) in &model {
                if p.contains("sparse") || p.contains("big.bin") {
                    // may carry unwritten extents only via fallocate (not here)
                }
                match vfs.read(p.as_str()) {
                    Ok(got) if &got == want => {}
                    Ok(got) => {
                        d += 1;
                        if d < 3 {
                            let first = got.iter().zip(want.iter()).position(|(a, b)| a != b);
                            eprintln!("    ext4-view differs on {p}: {} vs {} bytes, first diff {first:?}", got.len(), want.len());
                        }
                    }
                    Err(e) => {
                        d += 1;
                        if d < 3 {
                            eprintln!("    ext4-view error on {p}: {e}");
                        }
                    }
                }
            }
            format!("ext4-view diffs {d}")
        }
        Err(e) => format!("ext4-view n/a ({})", e.to_string().chars().take(40).collect::<String>()),
    };
    let verdict = if c.is_clean() && v.failures.is_empty() && bad == 0 { "OK " } else { "BAD" };
    let mut s = format!(
        "{verdict} files {} model-mismatch {bad} problems {} csum-fail {} many-dir indexed={indexed} {view}",
        model.len(),
        c.problems.len(),
        v.failures.len()
    );
    for p in c.problems.iter().take(3) {
        s.push_str(&format!("\n      {p}"));
    }
    s
}

fn main() {
    for p in std::env::args().skip(1) {
        let name = std::path::Path::new(&p).file_name().unwrap().to_string_lossy().to_string();
        println!("{name:<28} {}", run(&p));
    }
}
