//! Robustness / compatibility harness over a directory of ext2/3/4 images
//! (e.g. the e2fsprogs test corpus). For every image:
//!
//! * open read-only (journal replay), walk the whole tree, read every file,
//!   verify checksums, run fsck-lite: must never panic or hang;
//! * where ext4-view can also open it, compare every file's contents;
//! * if the image is writable and fsck-lite finds it clean, run a write
//!   workload on an in-memory copy and require it to stay clean and
//!   ext4-view-readable.
//!
//! `cargo run --release --example corpus -- <dir>`

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use ext4fs::{Ext4, MemDevice, NewInode, ROOT_INO};

#[derive(Default, Debug)]
struct Outcome {
    opened: String,
    walked: usize,
    read_errors: usize,
    csum_failures: usize,
    problems: usize,
    view: String,
    diffs: usize,
    rw: String,
}

fn walk(fs: &Ext4) -> (BTreeMap<String, Vec<u8>>, usize) {
    let mut out = BTreeMap::new();
    let mut errs = 0;
    let mut stack = vec![("/".to_string(), ROOT_INO, 0)];
    let mut seen = std::collections::HashSet::new();
    while let Some((dir, ino, depth)) = stack.pop() {
        if depth > 64 || !seen.insert(ino) || out.len() > 200_000 {
            continue;
        }
        let Ok(d) = fs.read_inode(ino) else {
            errs += 1;
            continue;
        };
        let Ok(ents) = fs.read_dir(&d) else {
            errs += 1;
            continue;
        };
        for e in ents {
            if e.name == b"." || e.name == b".." {
                continue;
            }
            let n = e.name_lossy();
            let p = if dir == "/" { format!("/{n}") } else { format!("{dir}/{n}") };
            let Ok(i) = fs.read_inode(e.inode) else {
                errs += 1;
                continue;
            };
            if i.is_dir() {
                stack.push((p, e.inode, depth + 1));
            } else if i.is_regular() && i.size < 64 << 20 {
                match fs.read_all(&i) {
                    Ok(data) => {
                        out.insert(p, data);
                    }
                    Err(_) => errs += 1,
                }
            } else if i.is_symlink() && fs.read_link(&i).is_err() {
                errs += 1;
            }
        }
    }
    (out, errs)
}

fn view_contents(img: &[u8], paths: &BTreeMap<String, Vec<u8>>) -> Result<usize, String> {
    let fs = ext4_view::Ext4::load(Box::new(img.to_vec())).map_err(|e| format!("{e}"))?;
    let mut diffs = 0;
    for (p, ours) in paths {
        // ext4-view does not handle unwritten extents; skip files that have them.
        if let Ok(theirs) = fs.read(p.as_str()) {
            if theirs != *ours {
                diffs += 1;
                let first = theirs.iter().zip(ours.iter()).position(|(a, b)| a != b);
                eprintln!("  DIFF {p}: ext4-view {} bytes, ext4fs {} bytes, first difference at {first:?}", theirs.len(), ours.len());
            }
        }
    }
    Ok(diffs)
}

fn rw_workload(img: Vec<u8>, view_ok_before: bool, name: &std::ffi::OsStr) -> Result<String, String> {
    let dev = Arc::new(MemDevice::new(img));
    let opts = ext4fs::RwOptions { allow_no_journal: true };
    let fs = Ext4::open_rw_with(dev.clone(), &opts).map_err(|e| format!("open_rw refused: {e}"))?;
    if std::env::var_os("GROUP_COMMIT").is_some() {
        fs.set_group_commit(Some(std::time::Duration::from_secs(3600))).map_err(|e| e.to_string())?;
    }
    let ni = NewInode { mode: 0o644, uid: 0, gid: 0 };
    let nd = NewInode { mode: 0o755, uid: 0, gid: 0 };
    let r = (|| -> ext4fs::Result<()> {
        let mut t = fs.begin()?;
        let d = t.mkdir(ROOT_INO, b"corpus-test-dir", nd)?;
        for k in 0..20 {
            let f = t.create(d, format!("file{k}").as_bytes(), ni)?;
            t.write_file(f, 0, &vec![k as u8; 1000 * (k + 1)])?;
        }
        fs.commit(t)?;
        let mut t = fs.begin()?;
        for k in 0..10 {
            t.unlink(d, format!("file{k}").as_bytes())?;
        }
        t.rename(d, b"file15", ROOT_INO, b"corpus-moved", false)?;
        fs.commit(t)?;
        Ok(())
    })();
    let enospc = matches!(r, Err(ext4fs::Error::NoSpace));
    if let Err(e) = r {
        if !enospc {
            return Err(format!("write workload failed: {e}"));
        }
    }
    fs.close().map_err(|e| format!("close: {e}"))?;
    drop(fs);
    let out = dev.snapshot();
    // OUT_DIR: keep the written image (e.g. for e2fsck).
    if let Some(d) = std::env::var_os("OUT_DIR") {
        let _ = std::fs::write(std::path::Path::new(&d).join(name), &out);
    }
    let fs = Ext4::open(Arc::new(out.clone())).map_err(|e| format!("reopen: {e}"))?;
    let c = fs.check().map_err(|e| format!("check: {e}"))?;
    if !c.is_clean() {
        return Err(format!("NOT CLEAN after writes: {:?}", &c.problems[..c.problems.len().min(3)]));
    }
    if enospc {
        return Ok("ok (ran out of space; aborted cleanly)".into());
    }
    let view = match ext4_view::Ext4::load(Box::new(out)) {
        Ok(v) => v,
        Err(e) if !view_ok_before => return Ok(format!("ok (writes clean; ext4-view n/a: {})", e.to_string().chars().take(50).collect::<String>())),
        Err(e) => return Err(format!("ext4-view cannot load after writes: {e}")),
    };
    let got = match view.read("/corpus-moved") {
        Ok(g) => g,
        // ext4-view refuses metadata_csum inodes smaller than 132 bytes
        // (valid ext4: only the low 16 checksum bits are stored).
        Err(e) if e.to_string().contains("is truncated") => return Ok("ok (writes clean; ext4-view n/a: 128-byte csum inodes)".into()),
        Err(e) => return Err(format!("ext4-view read: {e}")),
    };
    if got != vec![15u8; 16_000] {
        return Err("ext4-view sees wrong data after writes".into());
    }
    Ok("ok (writes clean, ext4-view agrees)".into())
}

fn run(path: &std::path::Path) -> Outcome {
    let mut o = Outcome::default();
    let img = match std::fs::read(path) {
        Ok(v) => v,
        Err(e) => {
            o.opened = format!("read error {e}");
            return o;
        }
    };
    let fs = match Ext4::open(Arc::new(img.clone())) {
        Ok(fs) => fs,
        Err(e) => {
            o.opened = format!("refused: {e}");
            return o;
        }
    };
    let j = fs.journal_report();
    o.opened = if j.needed_recovery { format!("ok (replayed {} txns)", j.transactions) } else { "ok".into() };
    let (files, errs) = walk(&fs);
    o.walked = files.len();
    o.read_errors = errs;
    o.csum_failures = fs.verify_checksums().map(|r| r.failures.len()).unwrap_or(usize::MAX);
    let clean = match fs.check() {
        Ok(c) => {
            o.problems = c.problems.len();
            c.is_clean()
        }
        Err(_) => {
            o.problems = usize::MAX;
            false
        }
    };
    drop(fs);
    match view_contents(&img, &files) {
        Ok(d) => {
            o.view = "loads".into();
            o.diffs = d;
        }
        Err(e) => o.view = format!("refuses ({})", e.chars().take(40).collect::<String>()),
    }
    o.rw = if !clean {
        "skipped (not clean)".into()
    } else if img.len() > 256 << 20 {
        "skipped (large)".into()
    } else {
        match rw_workload(img, o.view == "loads", path.file_name().unwrap()) {
            Ok(s) => s,
            Err(e) => e,
        }
    };
    o
}

fn main() {
    let dir = std::env::args().nth(1).expect("directory of images");
    let mut paths: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    let (mut panics, mut hangs, mut rw_ok, mut rw_bad, mut diffs) = (0, 0, 0, 0, 0);
    for p in &paths {
        let (tx, rx) = mpsc::channel();
        let pp = p.clone();
        std::thread::spawn(move || {
            let r = catch_unwind(AssertUnwindSafe(|| run(&pp)));
            let _ = tx.send(r);
        });
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        match rx.recv_timeout(Duration::from_secs(120)) {
            Ok(Ok(o)) => {
                if o.rw.starts_with("ok") {
                    rw_ok += 1;
                } else if !o.rw.starts_with("skipped") && !o.rw.starts_with("open_rw refused") {
                    rw_bad += 1;
                }
                diffs += o.diffs;
                println!(
                    "{name:<40} open={} files={} read_err={} csum_fail={} problems={} view={} diffs={} rw={}",
                    o.opened, o.walked, o.read_errors, o.csum_failures, o.problems, o.view, o.diffs, o.rw
                );
            }
            Ok(Err(_)) => {
                panics += 1;
                println!("{name:<40} PANIC");
            }
            Err(_) => {
                hangs += 1;
                println!("{name:<40} HANG (>120 s)");
            }
        }
    }
    println!(
        "\n{} images: {panics} panics, {hangs} hangs, {diffs} content differences vs ext4-view, rw workload ok on {rw_ok}, failed on {rw_bad}",
        paths.len()
    );
}
