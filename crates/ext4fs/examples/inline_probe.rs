//! On a copy of an image: convert every inline-data file (append) and
//! inline directory (add an entry), then require a clean fsck-lite.
use std::sync::Arc;
use ext4fs::{Ext4, MemDevice, NewInode, ROOT_INO};
fn main() {
    for p in std::env::args().skip(1) {
        let img = std::fs::read(&p).unwrap();
        let ro = Ext4::open(Arc::new(img.clone())).unwrap();
        // Find inline files/dirs by walking the tree.
        let (mut files, mut dirs) = (Vec::new(), Vec::new());
        let mut stack = vec![ROOT_INO];
        let mut seen = std::collections::HashSet::new();
        while let Some(d) = stack.pop() {
            if !seen.insert(d) { continue; }
            let Ok(di) = ro.read_inode(d) else { continue };
            if di.has_flag(0x1000_0000) { dirs.push(d); }
            let Ok(ents) = ro.read_dir(&di) else { continue };
            for e in ents {
                if e.name == b"." || e.name == b".." { continue; }
                let Ok(i) = ro.read_inode(e.inode) else { continue };
                if i.is_dir() { stack.push(e.inode); }
                else if i.is_regular() && i.has_flag(0x1000_0000) { files.push((e.inode, ro.read_all(&i).unwrap_or_default())); }
            }
        }
        let before = ro.check().map(|c| c.problems.len()).unwrap_or(usize::MAX);
        drop(ro);
        let dev = Arc::new(MemDevice::new(img));
        let fs = match Ext4::open_rw_with(dev.clone(), &ext4fs::RwOptions { allow_no_journal: true }) {
            Ok(f) => f,
            Err(e) => { println!("{p}: open_rw refused: {e}"); continue; }
        };
        let mut t = fs.begin().unwrap();
        let mut errs = Vec::new();
        for (ino, _) in &files { if let Err(e) = t.write_file(*ino, u64::MAX >> 40, b"X") { errs.push(format!("file {ino}: {e}")); } }
        for &d in &dirs {
            if let Err(e) = t.create(d, b"added-by-probe", NewInode { mode: 0o644, uid: 0, gid: 0 }) { errs.push(format!("dir {d}: {e}")); }
        }
        let committed = if errs.is_empty() { fs.commit(t).is_ok() } else { drop(t); false };
        fs.close().unwrap();
        drop(fs);
        let out = Ext4::open(Arc::new(dev.snapshot())).unwrap();
        let c = out.check().unwrap();
        let mut bad = 0;
        for (ino, old) in &files {
            let i = out.read_inode(*ino).unwrap();
            let now = out.read_all(&i).unwrap();
            if !now.starts_with(old) || i.has_flag(0x1000_0000) { bad += 1; }
        }
        for &d in &dirs {
            let di = out.read_inode(d).unwrap();
            if di.has_flag(0x1000_0000) || out.lookup(&di, b"added-by-probe").unwrap().is_none() { bad += 1; }
        }
        println!("{}: {} inline files, {} inline dirs; problems before {before}, after {}; committed {committed}; bad {bad}; errors {:?}",
            std::path::Path::new(&p).file_name().unwrap().to_string_lossy(), files.len(), dirs.len(), c.problems.len(), errs);
        for x in c.problems.iter().take(3) { println!("    {x}"); }
    }
}
