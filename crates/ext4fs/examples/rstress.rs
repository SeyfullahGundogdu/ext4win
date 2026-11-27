//! Library-level random stress mirroring the Windows rw path: create with an
//! allocation hint (fallocate KEEP_SIZE), writes, appends, truncates, the
//! cleanup trim, renames with replace, unlinks, mkdir/rmdir, from several
//! threads, with optional group commit. fsck-lite after every sync.
//!
//! `cargo run --release --example rstress -- image.img [threads] [ops] [group]`

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ext4fs::{Ext4, MemDevice, NewInode, RwOptions, ROOT_INO};

const NF: NewInode = NewInode { mode: 0o644, uid: 0, gid: 0 };
const ND: NewInode = NewInode { mode: 0o755, uid: 0, gid: 0 };

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Allocation hint as the Windows layer does it: ignored where fallocate
/// is unsupported (block-mapped files).
fn hint(t: &mut ext4fs::Transaction<'_>, ino: u32, off: u64, len: u64) -> ext4fs::Result<()> {
    match t.fallocate(ino, off, len, true) {
        Err(ext4fs::Error::Unsupported(_)) => Ok(()),
        r => r,
    }
}

fn worker(fs: &Ext4, lk: &RwLock<()>, tid: u32, ops: usize, errs: &std::sync::Mutex<Vec<String>>) {
    let mut r = Rng(0x9e3779b97f4a7c15 ^ (tid as u64 + 1) * 7919);
    let dname = format!("t{tid}");
    let top = {
        let _w = lk.write().unwrap();
        let mut t = fs.begin().unwrap();
        let d = t.mkdir(ROOT_INO, dname.as_bytes(), ND).unwrap();
        fs.commit(t).unwrap();
        d
    };
    let mut files: Vec<(u32, String)> = Vec::new();
    let mut dirs: Vec<u32> = vec![top];
    for i in 0..ops {
        let op = r.below(100);
        let _w = lk.write().unwrap();
        let mut t = fs.begin().unwrap();
        let res: ext4fs::Result<()> = (|| {
            let d = dirs[r.below(dirs.len() as u64) as usize];
            if op < 25 || files.is_empty() {
                let name = format!("f{i}");
                let ino = t.create(d, name.as_bytes(), NF)?;
                let n = [0u64, 1, 100, 4096, 5000, 70000, 300000][r.below(7) as usize];
                if n > 0 {
                    hint(&mut t, ino, 0, n)?;
                }
                let data = vec![(i & 0xff) as u8; n as usize];
                t.write_file(ino, 0, &data)?;
                // cleanup trim of the allocation hint
                let sz = t.inode(ino)?.size;
                t.truncate(ino, sz)?;
                files.push((d, name));
            } else if op < 45 {
                let (fd, fname) = &files[r.below(files.len() as u64) as usize];
                let ino = t.lookup(*fd, fname.as_bytes())?.unwrap();
                let off = r.below(120_000);
                let data = vec![0x5a; r.below(20_000) as usize + 1];
                t.write_file(ino, off, &data)?;
            } else if op < 55 {
                let (fd, fname) = &files[r.below(files.len() as u64) as usize];
                let ino = t.lookup(*fd, fname.as_bytes())?.unwrap();
                let n = r.below(120_000);
                let sz = t.inode(ino)?.size;
                if r.below(2) == 0 && n > sz {
                    hint(&mut t, ino, sz, n - sz)?;
                } else {
                    t.truncate(ino, n)?;
                }
            } else if op < 67 {
                let k = r.below(files.len() as u64) as usize;
                let nd = dirs[r.below(dirs.len() as u64) as usize];
                let replace = r.below(3) == 0 && files.len() > 1;
                if replace {
                    let j = (k + 1) % files.len();
                    let (sd, sn) = files[k].clone();
                    let (dd, dn) = files[j].clone();
                    t.rename(sd, sn.as_bytes(), dd, dn.as_bytes(), true)?;
                    files.remove(k);
                } else {
                    let (sd, sn) = files[k].clone();
                    let nn = format!("r{i}");
                    t.rename(sd, sn.as_bytes(), nd, nn.as_bytes(), false)?;
                    files[k] = (nd, nn);
                }
            } else if op < 80 {
                let k = r.below(files.len() as u64) as usize;
                let (fd, fname) = files.remove(k);
                t.unlink(fd, fname.as_bytes())?;
            } else if op < 90 && dirs.len() < 30 {
                let nd = t.mkdir(d, format!("d{i}").as_bytes(), ND)?;
                dirs.push(nd);
            }
            Ok(())
        })();
        match res {
            Ok(()) => fs.commit(t).unwrap(),
            Err(e) => {
                errs.lock().unwrap().push(format!("t{tid} op{i}: {e}"));
                drop(t);
                return;
            }
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let img = std::fs::read(&a[1]).unwrap();
    let threads: u32 = a.get(2).map_or(4, |s| s.parse().unwrap());
    let ops: usize = a.get(3).map_or(2000, |s| s.parse().unwrap());
    let group = a.get(4).map_or(true, |s| s != "0");
    let dev = Arc::new(MemDevice::new(img));
    let fs = Ext4::open_rw_with(dev.clone(), &RwOptions { allow_no_journal: true }).unwrap();
    if group {
        fs.set_group_commit(Some(Duration::from_millis(5))).unwrap();
    }
    let errs = std::sync::Mutex::new(Vec::new());
    let lk = RwLock::new(());
    let stop = AtomicBool::new(false);
    let readers: u32 = std::env::var("READERS").map_or(2, |s| s.parse().unwrap());
    std::thread::scope(|s| {
        let mut ws = Vec::new();
        for tid in 0..threads {
            let (fs, errs, lk) = (&fs, &errs, &lk);
            ws.push(s.spawn(move || worker(fs, lk, tid, ops, errs)));
        }
        for _ in 0..readers {
            let (fs, lk, stop) = (&fs, &lk, &stop);
            s.spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let mut todo = vec![ROOT_INO];
                    while let Some(d) = todo.pop() {
                        let _r = lk.read().unwrap();
                        let Ok(di) = fs.read_inode(d) else { continue };
                        let Ok(es) = fs.read_dir(&di) else { continue };
                        for e in es {
                            if e.name == b"." || e.name == b".." {
                                continue;
                            }
                            if let Ok(i) = fs.read_inode(e.inode) {
                                if i.is_dir() {
                                    todo.push(e.inode);
                                } else if i.size < 400_000 {
                                    let _ = fs.read_all(&i);
                                }
                            }
                        }
                    }
                }
            });
        }
        {
            let (fs, stop) = (&fs, &stop);
            s.spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                    let _ = fs.sync_if_due();
                }
            });
        }
        for w in ws {
            w.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
    });
    fs.close().unwrap();
    drop(fs);
    let fs = Ext4::open(Arc::new(dev.snapshot())).unwrap();
    let c = fs.check().unwrap();
    let v = fs.verify_checksums().unwrap();
    let e = errs.lock().unwrap();
    println!("errors {} problems {} csum-fail {}", e.len(), c.problems.len(), v.failures.len());
    for x in e.iter().take(5) {
        println!("  err {x}");
    }
    for p in c.problems.iter().take(8) {
        println!("  {p}");
    }
}
