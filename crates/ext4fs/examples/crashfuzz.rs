//! Randomized crash fuzzing: a deterministic random workload (create with
//! preallocation, write, truncate, rename/replace, unlink, mkdir, syncs) with
//! group commit on a CrashDevice; power is cut at many points, with the
//! write cache kept in order or randomly reordered/lost. Every resulting
//! image must open (with journal replay) and be clean under fsck-lite and
//! the checksum verifier.
//!
//! `cargo run --release --example crashfuzz -- image.img [seeds] [ops] [cuts]`

use std::sync::Arc;
use std::time::Duration;

use ext4fs::{CrashDevice, Ext4, NewInode, RwOptions, ROOT_INO};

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

fn workload(fs: &Ext4, seed: u64, ops: usize) -> ext4fs::Result<()> {
    let mut r = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) | 1);
    fs.set_group_commit(Some(Duration::from_secs(3600)))?;
    let mut files: Vec<(u32, String)> = Vec::new();
    let mut dirs = vec![ROOT_INO];
    for i in 0..ops {
        let op = r.below(100);
        let mut t = fs.begin()?;
        let d = dirs[r.below(dirs.len() as u64) as usize];
        if op < 30 || files.is_empty() {
            let name = format!("f{i}");
            let ino = t.create(d, name.as_bytes(), NF)?;
            let n = [0u64, 10, 3000, 70_000, 400_000][r.below(5) as usize];
            match t.fallocate(ino, 0, n, true) {
                Err(ext4fs::Error::Unsupported(_)) | Ok(()) => {}
                Err(e) => return Err(e),
            }
            t.write_file(ino, 0, &vec![(i % 251) as u8; n as usize])?;
            files.push((d, name));
        } else if op < 50 {
            let (fd, f) = &files[r.below(files.len() as u64) as usize];
            let ino = t.lookup(*fd, f.as_bytes())?.unwrap();
            t.write_file(ino, r.below(200_000), &vec![0xA5; r.below(30_000) as usize + 1])?;
        } else if op < 60 {
            let (fd, f) = &files[r.below(files.len() as u64) as usize];
            let ino = t.lookup(*fd, f.as_bytes())?.unwrap();
            t.truncate(ino, r.below(150_000))?;
        } else if op < 72 {
            let k = r.below(files.len() as u64) as usize;
            if r.below(3) == 0 && files.len() > 1 {
                let j = (k + 1) % files.len();
                let (sd, sn) = files[k].clone();
                let (dd, dn) = files[j].clone();
                t.rename(sd, sn.as_bytes(), dd, dn.as_bytes(), true)?;
                files.remove(k);
            } else {
                let nd = dirs[r.below(dirs.len() as u64) as usize];
                let (sd, sn) = files[k].clone();
                let nn = format!("r{i}");
                t.rename(sd, sn.as_bytes(), nd, nn.as_bytes(), false)?;
                files[k] = (nd, nn);
            }
        } else if op < 85 {
            let (fd, f) = files.remove(r.below(files.len() as u64) as usize);
            t.unlink(fd, f.as_bytes())?;
        } else if op < 93 && dirs.len() < 25 {
            dirs.push(t.mkdir(d, format!("d{i}").as_bytes(), ND)?);
        }
        fs.commit(t)?;
        if r.below(15) == 0 {
            fs.sync()?;
        }
    }
    fs.sync()
}

fn run(img: &[u8], seed: u64, ops: usize, crash_at: usize) -> Arc<CrashDevice> {
    let dev = Arc::new(CrashDevice::new(img.to_vec(), crash_at));
    if let Ok(fs) = Ext4::open_rw_with(dev.clone(), &RwOptions { allow_no_journal: false }) {
        let _ = workload(&fs, seed, ops);
        let _ = fs.close();
    }
    dev
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let img = std::fs::read(&a[1]).unwrap();
    let seeds: u64 = a.get(2).map_or(4, |s| s.parse().unwrap());
    let ops: usize = a.get(3).map_or(150, |s| s.parse().unwrap());
    let cuts: usize = a.get(4).map_or(30, |s| s.parse().unwrap());
    let (mut images, mut bad) = (0, 0);
    for seed in 1..=seeds {
        let full = run(&img, seed, ops, usize::MAX);
        let w = full.write_count();
        // The uncrashed run itself must be clean.
        let fs = Ext4::open(Arc::new(full.power_loss(|_| true))).unwrap();
        assert!(fs.check().unwrap().is_clean(), "seed {seed}: uncrashed run not clean");
        let mut r = Rng(seed * 7 + 3);
        for c in 0..cuts {
            let at = if c == 0 { w / 2 } else { r.below(w as u64 + 1) as usize };
            for mode in 0..2 {
                let dev = run(&img, seed, ops, at);
                let mut r2 = Rng(at as u64 * 31 + mode + 1);
                let out = dev.power_loss(|_| mode == 0 || r2.below(2) == 0);
                // OUT_DIR: keep every crash image (e.g. for e2fsck).
                if let Some(d) = std::env::var_os("OUT_DIR") {
                    let p = std::path::Path::new(&d).join(format!("s{seed}_c{at}_m{mode}.img"));
                    std::fs::write(p, &out).unwrap();
                }
                images += 1;
                let verdict = match Ext4::open(Arc::new(out)) {
                    Ok(fs) => {
                        let c = fs.check().unwrap();
                        let v = fs.verify_checksums().unwrap();
                        if c.is_clean() && v.failures.is_empty() {
                            None
                        } else {
                            Some(format!("{:?} {:?}", &c.problems[..c.problems.len().min(3)], &v.failures[..v.failures.len().min(2)]))
                        }
                    }
                    Err(e) => Some(format!("open: {e}")),
                };
                if let Some(v) = verdict {
                    bad += 1;
                    println!("  seed {seed} cut {at}/{w} reorder={}: {v}", mode == 1);
                }
            }
        }
        println!("seed {seed}: {w} writes, {cuts} cut points x 2 cache modes");
    }
    println!("{images} crash images, {bad} bad");
}
