//! ext4win: mount Linux ext2/ext3/ext4 filesystems read-only on Windows.

mod disk;
mod mount;
mod volume;
mod winfsp;

use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};


use ext4fs::{Ext4, OpenOptions};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

const USAGE: &str = "\
ext4win - read-only ext2/ext3/ext4 for Windows (via WinFsp)

USAGE:
  ext4win list                              find ext partitions on physical disks (admin)
  ext4win mount <SOURCE> [MOUNTPOINT]       mount until Ctrl+C
  ext4win mount --all                       mount every ext partition found
  ext4win info  <SOURCE>                    show superblock details
  ext4win ls    <SOURCE> [PATH]             list a directory without mounting
  ext4win cat   <SOURCE> <PATH>             write a file to stdout without mounting
  ext4win verify <SOURCE>                   check checksums and consistency (read-only)

SOURCE:   disk2p5 | \\\\.\\PhysicalDrive2 --partition 5 | path\\to\\image.img
MOUNTPOINT: drive letter (X:) or a non-existent directory; default: a free letter

OPTIONS:
  --partition N    partition number for a disk or image
  --rw             mount read-write (journaled, crash-safe). Changes are
                   batched and made durable within ~1 s (like Linux's
                   journal commit interval); FlushFileBuffers forces it
  --sync           with --rw: make every operation durable before it returns
  --allow-disk-rw  required to use --rw on a physical disk (experimental!)
  --allow-no-journal  with --rw: also write filesystems without a journal
                   (ext2 style: not crash-safe, e2fsck needed after a crash)
  --no-journal     do not replay a dirty journal (see the on-disk state as is)
  --follow-symlinks  show symlinks as the files/folders they point to instead of
                     as Windows symbolic links (the default)
  --stop-file P    unmount cleanly as soon as file P exists (for scripts)
  -v, --verbose    log every failed lookup
";

struct Args {
    cmd: String,
    pos: Vec<String>,
    partition: Option<u32>,
    no_journal: bool,
    verbose: bool,
    all: bool,
    follow_symlinks: bool,
    rw: bool,
    stop_file: Option<String>,
    sync_writes: bool,
    allow_disk_rw: bool,
    allow_no_journal: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().ok_or_else(|| USAGE.to_string())?;
    let mut a = Args { cmd, pos: Vec::new(), partition: None, no_journal: false, verbose: false, all: false, follow_symlinks: false, rw: false, stop_file: None, sync_writes: false, allow_disk_rw: false, allow_no_journal: false };
    while let Some(s) = it.next() {
        match s.as_str() {
            "--partition" | "-p" => {
                let v = it.next().ok_or("--partition needs a number")?;
                a.partition = Some(v.parse().map_err(|_| "--partition needs a number")?);
            }
            "--no-journal" => a.no_journal = true,
            "-v" | "--verbose" => a.verbose = true,
            "--all" => a.all = true,
            "--follow-symlinks" => a.follow_symlinks = true,
            "--rw" => a.rw = true,
            "--sync" => a.sync_writes = true,
            "--allow-disk-rw" => a.allow_disk_rw = true,
            "--allow-no-journal" => a.allow_no_journal = true,
            "--stop-file" => a.stop_file = Some(it.next().ok_or("--stop-file needs a path")?),
            "-h" | "--help" => return Err(USAGE.to_string()),
            _ if s.starts_with("--") => return Err(format!("unknown option {s}\n\n{USAGE}")),
            _ => a.pos.push(s),
        }
    }
    Ok(a)
}

fn open_fs(a: &Args, spec: &str) -> Result<(Ext4, String), String> {
    if a.rw && a.cmd == "mount" {
        let lower = spec.to_ascii_lowercase();
        let physical = lower.starts_with("disk") || lower.starts_with(r"\.\physicaldrive");
        if physical && !a.allow_disk_rw {
            return Err(format!(
                "refusing to mount physical disk {spec} read-write without --allow-disk-rw.\n\
                 Write support is experimental and has only been tested on image files.\n\
                 Back up the partition first, then add --allow-disk-rw if you accept the risk."
            ));
        }
        let t = disk::open_source_rw(spec, a.partition)?;
        let w = t.wdev.ok_or("device could not be opened for writing")?;
        let opts = ext4fs::RwOptions { allow_no_journal: a.allow_no_journal };
        let fs = Ext4::open_rw_with(w, &opts).map_err(|e| format!("{}: {e}", t.description))?;
        if !a.sync_writes {
            // Like ext4's default commit interval (5 s), but shorter: at most
            // ~1 s of recent changes can be lost in a crash; the filesystem
            // itself always stays consistent.
            fs.set_group_commit(Some(std::time::Duration::from_secs(1))).map_err(|e| e.to_string())?;
        }
        let j = fs.journal_report();
        if j.needed_recovery && j.transactions > 0 {
            eprintln!("note: replayed {} journal transactions ({} blocks) to disk before mounting", j.transactions, j.blocks);
        }
        return Ok((fs, t.description));
    }
    let t = disk::open_source(spec, a.partition)?;
    let opts = OpenOptions { replay_journal: !a.no_journal, ..Default::default() };
    let fs = Ext4::open_with(t.dev, &opts).map_err(|e| format!("{}: {e}", t.description))?;
    let j = fs.journal_report();
    if j.needed_recovery {
        if j.transactions > 0 {
            eprintln!(
                "note: {} was not cleanly unmounted; replayed {} journal transactions ({} blocks) in memory",
                t.description, j.transactions, j.blocks
            );
        } else if a.no_journal {
            eprintln!("warning: {} needs journal recovery; showing on-disk state without it", t.description);
        }
    }
    for w in &j.warnings {
        eprintln!("warning: {w}");
    }
    Ok((fs, t.description))
}

fn human(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", units[u])
}

static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn on_ctrl(_t: u32) -> i32 {
    STOP.store(true, Ordering::SeqCst);
    1
}

fn wait_for_ctrl_c(stop_file: Option<&str>) {
    unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
    while !STOP.load(Ordering::SeqCst) && !stop_file.is_some_and(|p| std::path::Path::new(p).exists()) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn cmd_mount(a: &Args) -> Result<(), String> {
    winfsp::Api::get()?;
    let mut specs: Vec<(String, Option<String>)> = Vec::new();
    if a.all {
        let (found, errors) = disk::scan();
        for e in errors {
            eprintln!("warning: {e}");
        }
        if found.is_empty() {
            return Err("no ext2/3/4 partitions found".into());
        }
        specs.extend(found.into_iter().map(|f| (f.spec, None)));
    } else {
        let src = a.pos.first().ok_or("mount: missing SOURCE")?;
        specs.push((src.clone(), a.pos.get(1).cloned()));
    }
    let mut mounts = Vec::new();
    for (spec, mp) in &specs {
        let (fs, desc) = match open_fs(a, spec) {
            Ok(x) => x,
            Err(e) if a.all => {
                eprintln!("skipping {spec}: {e}");
                continue;
            }
            Err(e) => return Err(e),
        };
        let vol = volume::Volume::new(fs, a.verbose, !a.follow_symlinks, a.rw)?;
        let label = vol.label.clone();
        let m = mount::mount(vol, mp.as_deref())?;
        println!("mounted {desc} ('{label}') {} at {}", if a.rw { "read-write" } else { "read-only" }, m.mount_point);
        mounts.push(m);
    }
    if mounts.is_empty() {
        return Err("nothing mounted".into());
    }
    println!("press Ctrl+C to unmount");
    wait_for_ctrl_c(a.stop_file.as_deref());
    println!("unmounting...");
    drop(mounts);
    Ok(())
}

fn cmd_list() -> Result<(), String> {
    let (found, errors) = disk::scan();
    for e in &errors {
        eprintln!("warning: {e}");
    }
    if found.is_empty() {
        println!("no ext2/3/4 filesystems found");
    }
    for f in found {
        println!(
            "{:<10} {:<5} {:>10}  label '{}'  uuid {}{}",
            f.spec,
            f.sb.kind(),
            human(f.size),
            f.sb.label(),
            f.sb.uuid_string(),
            match f.sb.last_mounted_path() {
                p if p.is_empty() => String::new(),
                p => format!("  (last mounted at {p})"),
            }
        );
    }
    Ok(())
}

fn cmd_info(a: &Args) -> Result<(), String> {
    let (fs, desc) = open_fs(a, a.pos.first().ok_or("info: missing SOURCE")?)?;
    let sb = fs.superblock();
    let bs = fs.block_size();
    println!("source:        {desc}");
    println!("type:          {}", sb.kind());
    println!("label:         {}", sb.label());
    println!("uuid:          {}", sb.uuid_string());
    println!("block size:    {bs}");
    println!("size:          {} ({} blocks)", human(sb.blocks_count * bs), sb.blocks_count);
    println!("free:          {}", human(sb.free_blocks_count * bs));
    println!("inodes:        {} ({} free), {} bytes each", sb.inodes_count, sb.free_inodes_count, sb.inode_size);
    println!("block groups:  {}", sb.group_count());
    println!("last mounted:  {}", sb.last_mounted_path());
    println!("features:      {}", sb.feature_names().join(" "));
    Ok(())
}

fn cmd_verify(a: &Args) -> Result<(), String> {
    let (fs, desc) = open_fs(a, a.pos.first().ok_or("verify: missing SOURCE")?)?;
    let r = fs.verify_checksums().map_err(|e| e.to_string())?;
    println!("{desc}: checksums: {}", r.scheme);
    println!(
        "  checked {}: superblock {}, group descriptors {}, bitmaps {}, inodes {}, extent blocks {}, dir blocks {}, htree blocks {}",
        r.checked(), r.superblock, r.group_descs, r.bitmaps, r.inodes, r.extent_blocks, r.dir_blocks, r.dx_blocks
    );
    if r.failures.is_empty() {
        println!("  all checksums OK");
    }
    // Structural check (block ownership vs bitmaps, counts, links).
    match fs.check() {
        Ok(c) => {
            println!(
                "consistency: {} inodes in use, {} directories, {} blocks in use",
                c.inodes_in_use, c.directories, c.blocks_in_use
            );
            for n in &c.notes {
                println!("  note: {n}");
            }
            for p in &c.problems {
                println!("  PROBLEM: {p}");
            }
            if c.is_clean() {
                println!("  no problems found");
                Ok(())
            } else {
                Err(format!("{} problems found", c.problems.len()))
            }
        }
        Err(e) => Err(format!("consistency check could not run: {e}")),
    }
}

fn cmd_ls(a: &Args) -> Result<(), String> {
    let (fs, _) = open_fs(a, a.pos.first().ok_or("ls: missing SOURCE")?)?;
    let path = a.pos.get(1).map(String::as_str).unwrap_or("/").replace('\\', "/");
    let ino = fs.resolve_path(path.as_bytes()).map_err(|e| format!("{path}: {e}"))?;
    let dir = fs.read_inode(ino).map_err(|e| e.to_string())?;
    let mut ents = fs.read_dir(&dir).map_err(|e| format!("{path}: {e}"))?;
    ents.sort_by(|x, y| x.name.cmp(&y.name));
    let mut out = std::io::stdout().lock();
    for e in ents {
        let Ok(i) = fs.read_inode(e.inode) else { continue };
        let kind = match i.file_type() {
            ext4fs::FileType::Directory => 'd',
            ext4fs::FileType::Symlink => 'l',
            ext4fs::FileType::Regular => '-',
            _ => '?',
        };
        let mut line = format!("{kind}{:04o} {:>6} {:>6} {:>14}  {}", i.permissions(), i.uid, i.gid, i.size, e.name_lossy());
        if i.is_symlink() {
            if let Ok(t) = fs.read_link(&i) {
                line.push_str(&format!(" -> {}", String::from_utf8_lossy(&t)));
            }
        }
        let _ = writeln!(out, "{line}");
    }
    Ok(())
}

fn cmd_cat(a: &Args) -> Result<(), String> {
    let (fs, _) = open_fs(a, a.pos.first().ok_or("cat: missing SOURCE")?)?;
    let path = a.pos.get(1).ok_or("cat: missing PATH")?.replace('\\', "/");
    let ino = fs.resolve_path(path.as_bytes()).map_err(|e| format!("{path}: {e}"))?;
    let inode = fs.read_inode(ino).map_err(|e| e.to_string())?;
    let map = fs.file_map(&inode).map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0;
    loop {
        let n = fs.read_at(&inode, &map, off, &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        off += n as u64;
    }
    Ok(())
}

fn main() -> ExitCode {
    let a = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let r = match a.cmd.as_str() {
        "list" => cmd_list(),
        "mount" => cmd_mount(&a),
        "info" => cmd_info(&a),
        "ls" => cmd_ls(&a),
        "cat" => cmd_cat(&a),
        "verify" => cmd_verify(&a),
        other => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

