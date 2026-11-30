//! ext4win: mount Linux ext2/ext3/ext4 filesystems on Windows.

mod cli;
mod disk;
mod mount;
mod service;
mod volume;
mod winfsp;

use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use ext4fs::{Ext4, OpenOptions};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;


/// Where command output goes: this terminal, or a client of the service.
pub trait Ui {
    fn out(&mut self, s: &str);
    fn err(&mut self, s: &str);
}

struct Term;

impl Ui for Term {
    fn out(&mut self, s: &str) {
        println!("{s}");
    }
    fn err(&mut self, s: &str) {
        eprintln!("{s}");
    }
}

#[derive(Default)]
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
    foreground: bool,
}

/// Parse a command line for the service, which runs commands but not
/// `service` itself; errors come back as text.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    match cli::parse(args) {
        Ok(cli::Parsed::Command(a)) => Ok(a),
        Ok(cli::Parsed::Service(_) | cli::Parsed::Completions(_)) => Err("the service does not run that command".into()),
        Err(e) => Err(e.render().to_string().trim_end().to_string()),
    }
}

impl Args {
    /// The mount request as arguments for the service. Paths are made
    /// absolute, since the service does not share our current directory.
    fn to_request(&self) -> Result<Vec<String>, String> {
        let abs = |p: &str| -> Result<String, String> {
            std::path::absolute(p).map(|p| p.to_string_lossy().into_owned()).map_err(|e| format!("{p}: {e}"))
        };
        let mut v = vec![self.cmd.clone()];
        for (i, p) in self.pos.iter().enumerate() {
            let keep = (i == 0 && disk::is_physical(p)) || (i == 1 && mount::is_drive_letter(p).is_some());
            v.push(if keep { p.clone() } else { abs(p)? });
        }
        if let Some(n) = self.partition {
            v.extend(["--partition".to_string(), n.to_string()]);
        }
        for (set, name) in [
            (self.no_journal, "--no-journal"),
            (self.verbose, "--verbose"),
            (self.all, "--all"),
            (self.follow_symlinks, "--follow-symlinks"),
            (self.rw, "--rw"),
            (self.sync_writes, "--sync"),
            (self.allow_disk_rw, "--allow-disk-rw"),
            (self.allow_no_journal, "--allow-no-journal"),
        ] {
            if set {
                v.push(name.to_string());
            }
        }
        Ok(v)
    }
}

fn open_fs(a: &Args, spec: &str, ui: &mut dyn Ui) -> Result<(Ext4, String), String> {
    let spec = &disk::resolve(spec)?;
    if a.rw && a.cmd == "mount" {
        if disk::is_physical(spec) && !a.allow_disk_rw {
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
            ui.err(&format!(
                "note: replayed {} journal transactions ({} blocks) to disk before mounting",
                j.transactions, j.blocks
            ));
        }
        return Ok((fs, t.description));
    }
    let t = disk::open_source(spec, a.partition)?;
    let opts = OpenOptions { replay_journal: !a.no_journal, ..Default::default() };
    let fs = Ext4::open_with(t.dev, &opts).map_err(|e| format!("{}: {e}", t.description))?;
    let j = fs.journal_report();
    if j.needed_recovery {
        if j.transactions > 0 {
            ui.err(&format!(
                "note: {} was not cleanly unmounted; replayed {} journal transactions ({} blocks) in memory",
                t.description, j.transactions, j.blocks
            ));
        } else if a.no_journal {
            ui.err(&format!("warning: {} needs journal recovery; showing on-disk state without it", t.description));
        }
    }
    for w in &j.warnings {
        ui.err(&format!("warning: {w}"));
    }
    Ok((fs, t.description))
}

/// Open `spec` and wrap it in a volume ready to mount; returns the volume and
/// a description like "disk2 partition 5 ('home')".
fn prepare(a: &Args, spec: &str, ui: &mut dyn Ui) -> Result<(volume::Volume, String), String> {
    let (fs, desc) = open_fs(a, spec, ui)?;
    let vol = volume::Volume::new(fs, a.verbose, !a.follow_symlinks, a.rw)?;
    let desc = format!("{desc} ('{}')", vol.label);
    Ok((vol, desc))
}

/// The sources (and mount points) a mount command names.
fn mount_specs(a: &Args, ui: &mut dyn Ui) -> Result<Vec<(String, Option<String>)>, String> {
    if a.all {
        let (found, errors) = disk::scan();
        for e in errors {
            ui.err(&format!("warning: {e}"));
        }
        if found.is_empty() {
            return Err("no ext2/3/4 partitions found".into());
        }
        return Ok(found.into_iter().map(|f| (f.spec, None)).collect());
    }
    let src = a.pos.first().ok_or("mount: missing SOURCE")?;
    if a.pos.len() > 2 {
        return Err("mount: too many arguments (SOURCE [MOUNTPOINT])".into());
    }
    Ok(vec![(disk::resolve(src)?, a.pos.get(1).cloned())])
}

fn mode_name(a: &Args) -> &'static str {
    if a.rw { "read-write" } else { "read-only" }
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

/// Mount in this process and keep the mounts until Ctrl+C (or the stop file).
fn cmd_mount_foreground(a: &Args) -> Result<(), String> {
    winfsp::Api::get()?;
    let mut ui = Term;
    let mut mounts = Vec::new();
    for (spec, mp) in mount_specs(a, &mut ui)? {
        let (vol, desc) = match prepare(a, &spec, &mut ui) {
            Ok(x) => x,
            Err(e) if a.all => {
                eprintln!("skipping {spec}: {e}");
                continue;
            }
            Err(e) => return Err(e),
        };
        let m = mount::mount(vol, mp.as_deref())?;
        println!("mounted {desc} {} at {}", mode_name(a), m.mount_point);
        mounts.push(m);
    }
    if mounts.is_empty() {
        return Err("nothing mounted".into());
    }
    play(CONNECT);
    println!("press Ctrl+C to unmount");
    wait_for_ctrl_c(a.stop_file.as_deref());
    println!("unmounting...");
    drop(mounts);
    play(DISCONNECT);
    Ok(())
}

/// `list`: a table of the ext filesystems on the physical disks. `mounted`
/// maps a filesystem (`Found::key`, lowercase) to where it is mounted; the
/// service knows its own mounts, a terminal does not (None: no column).
fn cmd_list(ui: &mut dyn Ui, mounted: Option<&std::collections::HashMap<String, String>>) -> Result<(), String> {
    let (found, errors) = disk::scan();
    for e in &errors {
        ui.err(&format!("warning: {e}"));
    }
    if found.is_empty() {
        ui.out("no ext2/3/4 filesystems found");
        return Ok(());
    }
    let mut rows = vec![vec![
        "SOURCE".to_string(),
        "TYPE".into(),
        "SIZE".into(),
        "LABEL".into(),
        "UUID".into(),
    ]];
    if mounted.is_some() {
        rows[0].push("MOUNTED".into());
    }
    for f in &found {
        let mut r = vec![
            f.spec.clone(),
            f.sb.kind().to_string(),
            human(f.size),
            match f.sb.label() {
                l if l.is_empty() => "-".to_string(),
                l => l.to_string(),
            },
            f.sb.uuid_string(),
        ];
        if let Some(m) = mounted {
            r.push(m.get(&f.key.to_ascii_lowercase()).cloned().unwrap_or_else(|| "-".into()));
        }
        rows.push(r);
    }
    let widths: Vec<usize> =
        (0..rows[0].len()).map(|c| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0)).collect();
    for r in &rows {
        let line: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(c, cell)| match c {
                2 => format!("{cell:>w$}", w = widths[c]), // sizes line up on the right
                _ => format!("{cell:<w$}", w = widths[c]),
            })
            .collect();
        ui.out(line.join("  ").trim_end());
    }
    if let Some(f) = found.iter().find(|f| !f.sb.label().is_empty()) {
        ui.out(&format!(
            "\nmount by name with e.g. `ext4win mount {}` or `ext4win mount \"label:{}\"`",
            f.spec,
            f.sb.label()
        ));
    }
    Ok(())
}

fn cmd_info(a: &Args) -> Result<(), String> {
    let (fs, desc) = open_fs(a, a.pos.first().ok_or("info: missing SOURCE")?, &mut Term)?;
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
    let (fs, desc) = open_fs(a, a.pos.first().ok_or("verify: missing SOURCE")?, &mut Term)?;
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
    let (fs, _) = open_fs(a, a.pos.first().ok_or("ls: missing SOURCE")?, &mut Term)?;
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
    let (fs, _) = open_fs(a, a.pos.first().ok_or("cat: missing SOURCE")?, &mut Term)?;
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

fn not_running() -> String {
    "the ext4win service is not running (install it with `sudo ext4win service install`, \
     or start it with `sudo ext4win service start`)"
        .into()
}

/// The Windows sounds for plugging a device in and pulling it out.
const CONNECT: &str = "DeviceConnect";
const DISCONNECT: &str = "DeviceDisconnect";

/// Play a Windows sound event (as set in Control Panel > Sound > Sounds),
/// unless output goes to a script rather than a terminal. Waits for it to
/// finish, since the process exits right after. The service cannot play
/// sounds itself: it has no access to the user's desktop session.
fn play(event: &str) {
    use std::io::IsTerminal;
    use windows_sys::Win32::Media::Audio::{PlaySoundW, SND_ALIAS, SND_NODEFAULT, SND_SYNC, SND_SYSTEM};
    if !std::io::stderr().is_terminal() {
        return;
    }
    let name = winfsp::wide_z(event);
    unsafe { PlaySoundW(name.as_ptr(), std::ptr::null_mut(), SND_ALIAS | SND_NODEFAULT | SND_SYNC | SND_SYSTEM) };
}

/// Run `req` in the service, playing `sound` if it succeeds; None when the
/// service is not running.
fn via_service(req: &[String], sound: Option<&str>) -> Option<ExitCode> {
    match service::request(req)? {
        Ok(code) => {
            if code == 0 {
                sound.map(play);
            }
            Some(ExitCode::from(code))
        }
        Err(e) => {
            eprintln!("error: {e}");
            Some(ExitCode::FAILURE)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        cli::print_help();
        return ExitCode::SUCCESS;
    }
    let a = match cli::parse(args) {
        Ok(cli::Parsed::Command(a)) => a,
        Ok(cli::Parsed::Service(action)) => return finish(service::cmd_service(action)),
        Ok(cli::Parsed::Completions(shell)) => {
            cli::print_completions(shell);
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            // Help and --version print to stdout and exit 0; errors exit 2.
            let _ = e.print();
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    let r = match a.cmd.as_str() {
        "list" => match via_service(&["list".to_string()], None) {
            Some(code) => return code,
            None => cmd_list(&mut Term, None),
        },
        "mount" if a.foreground || a.stop_file.is_some() => cmd_mount_foreground(&a),
        "mount" => match a.to_request() {
            Err(e) => Err(e),
            Ok(req) => match via_service(&req, Some(CONNECT)) {
                Some(code) => return code,
                None => cmd_mount_foreground(&a),
            },
        },
        "umount" | "unmount" => match a.pos.as_slice() {
            [t] => {
                // A folder mount point is matched by its absolute path.
                let t = if t.eq_ignore_ascii_case("all") || mount::is_drive_letter(t).is_some() {
                    t.clone()
                } else {
                    std::path::absolute(t).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| t.clone())
                };
                match via_service(&["umount".to_string(), t], Some(DISCONNECT)) {
                    Some(code) => return code,
                    None => Err(not_running()),
                }
            }
            _ => unreachable!("clap requires exactly one target"),
        },
        "mounts" => match via_service(&["mounts".to_string()], None) {
            Some(code) => return code,
            None => Err(not_running()),
        },
        "info" => cmd_info(&a),
        "ls" => cmd_ls(&a),
        "cat" => cmd_cat(&a),
        "verify" => cmd_verify(&a),
        other => unreachable!("unknown command {other}"),
    };
    finish(r)
}

fn finish(r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
