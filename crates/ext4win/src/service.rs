//! The ext4win service: a Windows service that holds mounts on behalf of
//! users, and the client side that talks to it.
//!
//! `ext4win service install` copies the running executable to
//! `%ProgramFiles%\ext4win\` and registers it as the auto-start service
//! "ext4win" (LocalSystem), which runs `ext4win service run`. The service
//! listens on the named pipe `\\.\pipe\ext4win`; `ext4win mount`, `umount`,
//! `mounts` and `list` send their arguments there and print what comes back.
//!
//! Who may do what:
//! - The pipe is open to SYSTEM, Administrators and interactive users only,
//!   and rejects remote clients.
//! - Image files and folder mount points are accessed while impersonating
//!   the client, so a user can only mount images they can read (or write,
//!   for --rw) and only create mount folders where they could themselves.
//! - Physical disks are opened by the service. Read-only mounts of them are
//!   open to every client; read-write needs an elevated client.
//! - A mount can be unmounted by the user who made it or by an elevated
//!   client.
//! - Stopping the service (or shutting down) unmounts everything cleanly.
//!
//! Protocol: frames of [kind: u8][len: u32 LE][data]. The client sends one
//! 'q' frame, "ext4win-1\0arg\0arg...". The service answers with 'o'
//! (stdout) and 'e' (stderr) text frames and ends with 'x' (exit code byte).

use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, RevertToSelf, TokenElevation, TokenUser, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IMPERSONATION};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::mount::{self, Mounted};
use crate::winfsp::wide_z;
use crate::{Args, Ui};

const SERVICE: &str = "ext4win";
const PIPE: &str = r"\\.\pipe\ext4win";
const PROTO: &str = "ext4win-1";
/// The owner (who runs the server), SYSTEM and Administrators: full access.
/// Interactive users: read, write
/// data/attributes, but not FILE_CREATE_PIPE_INSTANCE, so nobody else can
/// serve this pipe name.
const PIPE_SDDL: &str = "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";

// ---------------------------------------------------------------- framing

fn write_frame(w: &mut impl Write, kind: u8, data: &[u8]) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(5 + data.len());
    buf.push(kind);
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
    w.write_all(&buf)
}

fn read_frame(r: &mut impl Read) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 5];
    r.read_exact(&mut h)?;
    let len = u32::from_le_bytes(h[1..].try_into().unwrap()) as usize;
    if len > 16 << 20 {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut data = vec![0u8; len];
    r.read_exact(&mut data)?;
    Ok((h[0], data))
}

// ----------------------------------------------------------------- client

/// Run a command in the service and print its output. None when the
/// service is not running; otherwise the command's exit code.
pub fn request(args: &[String]) -> Option<Result<u8, String>> {
    let mut f = match connect()? {
        Ok(f) => f,
        Err(e) => return Some(Err(e)),
    };
    Some(exchange(&mut f, args))
}

fn connect() -> Option<Result<File, String>> {
    let start = Instant::now();
    loop {
        let r = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            // Let the service act as us, e.g. to open image files with our
            // rights rather than its own.
            .security_qos_flags(SECURITY_IMPERSONATION)
            .open(PIPE);
        match r {
            Ok(f) => return Some(check_server(&f).map(|()| f)),
            Err(e) if e.raw_os_error() == Some(2) => return None,
            // ERROR_PIPE_BUSY: every instance is taken; one frees up shortly.
            Err(e) if e.raw_os_error() == Some(231) && start.elapsed() < Duration::from_secs(10) => {
                unsafe { WaitNamedPipeW(wide_z(PIPE).as_ptr(), 1000) };
            }
            Err(e) => return Some(Err(format!("cannot reach the ext4win service: {e}"))),
        }
    }
}

/// Make sure the pipe is served by the ext4win service before we send
/// anything: the service may act as us, so a program that took the pipe
/// name first must not get the chance (it would gain an elevated client's
/// rights). For debugging, `ext4win service run` in a terminal is accepted
/// by non-elevated clients of the same user, who give away nothing.
fn check_server(f: &File) -> Result<(), String> {
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(f.as_raw_handle(), &mut pid) } == 0 {
        return Err(format!("cannot identify the ext4win service: {}", std::io::Error::last_os_error()));
    }
    if service_pid() == Some(pid) {
        return Ok(());
    }
    let me = process_token_info(std::process::id());
    let them = process_token_info(pid);
    match (me, them) {
        (Some((my_sid, _, false)), Some((their_sid, _, _))) if my_sid == their_sid => Ok(()),
        _ => Err(format!(
            "{PIPE} is served by process {pid}, which is not the ext4win service; not talking to it"
        )),
    }
}

/// Process id of the running ext4win service.
fn service_pid() -> Option<u32> {
    let scm = open_scm(SC_MANAGER_CONNECT).ok()?;
    let svc = open_service(&scm, SERVICE_QUERY_STATUS).ok()??;
    let mut st = unsafe { std::mem::zeroed::<SERVICE_STATUS_PROCESS>() };
    let mut len = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            (&mut st as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut len,
        )
    };
    (ok != 0 && st.dwProcessId != 0).then_some(st.dwProcessId)
}

fn exchange(f: &mut File, args: &[String]) -> Result<u8, String> {
    let lost = |e: std::io::Error| format!("lost the connection to the ext4win service: {e}");
    let mut q = PROTO.to_string();
    for a in args {
        q.push('\0');
        q.push_str(a);
    }
    write_frame(f, b'q', q.as_bytes()).map_err(lost)?;
    loop {
        let (kind, data) = read_frame(f).map_err(lost)?;
        match kind {
            b'o' => {
                let mut o = std::io::stdout().lock();
                let _ = o.write_all(&data).and_then(|_| o.write_all(b"\n"));
            }
            b'e' => {
                let mut o = std::io::stderr().lock();
                let _ = o.write_all(&data).and_then(|_| o.write_all(b"\n"));
            }
            b'x' => return Ok(data.first().copied().unwrap_or(1)),
            _ => return Err("unexpected reply from the ext4win service".into()),
        }
    }
}

// ------------------------------------------------------------------- log

fn log(msg: &str) {
    let mut t = unsafe { std::mem::zeroed::<windows_sys::Win32::Foundation::SYSTEMTIME>() };
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t) };
    let line = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {msg}\n",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    );
    if CONSOLE.load(Ordering::SeqCst) {
        eprint!("{line}");
    }
    // Next to the executable: in Program Files when installed, where only
    // administrators can write.
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)) {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("service.log")) {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

// ----------------------------------------------------------------- server

static STOPPING: AtomicBool = AtomicBool::new(false);
static CONSOLE: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

struct Entry {
    m: Mounted,
    mode: &'static str,
    desc: String,
    owner_sid: String,
    owner: String,
    /// What is mounted (see `source_key`), to keep a read-write mount from
    /// sharing its filesystem with any other mount.
    key: String,
    rw: bool,
}

static MOUNTS: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

fn mounts() -> std::sync::MutexGuard<'static, Vec<Entry>> {
    MOUNTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Who is on the other end of a pipe connection.
struct Client {
    pipe: HANDLE,
    sid: String,
    name: String,
    elevated: bool,
}

/// Act as the client until dropped.
struct Impersonation;

impl Impersonation {
    fn new(c: &Client) -> Result<Impersonation, String> {
        if unsafe { ImpersonateNamedPipeClient(c.pipe) } == 0 {
            return Err(format!("cannot impersonate the client: {}", std::io::Error::last_os_error()));
        }
        Ok(Impersonation)
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        unsafe { RevertToSelf() };
    }
}

fn wstr(p: *const u16) -> String {
    let mut n = 0;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// The user (SID string and DOMAIN\name) a token belongs to, and whether
/// it is elevated.
fn token_info(tok: HANDLE) -> (String, String, bool) {
    let (mut sid_s, mut name_s, mut elevated) = (String::new(), String::new(), false);
    unsafe {
        let mut buf = vec![0u64; 128];
        let mut len = 0u32;
        let ok = GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut len);
        if ok != 0 {
            let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
            let mut s: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut s) != 0 {
                sid_s = wstr(s);
                LocalFree(s.cast());
            }
            let mut name = [0u16; 256];
            let mut dom = [0u16; 256];
            let (mut nl, mut dl, mut usage) = (256u32, 256u32, 0);
            if LookupAccountSidW(std::ptr::null(), sid, name.as_mut_ptr(), &mut nl, dom.as_mut_ptr(), &mut dl, &mut usage)
                != 0
            {
                name_s = format!("{}\\{}", wstr(dom.as_ptr()), wstr(name.as_ptr()));
            }
        }
        let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
        if GetTokenInformation(tok, TokenElevation, (&mut el as *mut TOKEN_ELEVATION).cast(), 4, &mut len) != 0 {
            elevated = el.TokenIsElevated != 0;
        }
    }
    (sid_s, name_s, elevated)
}

/// token_info for a process; None when we may not look at it.
fn process_token_info(pid: u32) -> Option<(String, String, bool)> {
    unsafe {
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if p.is_null() {
            return None;
        }
        let mut tok: HANDLE = std::ptr::null_mut();
        let ok = OpenProcessToken(p, TOKEN_QUERY, &mut tok) != 0;
        CloseHandle(p);
        if !ok {
            return None;
        }
        let r = token_info(tok);
        CloseHandle(tok);
        Some(r)
    }
}

fn identify(pipe: HANDLE) -> Result<Client, String> {
    let mut c = Client { pipe, sid: String::new(), name: String::new(), elevated: false };
    let _imp = Impersonation::new(&c)?;
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut tok) == 0 {
            return Err(format!("cannot read the client's token: {}", std::io::Error::last_os_error()));
        }
        (c.sid, c.name, c.elevated) = token_info(tok);
        CloseHandle(tok);
    }
    if c.sid.is_empty() {
        return Err("cannot identify the client".into());
    }
    if c.name.is_empty() {
        c.name = c.sid.clone();
    }
    Ok(c)
}

/// Sends command output back to the client.
struct PipeUi<'a>(&'a File);

impl Ui for PipeUi<'_> {
    fn out(&mut self, s: &str) {
        let _ = write_frame(&mut self.0, b'o', s.as_bytes());
    }
    fn err(&mut self, s: &str) {
        let _ = write_frame(&mut self.0, b'e', s.as_bytes());
    }
}

fn create_pipe(first: bool) -> Result<HANDLE, String> {
    static SD: AtomicUsize = AtomicUsize::new(0);
    if SD.load(Ordering::SeqCst) == 0 {
        let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(wide_z(PIPE_SDDL).as_ptr(), 1, &mut psd, std::ptr::null_mut())
        };
        if ok == 0 {
            return Err("could not build the pipe's security descriptor".into());
        }
        SD.store(psd as usize, Ordering::SeqCst); // kept for the life of the process
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: SD.load(Ordering::SeqCst) as *mut _,
        bInheritHandle: 0,
    };
    let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let h = unsafe {
        CreateNamedPipeW(
            wide_z(PIPE).as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            &sa,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let e = std::io::Error::last_os_error();
        return Err(if first && e.raw_os_error() == Some(5) {
            "another ext4win service is already running".into()
        } else {
            format!("cannot create {PIPE}: {e}")
        });
    }
    Ok(h)
}

/// Accept connections until STOPPING. There is always one listening
/// instance, so clients never see the pipe vanish between connections.
fn serve(mut next: HANDLE) {
    loop {
        let ok = unsafe { ConnectNamedPipe(next, std::ptr::null_mut()) } != 0;
        // ERROR_PIPE_CONNECTED: the client connected before we waited.
        let connected = ok || unsafe { GetLastError() } == 535;
        let cur = next;
        if STOPPING.load(Ordering::SeqCst) {
            unsafe { CloseHandle(cur) };
            return;
        }
        next = match create_pipe(false) {
            Ok(h) => h,
            Err(e) => {
                log(&format!("error: {e}"));
                std::thread::sleep(Duration::from_millis(500));
                unsafe { CloseHandle(cur) };
                continue;
            }
        };
        if !connected {
            unsafe { CloseHandle(cur) };
            continue;
        }
        let cur = cur as usize;
        std::thread::spawn(move || handle_connection(cur as HANDLE));
    }
}

fn handle_connection(h: HANDLE) {
    // The File closes the handle when dropped.
    let mut f = unsafe { File::from_raw_handle(h) };
    let code = match read_frame(&mut f) {
        Ok((b'q', data)) => {
            let text = String::from_utf8_lossy(&data).into_owned();
            let mut parts = text.split('\0');
            if parts.next() != Some(PROTO) {
                let _ = write_frame(
                    &mut f,
                    b'e',
                    b"error: this ext4win does not match the installed service; reinstall it with `sudo ext4win service install`",
                );
                2
            } else {
                let args: Vec<String> = parts.map(String::from).collect();
                run_request(h, &f, args)
            }
        }
        _ => return,
    };
    let _ = write_frame(&mut f, b'x', &[code]);
    // Make sure the client has read everything before the pipe closes.
    let _ = f.sync_all();
}

fn run_request(h: HANDLE, f: &File, args: Vec<String>) -> u8 {
    let mut ui = PipeUi(f);
    let client = match identify(h) {
        Ok(c) => c,
        Err(e) => {
            ui.err(&format!("error: {e}"));
            return 1;
        }
    };
    log(&format!("{}{}: {}", client.name, if client.elevated { " (elevated)" } else { "" }, args.join(" ")));
    let a = match crate::parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            ui.err(&e);
            return 2;
        }
    };
    let r = match a.cmd.as_str() {
        "list" => {
            let mounted = mounts().iter().map(|e| (e.key.clone(), format!("{} ({})", e.m.mount_point, e.mode))).collect();
            crate::cmd_list(&mut ui, Some(&mounted))
        }
        "mounts" => list_mounts(&mut ui),
        "umount" => umount(&a, &client, &mut ui),
        "mount" => do_mount(&a, &client, &mut ui),
        other => Err(format!("the service does not run '{other}'")),
    };
    match r {
        Ok(()) => 0,
        Err(e) => {
            log(&format!("  failed: {e}"));
            ui.err(&format!("error: {e}"));
            1
        }
    }
}

fn list_mounts(ui: &mut dyn Ui) -> Result<(), String> {
    let all = mounts();
    if all.is_empty() {
        ui.out("no mounts");
    }
    for e in all.iter() {
        ui.out(&format!("{:<4} {:<10} {}  (mounted by {})", e.m.mount_point, e.mode, e.desc, e.owner));
    }
    Ok(())
}

fn norm(mp: &str) -> String {
    let t = mp.trim().trim_end_matches(['\\', '/']).to_ascii_uppercase();
    if t.len() == 1 && t.as_bytes()[0].is_ascii_alphabetic() {
        format!("{t}:")
    } else {
        t
    }
}

fn umount(a: &Args, c: &Client, ui: &mut dyn Ui) -> Result<(), String> {
    let target = a.pos.first().ok_or("umount: missing MOUNTPOINT")?;
    let all = target.eq_ignore_ascii_case("all");
    let want = norm(target);
    let mut list = mounts();
    let mut gone = Vec::new();
    let mut refused = Vec::new();
    let mut i = 0;
    while i < list.len() {
        let e = &list[i];
        if !all && norm(&e.m.mount_point) != want {
            i += 1;
            continue;
        }
        if e.owner_sid != c.sid && !c.elevated {
            refused.push(format!("{} (mounted by {})", e.m.mount_point, e.owner));
            i += 1;
            continue;
        }
        gone.push(list.remove(i));
    }
    drop(list);
    if gone.is_empty() && refused.is_empty() {
        return Err(if all {
            "there are no mounts".into()
        } else {
            format!("{target} is not mounted by the service (`ext4win mounts` lists its mounts)")
        });
    }
    for e in gone {
        let mp = e.m.mount_point.clone();
        drop(e); // unmounts, flushing a read-write volume
        log(&format!("  unmounted {mp}"));
        ui.out(&format!("unmounted {mp}"));
    }
    if !refused.is_empty() {
        return Err(format!(
            "not unmounted: {}; only the user who mounted it, or an elevated terminal, can",
            refused.join(", ")
        ));
    }
    Ok(())
}

/// Identifies the filesystem `spec` names, however it is spelled: "disk2
/// partition 5" for both disk2p5 and \\.\PhysicalDrive2 -p 5, or the
/// image's resolved path plus partition. Opens the source read-only, which
/// never writes.
fn source_key(a: &Args, spec: &str, c: &Client) -> Result<String, String> {
    if crate::disk::is_physical(spec) {
        return Ok(crate::disk::open_source(spec, a.partition)?.description.to_ascii_lowercase());
    }
    let _imp = Impersonation::new(c)?;
    let t = crate::disk::open_source(spec, a.partition)?;
    let real = std::fs::canonicalize(spec).map_err(|e| format!("{spec}: {e}"))?;
    // The description starts with the path as given; swap in the real one.
    let rest = t.description.strip_prefix(spec).unwrap_or("");
    Ok(format!("{}{rest}", real.display()).to_lowercase())
}

fn do_mount(a: &Args, c: &Client, ui: &mut dyn Ui) -> Result<(), String> {
    crate::winfsp::Api::get()?;
    let specs = crate::mount_specs(a, ui)?;
    if a.rw && !c.elevated && specs.iter().any(|(s, _)| crate::disk::is_physical(s)) {
        return Err("read-write mounts of physical disks need an elevated terminal \
                    (e.g. `sudo ext4win mount ... --rw --allow-disk-rw`)"
            .into());
    }
    // One mount operation at a time; this also keeps drive letter choice
    // and mounting together.
    let mut list = mounts();
    let mut n = 0;
    for (spec, mp) in specs {
        let r = (|| -> Result<Entry, String> {
            // Checked before opening: a read-write open may already write
            // (journal replay).
            let key = source_key(a, &spec, c)?;
            if let Some(e) = list.iter().find(|e| e.key == key && (a.rw || e.rw)) {
                return Err(format!(
                    "{} is already mounted {} at {}; a read-write mount cannot share a filesystem with another mount (unmount it first)",
                    e.desc, e.mode, e.m.mount_point
                ));
            }
            let (vol, desc) = if crate::disk::is_physical(&spec) {
                crate::prepare(a, &spec, ui)?
            } else {
                let _imp = Impersonation::new(c)?;
                crate::prepare(a, &spec, ui)?
            };
            let m = match mp.as_deref() {
                Some(p) if mount::is_drive_letter(p).is_none() => {
                    // A folder: create it with the client's rights.
                    let _imp = Impersonation::new(c)?;
                    mount::mount(vol, Some(p))?
                }
                Some(p) => mount::mount(vol, Some(p))?,
                None => {
                    // A letter that is free in the client's own view too
                    // (which includes their mapped network drives).
                    let letter = {
                        let _imp = Impersonation::new(c)?;
                        mount::free_drive_letter().ok_or("no free drive letter")?
                    };
                    mount::mount(vol, Some(&format!("{letter}:")))?
                }
            };
            Ok(Entry { m, mode: crate::mode_name(a), desc, owner_sid: c.sid.clone(), owner: c.name.clone(), key, rw: a.rw })
        })();
        match r {
            Ok(e) => {
                let line = format!("mounted {} {} at {}", e.desc, e.mode, e.m.mount_point);
                log(&format!("  {line}"));
                ui.out(&line);
                list.push(e);
                n += 1;
            }
            Err(e) if a.all => ui.err(&format!("skipping {spec}: {e}")),
            Err(e) => return Err(e),
        }
    }
    if n == 0 {
        return Err("nothing mounted".into());
    }
    ui.out(&format!(
        "unmount with: ext4win umount {}",
        if n > 1 { "all".to_string() } else { list.last().unwrap().m.mount_point.clone() }
    ));
    Ok(())
}

/// The server's main loop, for both the service and console mode.
fn run_server(on_ready: impl FnOnce()) -> Result<(), String> {
    crate::winfsp::Api::get()?;
    let first = create_pipe(true)?;
    let first = first as usize;
    let listener = std::thread::spawn(move || serve(first as HANDLE));
    log("service started");
    on_ready();
    while !STOPPING.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    // Wake the listener so it sees STOPPING.
    let _ = std::fs::OpenOptions::new().read(true).write(true).open(PIPE);
    let _ = listener.join();
    let all: Vec<Entry> = mounts().drain(..).collect();
    for e in all {
        let mp = e.m.mount_point.clone();
        drop(e);
        log(&format!("unmounted {mp} (service stopping)"));
    }
    log("service stopped");
    Ok(())
}

// --------------------------------------------------------- service control

fn set_status(state: u32, exit: u32, wait_hint: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst);
    if h == 0 {
        return;
    }
    static CHECKPOINT: AtomicUsize = AtomicUsize::new(0);
    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN } else { 0 },
        dwWin32ExitCode: if exit != 0 { 1066 } else { 0 }, // ERROR_SERVICE_SPECIFIC_ERROR
        dwServiceSpecificExitCode: exit,
        dwCheckPoint: if pending { CHECKPOINT.fetch_add(1, Ordering::SeqCst) as u32 + 1 } else { 0 },
        dwWaitHint: wait_hint,
    };
    unsafe { SetServiceStatus(h as SERVICE_STATUS_HANDLE, &st) };
}

unsafe extern "system" fn control_handler(ctrl: u32, _t: u32, _d: *mut core::ffi::c_void, _c: *mut core::ffi::c_void) -> u32 {
    match ctrl {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN => {
            set_status(SERVICE_STOP_PENDING, 0, 30_000);
            STOPPING.store(true, Ordering::SeqCst);
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide_z(SERVICE);
    let h = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), std::ptr::null()) };
    if h.is_null() {
        log("RegisterServiceCtrlHandlerExW failed");
        return;
    }
    STATUS_HANDLE.store(h as usize, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 0, 10_000);
    match run_server(|| set_status(SERVICE_RUNNING, 0, 0)) {
        Ok(()) => set_status(SERVICE_STOPPED, 0, 0),
        Err(e) => {
            log(&format!("error: {e}"));
            set_status(SERVICE_STOPPED, 1, 0);
        }
    }
}

unsafe extern "system" fn console_ctrl(_t: u32) -> i32 {
    STOPPING.store(true, Ordering::SeqCst);
    1
}

fn service_run() -> Result<(), String> {
    let mut name = wide_z(SERVICE);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0 {
        return Ok(());
    }
    // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: started from a terminal, not
    // by the service manager. Serve in this terminal until Ctrl+C.
    if unsafe { GetLastError() } != 1063 {
        return Err(format!("StartServiceCtrlDispatcher failed: {}", std::io::Error::last_os_error()));
    }
    CONSOLE.store(true, Ordering::SeqCst);
    unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(console_ctrl), 1) };
    eprintln!("serving {PIPE} in this terminal; press Ctrl+C to stop (and unmount everything)");
    run_server(|| {})
}

// ------------------------------------------------- install, start, stop, ...

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn last_err(what: &str) -> String {
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(5) {
        format!("{what}: access denied - run this in an elevated terminal (e.g. `sudo ext4win service ...`)")
    } else {
        format!("{what}: {e}")
    }
}

fn open_scm(access: u32) -> Result<Sc, String> {
    let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if h.is_null() {
        return Err(last_err("cannot open the service manager"));
    }
    Ok(Sc(h))
}

/// The service, or None when it is not installed.
fn open_service(scm: &Sc, access: u32) -> Result<Option<Sc>, String> {
    let h = unsafe { OpenServiceW(scm.0, wide_z(SERVICE).as_ptr(), access) };
    if h.is_null() {
        if unsafe { GetLastError() } == 1060 {
            // ERROR_SERVICE_DOES_NOT_EXIST
            return Ok(None);
        }
        return Err(last_err("cannot open the ext4win service"));
    }
    Ok(Some(Sc(h)))
}

fn state(svc: &Sc) -> Result<u32, String> {
    let mut st = unsafe { std::mem::zeroed::<SERVICE_STATUS>() };
    if unsafe { QueryServiceStatus(svc.0, &mut st) } == 0 {
        return Err(last_err("cannot query the ext4win service"));
    }
    Ok(st.dwCurrentState)
}

fn wait_state(svc: &Sc, want: u32, secs: u64) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let s = state(svc)?;
        if s == want {
            return Ok(());
        }
        if s == SERVICE_STOPPED && want == SERVICE_RUNNING {
            return Err("the ext4win service stopped right after starting; see service.log next to its executable".into());
        }
        if start.elapsed() > Duration::from_secs(secs) {
            return Err("timed out waiting for the ext4win service".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn stop(svc: &Sc) -> Result<(), String> {
    if state(svc)? == SERVICE_STOPPED {
        return Ok(());
    }
    let mut st = unsafe { std::mem::zeroed::<SERVICE_STATUS>() };
    // ERROR_SERVICE_NOT_ACTIVE (1062) is fine: it stopped meanwhile.
    if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } == 0 && unsafe { GetLastError() } != 1062 {
        return Err(last_err("cannot stop the ext4win service"));
    }
    wait_state(svc, SERVICE_STOPPED, 60)
}

fn start(svc: &Sc) -> Result<(), String> {
    // ERROR_SERVICE_ALREADY_RUNNING (1056) is fine.
    if unsafe { StartServiceW(svc.0, 0, std::ptr::null()) } == 0 && unsafe { GetLastError() } != 1056 {
        return Err(last_err("cannot start the ext4win service"));
    }
    wait_state(svc, SERVICE_RUNNING, 30)
}

fn install_dir() -> Result<PathBuf, String> {
    let pf = std::env::var_os("ProgramFiles").ok_or("ProgramFiles is not set")?;
    Ok(PathBuf::from(pf).join("ext4win"))
}

fn install() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_ALL_ACCESS)?;
    let existing = open_service(&scm, SERVICE_ALL_ACCESS)?;
    if let Some(svc) = &existing {
        stop(svc)?;
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = install_dir()?;
    let exe = dir.join("ext4win.exe");
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let same = std::fs::canonicalize(&me).ok() == std::fs::canonicalize(&exe).ok();
    if !same {
        std::fs::copy(&me, &exe).map_err(|e| format!("cannot copy to {}: {e}", exe.display()))?;
    }
    let cmd = wide_z(&format!("\"{}\" service run", exe.display()));
    let svc = match existing {
        Some(svc) => {
            let ok = unsafe {
                ChangeServiceConfigW(
                    svc.0,
                    SERVICE_NO_CHANGE,
                    SERVICE_AUTO_START,
                    SERVICE_NO_CHANGE,
                    cmd.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(last_err("cannot update the ext4win service"));
            }
            svc
        }
        None => {
            let display = wide_z("ext4win (ext2/3/4 mounts)");
            let h = unsafe {
                CreateServiceW(
                    scm.0,
                    wide_z(SERVICE).as_ptr(),
                    display.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    cmd.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(), // LocalSystem
                    std::ptr::null(),
                )
            };
            if h.is_null() {
                return Err(last_err("cannot create the ext4win service"));
            }
            Sc(h)
        }
    };
    let mut text = wide_z("Mounts Linux ext2/ext3/ext4 filesystems for `ext4win mount`. Stopping it unmounts them.");
    let desc = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
    unsafe { ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, (&desc as *const SERVICE_DESCRIPTIONW).cast()) };
    start(&svc)?;
    println!("installed and started the ext4win service ({})", exe.display());
    println!("`ext4win mount` now mounts through it; it starts with Windows.");
    Ok(())
}

fn uninstall() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_ALL_ACCESS)?;
    let Some(svc) = open_service(&scm, SERVICE_ALL_ACCESS)? else {
        println!("the ext4win service is not installed");
        return Ok(());
    };
    stop(&svc)?;
    if unsafe { DeleteService(svc.0) } == 0 {
        return Err(last_err("cannot remove the ext4win service"));
    }
    drop(svc);
    let dir = install_dir()?;
    let exe = dir.join("ext4win.exe");
    let me = std::env::current_exe().ok().and_then(|p| std::fs::canonicalize(p).ok());
    if me.is_some() && me == std::fs::canonicalize(&exe).ok() {
        println!("removed the ext4win service ({} is in use by this command; delete it yourself)", exe.display());
    } else {
        let _ = std::fs::remove_file(&exe);
        let _ = std::fs::remove_file(dir.join("service.log"));
        let _ = std::fs::remove_dir(&dir);
        println!("removed the ext4win service");
    }
    Ok(())
}

fn status() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let Some(svc) = open_service(&scm, SERVICE_QUERY_STATUS)? else {
        println!("the ext4win service is not installed (install it with `sudo ext4win service install`)");
        return Ok(());
    };
    let s = state(&svc)?;
    let name = match s {
        SERVICE_RUNNING => "running",
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "starting",
        SERVICE_STOP_PENDING => "stopping",
        _ => "in another state",
    };
    println!("the ext4win service is {name}");
    if s == SERVICE_RUNNING {
        if let Some(Ok(code)) = request(&["mounts".to_string()]) {
            if code != 0 {
                return Err("could not list its mounts".into());
            }
        }
    }
    Ok(())
}

/// `ext4win service <action>`.
pub fn cmd_service(action: &str) -> Result<(), String> {
    match action {
        "install" => install(),
        "uninstall" => uninstall(),
        "status" => status(),
        "start" | "stop" => {
            let scm = open_scm(SC_MANAGER_CONNECT)?;
            let access = SERVICE_QUERY_STATUS | if action == "start" { SERVICE_START } else { SERVICE_STOP };
            let svc = open_service(&scm, access)?
                .ok_or("the ext4win service is not installed (install it with `sudo ext4win service install`)")?;
            if action == "start" {
                start(&svc)?;
                println!("the ext4win service is running");
            } else {
                stop(&svc)?;
                println!("the ext4win service is stopped (its mounts were unmounted)");
            }
            Ok(())
        }
        // Started by the service manager (or from a terminal, for debugging).
        "run" => service_run(),
        _ => unreachable!("unknown service action {action}"),
    }
}
