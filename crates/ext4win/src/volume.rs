//! The WinFsp filesystem: maps Windows file operations onto ext4fs.

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use ext4fs::{Error, Ext4, FileMap, FileType, Inode, ROOT_INO};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;

use crate::winfsp::*;

/// Owner/group Administrators; SYSTEM and Administrators full control,
/// Everyone read+execute. The volume is read-only anyway.
const SDDL: &str = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;WD)";

pub struct Volume {
    fs: Ext4,
    sd: Vec<u8>,
    dirs: Mutex<HashMap<u32, Arc<DirData>>>,
    pub label: String,
    pub verbose: bool,
    /// Present ext4 symlinks as Windows symbolic links (reparse points).
    /// When false they are followed transparently and look like plain files/dirs.
    pub links: bool,
}

/// A directory listing translated to Windows names.
struct DirData {
    /// Entries other than "." / "..", sorted by Windows name (ordinal).
    entries: Vec<Child>,
    dot: u32,
    dotdot: u32,
    by_win: HashMap<Vec<u16>, usize>,
    by_lower: HashMap<String, usize>,
    by_raw: HashMap<Vec<u8>, usize>,
}

struct Child {
    raw: Vec<u8>,
    win: Vec<u16>,
    ino: u32,
}

struct OpenFile {
    ino: u32,
    inode: Inode,
    map: Option<FileMap>,
    info: FileInfo,
}

enum Comp {
    Win(Vec<u16>),
    Raw(Vec<u8>),
}

struct Resolved {
    ino: u32,
    /// Real names of the path components the caller gave, for normalization.
    actual: Vec<Vec<u16>>,
    case_changed: bool,
}

fn map_err(e: &Error) -> NTSTATUS {
    match e {
        Error::Io(_) => STATUS_IO_DEVICE_ERROR,
        Error::Corrupt(_) => STATUS_FILE_CORRUPT_ERROR,
        Error::Unsupported(_) => STATUS_NOT_SUPPORTED,
        Error::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        Error::NotADirectory => STATUS_OBJECT_PATH_NOT_FOUND,
        Error::NotASymlink => STATUS_INVALID_PARAMETER,
        Error::SymlinkLoop => STATUS_REPARSE_POINT_NOT_RESOLVED,
        Error::InvalidInode(_) => STATUS_FILE_CORRUPT_ERROR,
        Error::Encrypted => STATUS_ACCESS_DENIED,
        Error::NoSpace => STATUS_DISK_FULL,
        Error::Exists => STATUS_OBJECT_NAME_COLLISION,
        Error::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        Error::IsADirectory => STATUS_FILE_IS_A_DIRECTORY,
        Error::InvalidName(_) => STATUS_OBJECT_NAME_INVALID,
        Error::TooManyLinks => STATUS_TOO_MANY_LINKS,
    }
}

/// Convert an ext4 name to a Windows name. Characters Windows forbids are
/// shifted into the U+F000 private-use range (the same convention WinFsp,
/// Cygwin and WSL use), as are trailing dots and spaces.
pub fn to_win_name(name: &[u8]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::with_capacity(name.len());
    for chunk in name.utf8_chunks() {
        for ch in chunk.valid().chars() {
            let c = ch as u32;
            if c < 0x20 || matches!(ch, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                out.push(0xF000 | c as u16);
            } else {
                let mut b = [0u16; 2];
                out.extend_from_slice(ch.encode_utf16(&mut b));
            }
        }
        // Bytes that are not valid UTF-8 (e.g. old Latin-1 names) map one
        // to one into U+F080..U+F0FF, so distinct names stay distinct.
        out.extend(chunk.invalid().iter().map(|&b| 0xF000 | u16::from(b)));
    }
    for c in out.iter_mut().rev() {
        if *c == u16::from(b'.') || *c == u16::from(b' ') {
            *c |= 0xF000;
        } else {
            break;
        }
    }
    out
}

fn lower(w: &[u16]) -> String {
    String::from_utf16_lossy(w).to_lowercase()
}

fn guard(f: impl FnOnce() -> NTSTATUS) -> NTSTATUS {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(STATUS_INTERNAL_ERROR)
}

impl Volume {
    pub fn new(fs: Ext4, verbose: bool, links: bool) -> Result<Volume, String> {
        let sddl = wide_z(SDDL);
        let mut psd: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut psd, &mut len) };
        if ok == 0 {
            return Err("could not build security descriptor".into());
        }
        let sd = unsafe { std::slice::from_raw_parts(psd as *const u8, len as usize).to_vec() };
        unsafe { LocalFree(psd) };
        let mut label = fs.superblock().label();
        if label.is_empty() {
            label = fs.superblock().kind().to_string();
        }
        Ok(Volume { fs, sd, dirs: Mutex::new(HashMap::new()), label, verbose, links })
    }

    pub fn ext4(&self) -> &Ext4 {
        &self.fs
    }

    fn log(&self, what: &str, e: &Error) {
        if self.verbose || !matches!(e, Error::NotFound | Error::NotADirectory) {
            eprintln!("[ext4win] {what}: {e}");
        }
    }

    fn dir(&self, ino: u32) -> Result<Arc<DirData>, Error> {
        if let Some(d) = self.dirs.lock().unwrap().get(&ino) {
            return Ok(d.clone());
        }
        let inode = self.fs.read_inode(ino)?;
        let mut dot = ino;
        let mut dotdot = ROOT_INO;
        let mut entries = Vec::new();
        for e in self.fs.read_dir(&inode)? {
            match e.name.as_slice() {
                b"." => dot = e.inode,
                b".." => dotdot = e.inode,
                _ => entries.push(Child { win: to_win_name(&e.name), raw: e.name, ino: e.inode }),
            }
        }
        entries.sort_by(|a, b| a.win.cmp(&b.win));
        let mut by_win = HashMap::with_capacity(entries.len());
        let mut by_lower = HashMap::with_capacity(entries.len());
        let mut by_raw = HashMap::with_capacity(entries.len());
        for (i, c) in entries.iter().enumerate() {
            by_win.entry(c.win.clone()).or_insert(i);
            by_lower.entry(lower(&c.win)).or_insert(i);
            by_raw.insert(c.raw.clone(), i);
        }
        let d = Arc::new(DirData { entries, dot, dotdot, by_win, by_lower, by_raw });
        let mut cache = self.dirs.lock().unwrap();
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(ino, d.clone());
        Ok(d)
    }

    /// Walk `comps` starting at directory `start`, following symlinks
    /// (the final component's only when `follow_last`).
    fn walk(&self, start: u32, comps: Vec<Comp>, follow_last: bool) -> Result<Resolved, NTSTATUS> {
        let n_win = comps.iter().filter(|c| matches!(c, Comp::Win(_))).count();
        let mut stack: Vec<Comp> = comps.into_iter().rev().collect();
        let mut cur = start;
        let mut hops = 0;
        let mut actual = Vec::new();
        let mut case_changed = false;
        while let Some(c) = stack.pop() {
            let last = stack.is_empty();
            let not_found = if last { STATUS_OBJECT_NAME_NOT_FOUND } else { STATUS_OBJECT_PATH_NOT_FOUND };
            let dir = match self.dir(cur) {
                Ok(d) => d,
                Err(Error::NotADirectory) => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
                Err(e) => {
                    self.log("read dir", &e);
                    return Err(map_err(&e));
                }
            };
            let ino = match &c {
                Comp::Raw(r) if r == b"." => cur,
                Comp::Raw(r) if r == b".." => dir.dotdot,
                Comp::Raw(r) => match dir.by_raw.get(r) {
                    Some(&i) => dir.entries[i].ino,
                    None => return Err(not_found),
                },
                Comp::Win(w) => {
                    let i = match dir.by_win.get(w) {
                        Some(&i) => i,
                        None => match dir.by_lower.get(&lower(w)) {
                            Some(&i) => {
                                case_changed = true;
                                i
                            }
                            None => return Err(not_found),
                        },
                    };
                    actual.push(dir.entries[i].win.clone());
                    dir.entries[i].ino
                }
            };
            let inode = self.fs.read_inode(ino).map_err(|e| map_err(&e))?;
            if inode.is_symlink() && (follow_last || !last) {
                hops += 1;
                if hops > ext4fs::MAX_SYMLINK_HOPS {
                    return Err(STATUS_REPARSE_POINT_NOT_RESOLVED);
                }
                let target = self.fs.read_link(&inode).map_err(|e| map_err(&e))?;
                if target.first() == Some(&b'/') {
                    cur = ROOT_INO;
                }
                for part in ext4fs::split_path(&target).into_iter().rev() {
                    stack.push(Comp::Raw(part));
                }
                continue;
            }
            cur = ino;
        }
        debug_assert_eq!(actual.len(), n_win);
        Ok(Resolved { ino: cur, actual, case_changed })
    }

    /// Resolve a Windows path. In link mode the final component is not
    /// followed (Windows resolves the link itself via reparse processing).
    fn resolve_win(&self, path: &[u16]) -> Result<Resolved, NTSTATUS> {
        self.walk(ROOT_INO, split_win(path), !self.links)
    }

    /// File info for the object at a resolved Windows path.
    fn path_info(&self, path: &[u16], inode: &Inode) -> FileInfo {
        let hidden = is_hidden_path(path);
        if self.links && inode.is_symlink() {
            let is_dir = self
                .walk(ROOT_INO, split_win(path), true)
                .ok()
                .and_then(|r| self.fs.read_inode(r.ino).ok())
                .is_some_and(|i| i.is_dir());
            self.link_info(inode, hidden, is_dir)
        } else {
            self.file_info(inode, hidden)
        }
    }

    /// Does this symlink (child `name` of `dir_ino`) end at a directory?
    fn link_target_is_dir(&self, dir_ino: u32, name: &[u8]) -> bool {
        self.walk(dir_ino, vec![Comp::Raw(name.to_vec())], true)
            .ok()
            .and_then(|r| self.fs.read_inode(r.ino).ok())
            .is_some_and(|i| i.is_dir())
    }

    /// File info for a symlink shown as a Windows symbolic link.
    fn link_info(&self, inode: &Inode, hidden: bool, target_is_dir: bool) -> FileInfo {
        let mut fi = self.file_info(inode, hidden);
        let mut attrs = FILE_ATTRIBUTE_REPARSE_POINT;
        if target_is_dir {
            attrs |= FILE_ATTRIBUTE_DIRECTORY;
        }
        if hidden {
            attrs |= FILE_ATTRIBUTE_HIDDEN;
        }
        fi.FileAttributes = attrs;
        fi.ReparseTag = IO_REPARSE_TAG_SYMLINK;
        fi.FileSize = 0;
        fi.AllocationSize = 0;
        fi
    }

    /// Build a REPARSE_DATA_BUFFER for an ext4 symlink. Linux targets are
    /// translated to Windows form: `/a/b` becomes the volume-relative `\a\b`
    /// (so it stays on this drive), `../x` becomes `..\x`; names are mapped
    /// the same way as directory listings.
    fn reparse_buffer(&self, inode: &Inode) -> Result<Vec<u8>, NTSTATUS> {
        let target = self.fs.read_link(inode).map_err(|e| map_err(&e))?;
        let absolute = target.first() == Some(&b'/');
        let mut comps: Vec<Vec<u16>> = Vec::new();
        for comp in ext4fs::split_path(&target) {
            match comp.as_slice() {
                b"." => {}
                // "/.." is "/" on Linux; WinFsp would walk off the root instead.
                b".." if absolute && comps.is_empty() => {}
                b".." => comps.push(vec![u16::from(b'.'); 2]),
                _ => comps.push(to_win_name(&comp)),
            }
        }
        let mut path: Vec<u16> = Vec::new();
        if absolute {
            path.push(u16::from(b'\\'));
        }
        for (i, c) in comps.iter().enumerate() {
            if i > 0 {
                path.push(u16::from(b'\\'));
            }
            path.extend_from_slice(c);
        }
        if path.is_empty() {
            path.push(u16::from(b'.'));
        }
        let name_bytes = path.len() * 2;
        if 20 + 2 * name_bytes > 16 * 1024 - 64 {
            return Err(STATUS_REPARSE_POINT_NOT_RESOLVED);
        }
        let mut b = Vec::with_capacity(20 + 2 * name_bytes);
        b.extend_from_slice(&IO_REPARSE_TAG_SYMLINK.to_le_bytes());
        b.extend_from_slice(&((12 + 2 * name_bytes) as u16).to_le_bytes()); // ReparseDataLength
        b.extend_from_slice(&0u16.to_le_bytes()); // Reserved
        b.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
        b.extend_from_slice(&(name_bytes as u16).to_le_bytes()); // SubstituteNameLength
        b.extend_from_slice(&(name_bytes as u16).to_le_bytes()); // PrintNameOffset
        b.extend_from_slice(&(name_bytes as u16).to_le_bytes()); // PrintNameLength
        b.extend_from_slice(&SYMLINK_FLAG_RELATIVE.to_le_bytes());
        for _ in 0..2 {
            for c in &path {
                b.extend_from_slice(&c.to_le_bytes());
            }
        }
        Ok(b)
    }

    fn file_info(&self, inode: &Inode, hidden: bool) -> FileInfo {
        let bs = self.fs.block_size();
        let (mut attrs, size) = match inode.file_type() {
            FileType::Directory => (FILE_ATTRIBUTE_DIRECTORY, 0),
            FileType::Regular => (0, inode.size),
            _ => (FILE_ATTRIBUTE_SYSTEM, 0),
        };
        if hidden {
            attrs |= FILE_ATTRIBUTE_HIDDEN;
        }
        if attrs == 0 {
            attrs = FILE_ATTRIBUTE_NORMAL;
        }
        FileInfo {
            FileAttributes: attrs,
            ReparseTag: 0,
            AllocationSize: size.div_ceil(bs) * bs,
            FileSize: size,
            CreationTime: inode.crtime.unwrap_or(inode.mtime).to_filetime(),
            LastAccessTime: inode.atime.to_filetime(),
            LastWriteTime: inode.mtime.to_filetime(),
            ChangeTime: inode.ctime.to_filetime(),
            IndexNumber: u64::from(inode.ino),
            HardLinks: 0,
            EaSize: 0,
        }
    }

    /// File info for a directory child, following symlinks. Dangling
    /// symlinks show up as empty system files.
    fn child_info(&self, dir_ino: u32, child: &Child) -> Option<FileInfo> {
        let hidden = child.raw.first() == Some(&b'.');
        let inode = self.fs.read_inode(child.ino).ok()?;
        if !inode.is_symlink() {
            return Some(self.file_info(&inode, hidden));
        }
        if self.links {
            return Some(self.link_info(&inode, hidden, self.link_target_is_dir(dir_ino, &child.raw)));
        }
        match self.walk(dir_ino, vec![Comp::Raw(child.raw.clone())], true) {
            Ok(r) => self.fs.read_inode(r.ino).ok().map(|t| {
                let mut fi = self.file_info(&t, hidden);
                fi.IndexNumber = u64::from(child.ino);
                fi
            }),
            Err(_) => Some(self.file_info(&inode, hidden)),
        }
    }

    fn copy_sd(&self, sd: *mut c_void, psize: *mut usize) -> NTSTATUS {
        if psize.is_null() {
            return STATUS_SUCCESS;
        }
        unsafe {
            let cap = *psize;
            *psize = self.sd.len();
            if cap < self.sd.len() {
                return STATUS_BUFFER_OVERFLOW;
            }
            if !sd.is_null() {
                std::ptr::copy_nonoverlapping(self.sd.as_ptr(), sd as *mut u8, self.sd.len());
            }
        }
        STATUS_SUCCESS
    }
}

// ------------------------------------------------------------- callbacks

unsafe fn vol<'a>(fs: Fs) -> &'a Volume {
    &*((*fs).UserContext as *const Volume)
}

unsafe fn wstr<'a>(p: PWSTR) -> &'a [u16] {
    if p.is_null() {
        &[]
    } else {
        std::slice::from_raw_parts(p, wcslen(p))
    }
}

fn split_win(path: &[u16]) -> Vec<Comp> {
    path.split(|&c| c == u16::from(b'\\')).filter(|c| !c.is_empty()).map(|c| Comp::Win(c.to_vec())).collect()
}

fn is_hidden_path(path: &[u16]) -> bool {
    let last = path.rsplit(|&c| c == u16::from(b'\\')).next().unwrap_or(&[]);
    last.first() == Some(&u16::from(b'.'))
}

unsafe extern "C" fn get_volume_info(fs: Fs, vi: *mut VolumeInfo) -> NTSTATUS {
    guard(|| {
        let v = vol(fs);
        let sb = v.fs.superblock();
        let bs = v.fs.block_size();
        let vi = &mut *vi;
        vi.TotalSize = sb.blocks_count * bs;
        vi.FreeSize = sb.free_blocks_count.min(sb.blocks_count) * bs;
        let label: Vec<u16> = v.label.encode_utf16().take(32).collect();
        vi.VolumeLabel[..label.len()].copy_from_slice(&label);
        vi.VolumeLabelLength = (label.len() * 2) as u16;
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn get_security_by_name(
    fs: Fs,
    name: PWSTR,
    pattrs: *mut u32,
    sd: *mut c_void,
    psize: *mut usize,
) -> NTSTATUS {
    guard(|| {
        let v = vol(fs);
        // A symlink in the middle of the path: hand it to Windows to resolve.
        if v.links {
            let api = Api::get().unwrap();
            if (api.FspFileSystemFindReparsePoint)(fs, get_reparse_point_by_name, std::ptr::null_mut(), name, pattrs) != 0 {
                return STATUS_REPARSE;
            }
        }
        let path = wstr(name);
        let r = match v.resolve_win(path) {
            Ok(r) => r,
            Err(s) => return s,
        };
        if !pattrs.is_null() {
            match v.fs.read_inode(r.ino) {
                Ok(inode) => *pattrs = v.path_info(path, &inode).FileAttributes,
                Err(e) => return map_err(&e),
            }
        }
        v.copy_sd(sd, psize)
    })
}

unsafe extern "C" fn open(
    fs: Fs,
    name: PWSTR,
    create_options: u32,
    _granted: u32,
    pctx: *mut *mut c_void,
    fi: *mut FileInfo,
) -> NTSTATUS {
    guard(|| {
        let v = vol(fs);
        let path = wstr(name);
        let r = match v.resolve_win(path) {
            Ok(r) => r,
            Err(s) => return s,
        };
        let inode = match v.fs.read_inode(r.ino) {
            Ok(i) => i,
            Err(e) => return map_err(&e),
        };
        let info = v.path_info(path, &inode);
        let is_dir = info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if is_dir && create_options & FILE_NON_DIRECTORY_FILE != 0 {
            return STATUS_FILE_IS_A_DIRECTORY;
        }
        if !is_dir && create_options & FILE_DIRECTORY_FILE != 0 {
            return STATUS_NOT_A_DIRECTORY;
        }
        let map = if inode.is_regular() {
            match v.fs.file_map(&inode) {
                Ok(m) => Some(m),
                Err(e) => {
                    v.log("map file", &e);
                    return map_err(&e);
                }
            }
        } else {
            None
        };
        *fi = info;

        // Case-insensitive match: tell WinFsp the real on-disk case.
        if r.case_changed {
            let ofi = &mut *(fi as *mut OpenFileInfo);
            let mut norm: Vec<u16> = Vec::new();
            for a in &r.actual {
                norm.push(u16::from(b'\\'));
                norm.extend_from_slice(a);
            }
            if norm.is_empty() {
                norm.push(u16::from(b'\\'));
            }
            let bytes = norm.len() * 2;
            if !ofi.NormalizedName.is_null() && bytes <= usize::from(ofi.NormalizedNameSize) {
                std::ptr::copy_nonoverlapping(norm.as_ptr(), ofi.NormalizedName, norm.len());
                ofi.NormalizedNameSize = bytes as u16;
            }
        }

        let of = Box::new(OpenFile { ino: r.ino, inode, map, info });
        *pctx = Box::into_raw(of).cast();
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn close(_fs: Fs, ctx: *mut c_void) {
    if !ctx.is_null() {
        drop(Box::from_raw(ctx as *mut OpenFile));
    }
}

unsafe extern "C" fn read(
    fs: Fs,
    ctx: *mut c_void,
    buf: *mut c_void,
    offset: u64,
    len: u32,
    ptransferred: *mut u32,
) -> NTSTATUS {
    guard(|| {
        let v = vol(fs);
        let of = &*(ctx as *const OpenFile);
        let Some(map) = &of.map else {
            *ptransferred = 0;
            return if of.inode.is_dir() { STATUS_FILE_IS_A_DIRECTORY } else { STATUS_END_OF_FILE };
        };
        if offset >= of.inode.size {
            *ptransferred = 0;
            return STATUS_END_OF_FILE;
        }
        let out = std::slice::from_raw_parts_mut(buf as *mut u8, len as usize);
        match v.fs.read_at(&of.inode, map, offset, out) {
            Ok(n) => {
                *ptransferred = n as u32;
                STATUS_SUCCESS
            }
            Err(e) => {
                v.log(&format!("read inode {} @{offset}", of.ino), &e);
                map_err(&e)
            }
        }
    })
}

unsafe extern "C" fn get_file_info(_fs: Fs, ctx: *mut c_void, fi: *mut FileInfo) -> NTSTATUS {
    guard(|| {
        let of = &*(ctx as *const OpenFile);
        *fi = of.info;
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn get_security(fs: Fs, _ctx: *mut c_void, sd: *mut c_void, psize: *mut usize) -> NTSTATUS {
    guard(|| vol(fs).copy_sd(sd, psize))
}

unsafe extern "C" fn read_directory(
    fs: Fs,
    ctx: *mut c_void,
    _pattern: PWSTR,
    marker: PWSTR,
    buf: *mut c_void,
    len: u32,
    ptransferred: *mut u32,
) -> NTSTATUS {
    guard(|| {
        let v = vol(fs);
        let api = Api::get().unwrap();
        let of = &*(ctx as *const OpenFile);
        let dir = match v.dir(of.ino) {
            Ok(d) => d,
            Err(e) => {
                v.log("read dir", &e);
                return map_err(&e);
            }
        };
        let is_root = of.ino == ROOT_INO;
        let dots: usize = if is_root { 0 } else { 2 };
        // Virtual index: [".", "..",] entries...
        let start = if marker.is_null() {
            0
        } else {
            let m = wstr(marker);
            if !is_root && m == [u16::from(b'.')] {
                1
            } else if !is_root && m == [u16::from(b'.'), u16::from(b'.')] {
                2
            } else {
                dots + dir.entries.partition_point(|e| e.win.as_slice() <= m)
            }
        };
        let mut di: Box<DirInfo> = Box::new(std::mem::zeroed());
        *ptransferred = 0;
        for idx in start..dots + dir.entries.len() {
            let (name, info): (&[u16], FileInfo) = if idx < dots {
                let ino = if idx == 0 { dir.dot } else { dir.dotdot };
                let Ok(inode) = v.fs.read_inode(ino) else { continue };
                let n: &[u16] = if idx == 0 { &[0x2E] } else { &[0x2E, 0x2E] };
                (n, v.file_info(&inode, false))
            } else {
                let c = &dir.entries[idx - dots];
                let Some(info) = v.child_info(of.ino, c) else { continue };
                (c.win.as_slice(), info)
            };
            let n = name.len().min(255);
            di.FileInfo = info;
            di.FileNameBuf[..n].copy_from_slice(&name[..n]);
            di.Size = (DIR_INFO_HEADER + n * 2) as u16;
            if (api.FspFileSystemAddDirInfo)(&mut *di, buf, len, ptransferred) == 0 {
                return STATUS_SUCCESS; // buffer full; WinFsp will call again with a marker
            }
        }
        (api.FspFileSystemAddDirInfo)(std::ptr::null_mut(), buf, len, ptransferred);
        STATUS_SUCCESS
    })
}

/// Copy a reparse buffer out, honoring the caller's capacity.
unsafe fn put_reparse(data: &[u8], buf: *mut c_void, psize: *mut usize) -> NTSTATUS {
    if buf.is_null() {
        return STATUS_SUCCESS;
    }
    if psize.is_null() || *psize < data.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    std::ptr::copy_nonoverlapping(data.as_ptr(), buf as *mut u8, data.len());
    *psize = data.len();
    STATUS_SUCCESS
}

/// Used by WinFsp's reparse helpers: is `name` (final component not
/// followed) a symlink, and if so what is its reparse data?
unsafe extern "C" fn get_reparse_point_by_name(
    fs: Fs,
    _ctx: *mut c_void,
    name: PWSTR,
    _is_dir: u8,
    buf: *mut c_void,
    psize: *mut usize,
) -> NTSTATUS {
    guard(|| {
        let v = vol(fs);
        let r = match v.walk(ROOT_INO, split_win(wstr(name)), false) {
            Ok(r) => r,
            Err(s) => return s,
        };
        let inode = match v.fs.read_inode(r.ino) {
            Ok(i) => i,
            Err(e) => return map_err(&e),
        };
        if !inode.is_symlink() {
            return STATUS_NOT_A_REPARSE_POINT;
        }
        match v.reparse_buffer(&inode) {
            Ok(data) => put_reparse(&data, buf, psize),
            Err(s) => s,
        }
    })
}

#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn resolve_reparse_points(
    fs: Fs,
    name: PWSTR,
    index: u32,
    resolve_last: u8,
    pio: *mut c_void,
    buf: *mut c_void,
    psize: *mut usize,
) -> NTSTATUS {
    guard(|| {
        let api = Api::get().unwrap();
        (api.FspFileSystemResolveReparsePoints)(
            fs,
            get_reparse_point_by_name,
            std::ptr::null_mut(),
            name,
            index,
            resolve_last,
            pio,
            buf,
            psize,
        )
    })
}

unsafe extern "C" fn get_reparse_point(
    fs: Fs,
    ctx: *mut c_void,
    _name: PWSTR,
    buf: *mut c_void,
    psize: *mut usize,
) -> NTSTATUS {
    guard(|| {
        let v = vol(fs);
        let of = &*(ctx as *const OpenFile);
        if !of.inode.is_symlink() {
            return STATUS_NOT_A_REPARSE_POINT;
        }
        match v.reparse_buffer(&of.inode) {
            Ok(data) => put_reparse(&data, buf, psize),
            Err(s) => s,
        }
    })
}

unsafe extern "C" fn ro_reparse(_fs: Fs, _c: *mut c_void, _n: PWSTR, _b: *mut c_void, _s: usize) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}

// Write-side stubs. WinFsp refuses *all* opens if Create/Overwrite are
// missing, and these give callers a clear "write protected" error.
unsafe extern "C" fn ro_create(
    _fs: Fs,
    _name: PWSTR,
    _co: u32,
    _ga: u32,
    _attrs: u32,
    _sd: *mut c_void,
    _alloc: u64,
    _pctx: *mut *mut c_void,
    _fi: *mut FileInfo,
) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
unsafe extern "C" fn ro_overwrite(_fs: Fs, _c: *mut c_void, _a: u32, _r: u8, _s: u64, _fi: *mut FileInfo) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
unsafe extern "C" fn ro_set_volume_label(_fs: Fs, _l: PWSTR, _vi: *mut VolumeInfo) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn ro_write(
    _fs: Fs,
    _c: *mut c_void,
    _b: *mut c_void,
    _o: u64,
    _l: u32,
    _eof: u8,
    _cio: u8,
    _pt: *mut u32,
    _fi: *mut FileInfo,
) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
unsafe extern "C" fn ro_flush(_fs: Fs, _c: *mut c_void, _fi: *mut FileInfo) -> NTSTATUS {
    STATUS_SUCCESS
}
unsafe extern "C" fn ro_set_basic_info(
    _fs: Fs,
    _c: *mut c_void,
    _a: u32,
    _t1: u64,
    _t2: u64,
    _t3: u64,
    _t4: u64,
    _fi: *mut FileInfo,
) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
unsafe extern "C" fn ro_set_file_size(_fs: Fs, _c: *mut c_void, _s: u64, _a: u8, _fi: *mut FileInfo) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
unsafe extern "C" fn ro_can_delete(_fs: Fs, _c: *mut c_void, _n: PWSTR) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
unsafe extern "C" fn ro_rename(_fs: Fs, _c: *mut c_void, _n: PWSTR, _nn: PWSTR, _r: u8) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}
unsafe extern "C" fn ro_set_security(_fs: Fs, _c: *mut c_void, _si: u32, _sd: *mut c_void) -> NTSTATUS {
    STATUS_MEDIA_WRITE_PROTECTED
}

pub fn interface() -> &'static Interface {
    static IFACE: std::sync::OnceLock<Interface> = std::sync::OnceLock::new();
    IFACE.get_or_init(|| {
        let mut i = Interface { slots: [std::ptr::null(); 64] };
        i.slots[slot::CREATE] = ro_create as *const c_void;
        i.slots[slot::OVERWRITE] = ro_overwrite as *const c_void;
        i.slots[slot::SET_VOLUME_LABEL] = ro_set_volume_label as *const c_void;
        i.slots[slot::WRITE] = ro_write as *const c_void;
        i.slots[slot::FLUSH] = ro_flush as *const c_void;
        i.slots[slot::SET_BASIC_INFO] = ro_set_basic_info as *const c_void;
        i.slots[slot::SET_FILE_SIZE] = ro_set_file_size as *const c_void;
        i.slots[slot::CAN_DELETE] = ro_can_delete as *const c_void;
        i.slots[slot::RENAME] = ro_rename as *const c_void;
        i.slots[slot::SET_SECURITY] = ro_set_security as *const c_void;
        i.slots[slot::RESOLVE_REPARSE_POINTS] = resolve_reparse_points as *const c_void;
        i.slots[slot::GET_REPARSE_POINT] = get_reparse_point as *const c_void;
        i.slots[slot::SET_REPARSE_POINT] = ro_reparse as *const c_void;
        i.slots[slot::DELETE_REPARSE_POINT] = ro_reparse as *const c_void;
        i.slots[slot::GET_VOLUME_INFO] = get_volume_info as *const c_void;
        i.slots[slot::GET_SECURITY_BY_NAME] = get_security_by_name as *const c_void;
        i.slots[slot::OPEN] = open as *const c_void;
        i.slots[slot::CLOSE] = close as *const c_void;
        i.slots[slot::READ] = read as *const c_void;
        i.slots[slot::GET_FILE_INFO] = get_file_info as *const c_void;
        i.slots[slot::GET_SECURITY] = get_security as *const c_void;
        i.slots[slot::READ_DIRECTORY] = read_directory as *const c_void;
        i
    })
}

#[cfg(test)]
mod tests {
    use super::to_win_name;

    #[test]
    fn win_names() {
        assert_eq!(String::from_utf16(&to_win_name(b"hello.txt")).unwrap(), "hello.txt");
        assert_eq!(to_win_name(b"a:b"), vec![0x61, 0xF03A, 0x62]);
        assert_eq!(to_win_name(b"dots..")[4..], [0xF02E, 0xF02E]);
        assert_eq!(String::from_utf16(&to_win_name("müzik ☃".as_bytes())).unwrap(), "müzik ☃");
        // Invalid UTF-8 stays distinct: Latin-1 bytes for "cafe" with e-acute vs e-grave.
        assert_eq!(to_win_name(b"caf\xe9"), vec![0x63, 0x61, 0x66, 0xF0E9]);
        assert_ne!(to_win_name(b"caf\xe9"), to_win_name(b"caf\xe8"));
        assert_eq!(to_win_name(b"\xff\xfeA"), vec![0xF0FF, 0xF0FE, 0x41]);
        // Emoji outside the BMP becomes a surrogate pair.
        assert_eq!(to_win_name("😀".as_bytes()).len(), 2);
    }
}
