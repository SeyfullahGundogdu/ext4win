//! Minimal hand-written bindings to the WinFsp user-mode API.
//!
//! The DLL is loaded at runtime from the WinFsp install directory, so no
//! WinFsp SDK, import library, or clang/bindgen is needed to build.
//! Layouts follow `inc/winfsp/fsctl.h` and `inc/winfsp/winfsp.h` (v2.x);
//! sizes are checked with const assertions below.

#![allow(non_snake_case, dead_code)]

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY};

pub type NTSTATUS = i32;

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005u32 as i32;
pub const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000Du32 as i32;
pub const STATUS_END_OF_FILE: NTSTATUS = 0xC000_0011u32 as i32;
pub const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022u32 as i32;
pub const STATUS_DISK_FULL: NTSTATUS = 0xC000_007Fu32 as i32;
pub const STATUS_OBJECT_NAME_COLLISION: NTSTATUS = 0xC000_0035u32 as i32;
pub const STATUS_DIRECTORY_NOT_EMPTY: NTSTATUS = 0xC000_0101u32 as i32;
pub const STATUS_TOO_MANY_LINKS: NTSTATUS = 0xC000_0265u32 as i32;
pub const STATUS_OBJECT_NAME_INVALID: NTSTATUS = 0xC000_0033u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034u32 as i32;
pub const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = 0xC000_003Au32 as i32;
pub const STATUS_MEDIA_WRITE_PROTECTED: NTSTATUS = 0xC000_00A2u32 as i32;
pub const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = 0xC000_00BAu32 as i32;
pub const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BBu32 as i32;
pub const STATUS_INTERNAL_ERROR: NTSTATUS = 0xC000_00E5u32 as i32;
pub const STATUS_FILE_CORRUPT_ERROR: NTSTATUS = 0xC000_0102u32 as i32;
pub const STATUS_NOT_A_DIRECTORY: NTSTATUS = 0xC000_0103u32 as i32;
pub const STATUS_IO_DEVICE_ERROR: NTSTATUS = 0xC000_0185u32 as i32;
pub const STATUS_REPARSE_POINT_NOT_RESOLVED: NTSTATUS = 0xC000_0280u32 as i32;
pub const STATUS_REPARSE: NTSTATUS = 0x0000_0104;
pub const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023u32 as i32;
pub const STATUS_NOT_A_REPARSE_POINT: NTSTATUS = 0xC000_0275u32 as i32;

pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
pub const SYMLINK_FLAG_RELATIVE: u32 = 1;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;

pub const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

/// FSP_FSCTL_VOLUME_PARAMS (V1, 504 bytes).
#[repr(C)]
pub struct VolumeParams {
    pub Version: u16,
    pub SectorSize: u16,
    pub SectorsPerAllocationUnit: u16,
    pub MaxComponentLength: u16,
    pub VolumeCreationTime: u64,
    pub VolumeSerialNumber: u32,
    pub TransactTimeout: u32,
    pub IrpTimeout: u32,
    pub IrpCapacity: u32,
    pub FileInfoTimeout: u32,
    /// Bitfield; see the `VP_*` constants.
    pub Flags: u32,
    pub Prefix: [u16; 192],
    pub FileSystemName: [u16; 16],
    pub FlagsV1: u32,
    pub VolumeInfoTimeout: u32,
    pub DirInfoTimeout: u32,
    pub SecurityTimeout: u32,
    pub StreamInfoTimeout: u32,
    pub EaTimeout: u32,
    pub FsextControlCode: u32,
    pub Reserved32: [u32; 1],
    pub Reserved64: [u64; 2],
}
const _: () = assert!(size_of::<VolumeParams>() == 504);

pub const VP_CASE_SENSITIVE_SEARCH: u32 = 1 << 0;
pub const VP_CASE_PRESERVED_NAMES: u32 = 1 << 1;
pub const VP_UNICODE_ON_DISK: u32 = 1 << 2;
pub const VP_PERSISTENT_ACLS: u32 = 1 << 3;
pub const VP_REPARSE_POINTS: u32 = 1 << 4;
pub const VP_READ_ONLY_VOLUME: u32 = 1 << 9;
pub const VP_POST_CLEANUP_WHEN_MODIFIED_ONLY: u32 = 1 << 10;
pub const VP_UM_FILE_CONTEXT_IS_USER_CONTEXT2: u32 = 1 << 16;

#[repr(C)]
pub struct VolumeInfo {
    pub TotalSize: u64,
    pub FreeSize: u64,
    pub VolumeLabelLength: u16,
    pub VolumeLabel: [u16; 32],
}
const _: () = assert!(size_of::<VolumeInfo>() == 88);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FileInfo {
    pub FileAttributes: u32,
    pub ReparseTag: u32,
    pub AllocationSize: u64,
    pub FileSize: u64,
    pub CreationTime: u64,
    pub LastAccessTime: u64,
    pub LastWriteTime: u64,
    pub ChangeTime: u64,
    pub IndexNumber: u64,
    pub HardLinks: u32,
    pub EaSize: u32,
}
const _: () = assert!(size_of::<FileInfo>() == 72);

/// FSP_FSCTL_OPEN_FILE_INFO: the FileInfo passed to Open is embedded in this.
#[repr(C)]
pub struct OpenFileInfo {
    pub FileInfo: FileInfo,
    pub NormalizedName: *mut u16,
    pub NormalizedNameSize: u16,
}

/// FSP_FSCTL_DIR_INFO header (104 bytes) followed by the name.
#[repr(C)]
pub struct DirInfo {
    pub Size: u16,
    pub FileInfo: FileInfo,
    pub NextOffset: u64,
    pub Padding: [u8; 16],
    pub FileNameBuf: [u16; 256],
}
pub const DIR_INFO_HEADER: usize = 104;
const _: () = assert!(std::mem::offset_of!(DirInfo, FileNameBuf) == DIR_INFO_HEADER);

/// Prefix of FSP_FILE_SYSTEM; only the fields we touch.
#[repr(C)]
pub struct FspFileSystem {
    pub Version: u16,
    pub UserContext: *mut c_void,
}

pub type Fs = *mut FspFileSystem;
pub type PWSTR = *const u16;

/// FSP_FILE_SYSTEM_INTERFACE: 64 function-pointer slots.
#[repr(C)]
pub struct Interface {
    pub slots: [*const c_void; 64],
}
unsafe impl Sync for Interface {}
unsafe impl Send for Interface {}

pub mod slot {
    pub const GET_VOLUME_INFO: usize = 0;
    pub const SET_VOLUME_LABEL: usize = 1;
    pub const GET_SECURITY_BY_NAME: usize = 2;
    pub const CREATE: usize = 3;
    pub const OPEN: usize = 4;
    pub const OVERWRITE: usize = 5;
    pub const CLEANUP: usize = 6;
    pub const CLOSE: usize = 7;
    pub const READ: usize = 8;
    pub const WRITE: usize = 9;
    pub const FLUSH: usize = 10;
    pub const GET_FILE_INFO: usize = 11;
    pub const SET_BASIC_INFO: usize = 12;
    pub const SET_FILE_SIZE: usize = 13;
    pub const CAN_DELETE: usize = 14;
    pub const RENAME: usize = 15;
    pub const GET_SECURITY: usize = 16;
    pub const SET_SECURITY: usize = 17;
    pub const READ_DIRECTORY: usize = 18;
    pub const SET_DELETE: usize = 26;
    pub const RESOLVE_REPARSE_POINTS: usize = 19;
    pub const GET_REPARSE_POINT: usize = 20;
    pub const SET_REPARSE_POINT: usize = 21;
    pub const DELETE_REPARSE_POINT: usize = 22;
    pub const GET_DIR_INFO_BY_NAME: usize = 24;
}

/// `GetReparsePointByName` callback used by the WinFsp reparse helpers.
pub type GetReparsePointByName =
    unsafe extern "C" fn(Fs, *mut c_void, PWSTR, u8, *mut c_void, *mut usize) -> NTSTATUS;

pub struct Api {
    pub FspFileSystemCreate: unsafe extern "C" fn(PWSTR, *const VolumeParams, *const Interface, *mut Fs) -> NTSTATUS,
    pub FspFileSystemDelete: unsafe extern "C" fn(Fs),
    pub FspFileSystemSetMountPoint: unsafe extern "C" fn(Fs, PWSTR) -> NTSTATUS,
    pub FspFileSystemRemoveMountPoint: unsafe extern "C" fn(Fs),
    pub FspFileSystemStartDispatcher: unsafe extern "C" fn(Fs, u32) -> NTSTATUS,
    pub FspFileSystemStopDispatcher: unsafe extern "C" fn(Fs),
    pub FspFileSystemAddDirInfo: unsafe extern "C" fn(*mut DirInfo, *mut c_void, u32, *mut u32) -> u8,
    pub FspFileSystemMountPointF: unsafe extern "C" fn(Fs) -> PWSTR,
    pub FspFileSystemFindReparsePoint:
        unsafe extern "C" fn(Fs, GetReparsePointByName, *mut c_void, PWSTR, *mut u32) -> u8,
    #[allow(clippy::type_complexity)]
    pub FspFileSystemResolveReparsePoints: unsafe extern "C" fn(
        Fs,
        GetReparsePointByName,
        *mut c_void,
        PWSTR,
        u32,
        u8,
        *mut c_void,
        *mut c_void,
        *mut usize,
    ) -> NTSTATUS,
    _module: HMODULE,
}
unsafe impl Sync for Api {}
unsafe impl Send for Api {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn install_dir() -> Option<String> {
    let key = wide("SOFTWARE\\WinFsp");
    let val = wide("InstallDir");
    let mut buf = [0u16; 512];
    let mut len = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

static API: OnceLock<Result<Api, String>> = OnceLock::new();

impl Api {
    pub fn get() -> Result<&'static Api, String> {
        API.get_or_init(Self::load).as_ref().map_err(|e| e.clone())
    }

    fn load() -> Result<Api, String> {
        let dll = if cfg!(target_arch = "aarch64") {
            "winfsp-a64.dll"
        } else if cfg!(target_arch = "x86") {
            "winfsp-x86.dll"
        } else {
            "winfsp-x64.dll"
        };
        let dir = install_dir().unwrap_or_else(|| "C:\\Program Files (x86)\\WinFsp\\".to_string());
        let path = format!("{}\\bin\\{}", dir.trim_end_matches('\\'), dll);
        let h = unsafe { LoadLibraryW(wide(&path).as_ptr()) };
        if h.is_null() {
            return Err(format!(
                "could not load {path}. Is WinFsp installed? (https://winfsp.dev, or: winget install WinFsp.WinFsp)"
            ));
        }
        macro_rules! sym {
            ($name:ident) => {{
                let p = unsafe { GetProcAddress(h, concat!(stringify!($name), "\0").as_ptr()) };
                match p {
                    Some(f) => unsafe { std::mem::transmute::<_, _>(f) },
                    None => return Err(format!("{} not found in {path}", stringify!($name))),
                }
            }};
        }
        Ok(Api {
            FspFileSystemCreate: sym!(FspFileSystemCreate),
            FspFileSystemDelete: sym!(FspFileSystemDelete),
            FspFileSystemSetMountPoint: sym!(FspFileSystemSetMountPoint),
            FspFileSystemRemoveMountPoint: sym!(FspFileSystemRemoveMountPoint),
            FspFileSystemStartDispatcher: sym!(FspFileSystemStartDispatcher),
            FspFileSystemStopDispatcher: sym!(FspFileSystemStopDispatcher),
            FspFileSystemAddDirInfo: sym!(FspFileSystemAddDirInfo),
            FspFileSystemMountPointF: sym!(FspFileSystemMountPointF),
            FspFileSystemFindReparsePoint: sym!(FspFileSystemFindReparsePoint),
            FspFileSystemResolveReparsePoints: sym!(FspFileSystemResolveReparsePoints),
            _module: h,
        })
    }
}

pub fn wide_z(s: &str) -> Vec<u16> {
    wide(s)
}

/// Length of a NUL-terminated wide string.
pub unsafe fn wcslen(p: PWSTR) -> usize {
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    n
}
