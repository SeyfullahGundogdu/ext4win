//! Creating and tearing down a WinFsp volume.

use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

use crate::volume::{interface, Volume};
use crate::winfsp::*;

pub struct Mounted {
    fs: Fs,
    vol: *mut Volume,
    pub mount_point: String,
    flusher: Option<(std::sync::Arc<std::sync::atomic::AtomicBool>, std::thread::JoinHandle<()>)>,
}

unsafe impl Send for Mounted {}

/// Letters of the user's persistent mapped network drives (HKCU\Network).
/// An elevated process does not see the non-elevated session's mappings via
/// GetLogicalDrives, but they would shadow a global drive letter we create.
fn mapped_network_letters() -> u32 {
    use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ};
    let mut mask = 0u32;
    let key = wide_z("Network");
    let mut h: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_READ, &mut h) } != 0 {
        return 0;
    }
    for i in 0.. {
        let mut name = [0u16; 64];
        let mut len = name.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(h, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        if rc != 0 {
            break;
        }
        if len == 1 {
            let c = (name[0] as u8 as char).to_ascii_uppercase();
            if c.is_ascii_uppercase() {
                mask |= 1 << (c as u32 - 'A' as u32);
            }
        }
    }
    unsafe { RegCloseKey(h) };
    mask
}

pub fn free_drive_letter() -> Option<char> {
    let used = unsafe { GetLogicalDrives() } | mapped_network_letters();
    ('D'..='Z').rev().find(|&c| used & (1 << (c as u32 - 'A' as u32)) == 0)
}

pub fn is_drive_letter(s: &str) -> Option<char> {
    let b = s.as_bytes();
    match b {
        [c] | [c, b':'] if c.is_ascii_alphabetic() => Some((*c as char).to_ascii_uppercase()),
        _ => None,
    }
}

pub fn mount(vol: Volume, mount_point: Option<&str>) -> Result<Mounted, String> {
    let api = Api::get()?;
    let ext = vol.ext4();
    let sb = ext.superblock();
    let bs = ext.block_size();

    let mut p: VolumeParams = unsafe { std::mem::zeroed() };
    p.Version = std::mem::size_of::<VolumeParams>() as u16;
    p.SectorSize = 512;
    p.SectorsPerAllocationUnit = (bs / 512) as u16;
    p.MaxComponentLength = 255;
    p.VolumeCreationTime = ext4fs::Timestamp { secs: i64::from(sb.mkfs_time), nsecs: 0 }.to_filetime();
    p.VolumeSerialNumber = u32::from_le_bytes(sb.uuid[..4].try_into().unwrap());
    // Read-only media never changes underneath us: cache metadata forever.
    // Read-write: every change goes through WinFsp, which keeps its cache
    // coherent, but keep the timeout short anyway.
    p.FileInfoTimeout = if vol.rw { 1000 } else { u32::MAX };
    p.Flags = VP_CASE_SENSITIVE_SEARCH
        | VP_CASE_PRESERVED_NAMES
        | VP_UNICODE_ON_DISK
        | VP_PERSISTENT_ACLS
        | VP_POST_CLEANUP_WHEN_MODIFIED_ONLY
        | VP_UM_FILE_CONTEXT_IS_USER_CONTEXT2;
    if !vol.rw {
        p.Flags |= VP_READ_ONLY_VOLUME;
    }
    if vol.links {
        p.Flags |= VP_REPARSE_POINTS;
    }
    let fsname: Vec<u16> = sb.kind().encode_utf16().collect();
    p.FileSystemName[..fsname.len()].copy_from_slice(&fsname);

    let dev = wide_z("WinFsp.Disk");
    let mut fs: Fs = std::ptr::null_mut();
    let st = unsafe { (api.FspFileSystemCreate)(dev.as_ptr(), &p, interface(vol.rw), &mut fs) };
    if st != STATUS_SUCCESS {
        return Err(format!("FspFileSystemCreate failed: NTSTATUS {st:#010x}"));
    }
    let vol = Box::into_raw(Box::new(vol));
    unsafe { (*fs).UserContext = vol.cast() };
    let mut m = Mounted { fs, vol, mount_point: String::new(), flusher: None };

    // Drive letters go through the Mount Manager ("\\.\X:") when possible so
    // the drive is visible to every session, including non-elevated Explorer.
    let candidates: Vec<String> = match mount_point {
        None => {
            let c = free_drive_letter().ok_or("no free drive letter")?;
            vec![format!("\\\\.\\{c}:"), format!("{c}:")]
        }
        Some(s) => match is_drive_letter(s) {
            Some(c) => vec![format!("\\\\.\\{c}:"), format!("{c}:")],
            None => vec![s.to_string()],
        },
    };
    let mut last = 0;
    for mp in &candidates {
        let w = wide_z(mp);
        last = unsafe { (api.FspFileSystemSetMountPoint)(fs, w.as_ptr()) };
        if last == STATUS_SUCCESS {
            m.mount_point = mp.trim_start_matches("\\\\.\\").to_string();
            break;
        }
    }
    if last != STATUS_SUCCESS {
        let at = candidates.last().unwrap();
        // STATUS_OBJECT_NAME_COLLISION: the drive letter or folder is taken.
        if last as u32 == 0xC000_0035 {
            return Err(format!("could not mount at {at}: it is already in use (pick another drive letter)"));
        }
        return Err(format!("could not mount at {at}: NTSTATUS {last:#010x}"));
    }
    let st = unsafe { (api.FspFileSystemStartDispatcher)(fs, 0) };
    if st != STATUS_SUCCESS {
        return Err(format!("FspFileSystemStartDispatcher failed: NTSTATUS {st:#010x}"));
    }
    // Group commit needs a heartbeat to write batches out on time.
    if unsafe { (*m.vol).rw } {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = stop.clone();
        let vp = m.vol as usize;
        let h = std::thread::spawn(move || {
            while !s2.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(200));
                // SAFETY: the volume outlives this thread (joined in Drop).
                unsafe { (*(vp as *const Volume)).flush_tick() };
            }
        });
        m.flusher = Some((stop, h));
    }
    Ok(m)
}

impl Drop for Mounted {
    fn drop(&mut self) {
        if let Ok(api) = Api::get() {
            unsafe { (api.FspFileSystemStopDispatcher)(self.fs) };
        }
        if let Some((stop, h)) = self.flusher.take() {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = h.join();
        }
        if let Ok(api) = Api::get() {
            unsafe { (api.FspFileSystemDelete)(self.fs) };
        }
        unsafe { drop(Box::from_raw(self.vol)) };
    }
}
