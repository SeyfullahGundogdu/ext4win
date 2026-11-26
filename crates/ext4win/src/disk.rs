//! Opening sources: raw physical disks (\\.\PhysicalDriveN) and image files.

use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;

use ext4fs::partition::{probe_ext, read_partitions, Partition};
use ext4fs::{AlignedDevice, BlockDevice, BlockDeviceMut, FileDevice, SliceDevice, Superblock};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::IO::DeviceIoControl;

const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;

pub struct Disk {
    pub dev: Arc<dyn BlockDevice>,
    /// Writable handle to the same device (read-write opens only).
    pub wdev: Option<Arc<dyn BlockDeviceMut>>,
    pub sector: u64,
    pub name: String,
}

/// Open \\.\PhysicalDriveN (needs Administrator). Read-only unless `write`.
pub fn open_physical(n: u32) -> std::io::Result<Disk> {
    open_physical_mode(n, false)
}

fn open_physical_mode(n: u32, write: bool) -> std::io::Result<Disk> {
    let path = format!(r"\\.\PhysicalDrive{n}");
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&path)?;
    let mut buf = [0u8; 256];
    let mut ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            std::ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // DISK_GEOMETRY_EX: Geometry { Cylinders i64, MediaType u32, TracksPerCylinder u32,
    // SectorsPerTrack u32, BytesPerSector u32 } then DiskSize i64.
    let sector = u32::from_le_bytes(buf[20..24].try_into().unwrap()).max(512);
    let size = u64::from_le_bytes(buf[24..32].try_into().unwrap());
    let aligned = Arc::new(AlignedDevice::new(FileDevice::new(file, size), sector));
    let wdev: Option<Arc<dyn BlockDeviceMut>> = if write { Some(aligned.clone()) } else { None };
    let dev: Arc<dyn BlockDevice> = aligned;
    Ok(Disk { dev, wdev, sector: u64::from(sector), name: format!("disk{n}") })
}

fn open_image_mode(path: &str, write: bool) -> std::io::Result<Disk> {
    if write {
        let f = Arc::new(FileDevice::open_rw(path)?);
        let wdev: Arc<dyn BlockDeviceMut> = f.clone();
        let dev: Arc<dyn BlockDevice> = f;
        return Ok(Disk { dev, wdev: Some(wdev), sector: 512, name: path.to_string() });
    }
    let dev: Arc<dyn BlockDevice> = Arc::new(FileDevice::open(path)?);
    Ok(Disk { dev, wdev: None, sector: 512, name: path.to_string() })
}

/// A filesystem location: a whole device or one partition of it.
pub struct Target {
    pub dev: Arc<dyn BlockDevice>,
    /// Present when opened for writing.
    pub wdev: Option<Arc<dyn BlockDeviceMut>>,
    pub description: String,
}

/// Parse `diskNpM`, `\\.\PhysicalDriveN` (with `partition`), or an image path.
pub fn open_source(spec: &str, partition: Option<u32>) -> Result<Target, String> {
    open_source_mode(spec, partition, false)
}

/// Like `open_source`, but also opens the device for writing.
pub fn open_source_rw(spec: &str, partition: Option<u32>) -> Result<Target, String> {
    open_source_mode(spec, partition, true)
}

fn open_source_mode(spec: &str, partition: Option<u32>, write: bool) -> Result<Target, String> {
    let lower = spec.to_ascii_lowercase();
    let (disk, part) = if let Some(rest) = lower.strip_prefix("disk") {
        let (d, p) = match rest.split_once('p') {
            Some((d, p)) => (d, Some(p.parse::<u32>().map_err(|_| format!("bad partition in {spec}"))?)),
            None => (rest, None),
        };
        let d: u32 = d.parse().map_err(|_| format!("bad disk number in {spec}"))?;
        (open_physical_mode(d, write).map_err(|e| phys_err(d, e))?, p.or(partition))
    } else if let Some(n) = lower.strip_prefix(r"\\.\physicaldrive") {
        let d: u32 = n.parse().map_err(|_| format!("bad disk number in {spec}"))?;
        (open_physical_mode(d, write).map_err(|e| phys_err(d, e))?, partition)
    } else {
        (open_image_mode(spec, write).map_err(|e| format!("{spec}: {e}"))?, partition)
    };
    select(disk, part)
}

fn phys_err(n: u32, e: std::io::Error) -> String {
    if e.raw_os_error() == Some(5) {
        format!("\\\\.\\PhysicalDrive{n}: access denied - run from an Administrator terminal")
    } else {
        format!("\\\\.\\PhysicalDrive{n}: {e}")
    }
}

fn slice(disk: &Disk, p: &Partition) -> (Arc<dyn BlockDevice>, Option<Arc<dyn BlockDeviceMut>>) {
    let w = disk.wdev.clone().map(|w| -> Arc<dyn BlockDeviceMut> { Arc::new(SliceDevice::new(w, p.offset, p.len)) });
    (Arc::new(SliceDevice::new(disk.dev.clone(), p.offset, p.len)), w)
}

fn select(disk: Disk, part: Option<u32>) -> Result<Target, String> {
    let parts = read_partitions(&*disk.dev, disk.sector).map_err(|e| format!("{}: reading partition table: {e}", disk.name))?;
    if let Some(n) = part {
        let p = parts.iter().find(|p| p.number == n).ok_or_else(|| format!("{}: no partition {n}", disk.name))?;
        let (dev, wdev) = slice(&disk, p);
        return Ok(Target { dev, wdev, description: format!("{} partition {n}", disk.name) });
    }
    if probe_ext(&*disk.dev, 0).is_some() {
        return Ok(Target { description: disk.name.clone(), dev: disk.dev, wdev: disk.wdev });
    }
    let ext: Vec<&Partition> = parts.iter().filter(|p| probe_ext(&*disk.dev, p.offset).is_some()).collect();
    match ext.as_slice() {
        [p] => {
            let (dev, wdev) = slice(&disk, p);
            Ok(Target { dev, wdev, description: format!("{} partition {}", disk.name, p.number) })
        }
        [] => Err(format!("{}: no ext2/3/4 filesystem found", disk.name)),
        _ => Err(format!(
            "{}: several ext partitions ({}); pick one with --partition N",
            disk.name,
            ext.iter().map(|p| p.number.to_string()).collect::<Vec<_>>().join(", ")
        )),
    }
}

pub struct Found {
    pub spec: String,
    pub size: u64,
    pub sb: Superblock,
}

/// Scan physical disks for ext partitions. Only partition tables and
/// superblocks are read.
pub fn scan() -> (Vec<Found>, Vec<String>) {
    let mut found = Vec::new();
    let mut errors = Vec::new();
    for n in 0..32 {
        let disk = match open_physical(n) {
            Ok(d) => d,
            Err(e) if e.raw_os_error() == Some(2) => continue,
            Err(e) => {
                errors.push(phys_err(n, e));
                continue;
            }
        };
        if let Some(sb) = probe_ext(&*disk.dev, 0) {
            found.push(Found { spec: format!("disk{n}"), size: disk.dev.len(), sb });
        }
        if let Ok(parts) = read_partitions(&*disk.dev, disk.sector) {
            for p in parts {
                if let Some(sb) = probe_ext(&*disk.dev, p.offset) {
                    found.push(Found { spec: format!("disk{n}p{}", p.number), size: p.len, sb });
                }
            }
        }
    }
    (found, errors)
}
