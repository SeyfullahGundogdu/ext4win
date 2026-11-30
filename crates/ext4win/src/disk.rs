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

/// Whether `spec` names a physical disk rather than an image file (the same
/// rule `open_source_mode` uses to parse it).
pub fn is_physical(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    lower.starts_with("disk")
        || lower.starts_with(r"\\.\physicaldrive")
        || lower.starts_with("label:")
        || lower.starts_with("uuid:")
}

/// Turn `label:NAME` or `uuid:UUID` into the `diskNpM` it names, by scanning
/// the physical disks; other specs come back unchanged. A UUID may be
/// shortened to any unique prefix of 4 or more characters.
pub fn resolve(spec: &str) -> Result<String, String> {
    let lower = spec.to_ascii_lowercase();
    let (by_label, want) = if lower.starts_with("label:") {
        (true, &spec[6..])
    } else if lower.starts_with("uuid:") {
        (false, &spec[5..])
    } else {
        return Ok(spec.to_string());
    };
    if want.is_empty() || (!by_label && want.len() < 4) {
        return Err(format!("{spec}: give a label, or at least 4 characters of a UUID"));
    }
    let (found, errors) = scan();
    let candidates: Vec<(String, String, String)> =
        found.iter().map(|f| (f.spec.clone(), f.sb.label().to_string(), f.sb.uuid_string())).collect();
    pick(&candidates, spec, by_label, want).map_err(|mut msg| {
        if let Some(e) = errors.first() {
            msg.push_str(&format!("; some disks could not be read: {e}"));
        }
        msg
    })
}

/// The one (spec, label, uuid) candidate a label (exact) or UUID (unique
/// prefix, any case) matches.
fn pick(candidates: &[(String, String, String)], spec: &str, by_label: bool, want: &str) -> Result<String, String> {
    let hits: Vec<&str> = candidates
        .iter()
        .filter(|(_, label, uuid)| {
            if by_label {
                label == want
            } else {
                uuid.to_ascii_lowercase().starts_with(&want.to_ascii_lowercase())
            }
        })
        .map(|(s, _, _)| s.as_str())
        .collect();
    match hits.as_slice() {
        [s] => Ok(s.to_string()),
        [] => Err(format!(
            "no ext filesystem with {} '{want}' (see `ext4win list`)",
            if by_label { "label" } else { "UUID" }
        )),
        many => Err(format!("{spec} matches several filesystems ({}); use the diskNpM name instead", many.join(", "))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c() -> Vec<(String, String, String)> {
        [
            ("disk1p2", "home", "0a1b2c3d-1111-2222-3333-444455556666"),
            ("disk3p1", "Elements", "0a1bffff-1111-2222-3333-444455556666"),
            ("disk3p2", "", "9f9f9f9f-0000-0000-0000-000000000000"),
        ]
        .iter()
        .map(|(a, b, d)| (a.to_string(), b.to_string(), d.to_string()))
        .collect()
    }

    #[test]
    fn labels_match_exactly() {
        assert_eq!(pick(&c(), "label:home", true, "home").unwrap(), "disk1p2");
        assert_eq!(pick(&c(), "label:Elements", true, "Elements").unwrap(), "disk3p1");
        assert!(pick(&c(), "label:elements", true, "elements").is_err()); // ext4 labels are case-sensitive
        assert!(pick(&c(), "label:hom", true, "hom").is_err());
    }

    #[test]
    fn uuids_match_by_unique_prefix() {
        assert_eq!(pick(&c(), "uuid:9F9F", false, "9F9F").unwrap(), "disk3p2");
        assert_eq!(pick(&c(), "uuid:0a1b2", false, "0a1b2").unwrap(), "disk1p2");
        let e = pick(&c(), "uuid:0a1b", false, "0a1b").unwrap_err();
        assert!(e.contains("disk1p2, disk3p1"), "{e}");
    }

    #[test]
    fn label_and_uuid_count_as_physical() {
        assert!(is_physical("label:home") && is_physical("UUID:0a1b") && is_physical("disk1p2"));
        assert!(!is_physical(r"C:\images\a.img"));
    }

    #[test]
    fn other_specs_pass_through() {
        assert_eq!(resolve("disk1p2").unwrap(), "disk1p2");
        assert_eq!(resolve(r"C:\x.img").unwrap(), r"C:\x.img");
        assert!(resolve("uuid:12").is_err()); // too short, rejected before any scan
    }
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
        format!("\\\\.\\PhysicalDrive{n}: access denied - run elevated (e.g. `sudo ext4win ...`) or use the service (`ext4win service install`)")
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
    /// Same as the `description` `open_source` gives it ("disk3 partition 2").
    pub key: String,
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
            found.push(Found { spec: format!("disk{n}"), key: disk.name.clone(), size: disk.dev.len(), sb });
        }
        if let Ok(parts) = read_partitions(&*disk.dev, disk.sector) {
            for p in parts {
                if let Some(sb) = probe_ext(&*disk.dev, p.offset) {
                    found.push(Found {
                        spec: format!("disk{n}p{}", p.number),
                        key: format!("{} partition {}", disk.name, p.number),
                        size: p.len,
                        sb,
                    });
                }
            }
        }
    }
    (found, errors)
}
