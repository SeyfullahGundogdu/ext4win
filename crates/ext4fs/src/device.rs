//! Block device abstraction: anything that supports positional reads.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;

/// A random-access, read-only byte device (disk, partition, image file).
pub trait BlockDevice: Send + Sync {
    /// Fill `buf` entirely with bytes starting at `offset`.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    /// Total size in bytes.
    fn len(&self) -> u64;
}

impl<T: BlockDevice + ?Sized> BlockDevice for Arc<T> {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_exact_at(offset, buf)
    }
    fn len(&self) -> u64 {
        (**self).len()
    }
}

impl<T: BlockDevice + ?Sized> BlockDevice for Box<T> {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_exact_at(offset, buf)
    }
    fn len(&self) -> u64 {
        (**self).len()
    }
}

/// An in-memory device (mostly for tests).
impl BlockDevice for Vec<u8> {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| eof())?;
        let end = start.checked_add(buf.len()).ok_or_else(eof)?;
        let src = self.get(start..end).ok_or_else(eof)?;
        buf.copy_from_slice(src);
        Ok(())
    }
    fn len(&self) -> u64 {
        Vec::len(self) as u64
    }
}

fn eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "read past end of device")
}

/// A regular file or OS device handle used as a block device.
pub struct FileDevice {
    file: File,
    len: u64,
}

impl FileDevice {
    /// Wrap an open file. `len` must be given explicitly because raw disk
    /// handles do not report their size through file metadata.
    pub fn new(file: File, len: u64) -> Self {
        FileDevice { file, len }
    }

    /// Open a disk image file read-only.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(FileDevice { file, len })
    }

    fn pread(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            self.file.seek_read(buf, offset)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_at(buf, offset)
        }
    }
}

impl BlockDevice for FileDevice {
    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            match self.pread(buf, offset) {
                Ok(0) => return Err(eof()),
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn len(&self) -> u64 {
        self.len
    }
}

/// A window (e.g. a partition) into another device.
pub struct SliceDevice<D> {
    inner: D,
    offset: u64,
    len: u64,
}

impl<D: BlockDevice> SliceDevice<D> {
    pub fn new(inner: D, offset: u64, len: u64) -> Self {
        SliceDevice { inner, offset, len }
    }
}

impl<D: BlockDevice> BlockDevice for SliceDevice<D> {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(buf.len() as u64).ok_or_else(eof)?;
        if end > self.len {
            return Err(eof());
        }
        self.inner.read_exact_at(self.offset + offset, buf)
    }
    fn len(&self) -> u64 {
        self.len
    }
}

/// Adapts a device that only accepts sector-aligned offsets and lengths
/// (Windows raw disks) to arbitrary reads, using a bounce buffer.
pub struct AlignedDevice<D> {
    inner: D,
    sector: u64,
}

impl<D: BlockDevice> AlignedDevice<D> {
    pub fn new(inner: D, sector_size: u32) -> Self {
        assert!(sector_size.is_power_of_two());
        AlignedDevice { inner, sector: u64::from(sector_size) }
    }
}

const MAX_BOUNCE: u64 = 1 << 20;

impl<D: BlockDevice> BlockDevice for AlignedDevice<D> {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let s = self.sector;
        if offset % s == 0 && buf.len() as u64 % s == 0 {
            return self.inner.read_exact_at(offset, buf);
        }
        let want_end = offset + buf.len() as u64;
        let mut pos = offset;
        let mut done = 0usize;
        let mut tmp = Vec::new();
        while done < buf.len() {
            let astart = pos / s * s;
            let aend = (want_end.div_ceil(s) * s).min(astart + MAX_BOUNCE);
            tmp.resize((aend - astart) as usize, 0);
            self.inner.read_exact_at(astart, &mut tmp)?;
            let skip = (pos - astart) as usize;
            let n = (tmp.len() - skip).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&tmp[skip..skip + n]);
            done += n;
            pos += n as u64;
        }
        Ok(())
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

// ------------------------------------------------------------ writing

/// A device that can also be written. Writes may sit in a volatile cache
/// until `flush` returns; ordering between flushes is not guaranteed.
pub trait BlockDeviceMut: BlockDevice {
    /// Write all of `buf` at `offset`.
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()>;
    /// Make every completed write durable (a write barrier).
    fn flush(&self) -> io::Result<()>;
}

impl<T: BlockDeviceMut + ?Sized> BlockDeviceMut for Arc<T> {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        (**self).write_all_at(offset, buf)
    }
    fn flush(&self) -> io::Result<()> {
        (**self).flush()
    }
}

impl FileDevice {
    /// Open a disk image read-write.
    pub fn open_rw(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        Ok(FileDevice { file, len })
    }

    fn pwrite(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            self.file.seek_write(buf, offset)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.write_at(buf, offset)
        }
    }
}

impl BlockDeviceMut for FileDevice {
    fn write_all_at(&self, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
        if offset.checked_add(buf.len() as u64).is_none_or(|e| e > self.len) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "write past end of device"));
        }
        while !buf.is_empty() {
            match self.pwrite(buf, offset) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "device accepted no bytes")),
                Ok(n) => {
                    buf = &buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        self.file.sync_data()
    }
}

impl<D: BlockDeviceMut> BlockDeviceMut for SliceDevice<D> {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let end = offset.checked_add(buf.len() as u64).ok_or_else(eof)?;
        if end > self.len {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "write past end of partition"));
        }
        self.inner.write_all_at(self.offset + offset, buf)
    }
    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<D: BlockDeviceMut> BlockDeviceMut for AlignedDevice<D> {
    /// Unaligned writes become read-modify-write of whole sectors.
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let s = self.sector;
        if offset % s == 0 && buf.len() as u64 % s == 0 {
            return self.inner.write_all_at(offset, buf);
        }
        let end = offset + buf.len() as u64;
        let astart = offset / s * s;
        let aend = end.div_ceil(s) * s;
        let mut tmp = vec![0u8; (aend - astart) as usize];
        self.inner.read_exact_at(astart, &mut tmp)?;
        let skip = (offset - astart) as usize;
        tmp[skip..skip + buf.len()].copy_from_slice(buf);
        self.inner.write_all_at(astart, &tmp)
    }
    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A writable in-memory device (tests, and staging images).
pub struct MemDevice {
    data: std::sync::RwLock<Vec<u8>>,
}

impl MemDevice {
    pub fn new(data: Vec<u8>) -> Self {
        MemDevice { data: std::sync::RwLock::new(data) }
    }
    /// A copy of the current contents.
    pub fn snapshot(&self) -> Vec<u8> {
        self.data.read().unwrap().clone()
    }
}

impl BlockDevice for MemDevice {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.data.read().unwrap().read_exact_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.data.read().unwrap().len() as u64
    }
}

impl BlockDeviceMut for MemDevice {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let mut d = self.data.write().unwrap();
        let start = usize::try_from(offset).map_err(|_| eof())?;
        let dst = d.get_mut(start..start + buf.len()).ok_or_else(eof)?;
        dst.copy_from_slice(buf);
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Simulates power loss for crash testing.
///
/// Writes land in a volatile "disk cache" and only become durable at
/// `flush`. From write number `crash_at` on, every write is silently
/// dropped. `power_loss` then keeps a pseudo-random subset of the writes
/// that were still cached (modelling reordering inside the drive) and
/// returns the resulting disk image.
pub struct CrashDevice {
    durable: MemDevice,
    cache: std::sync::Mutex<Vec<(u64, Vec<u8>)>>,
    writes: std::sync::atomic::AtomicUsize,
    crash_at: usize,
}

impl CrashDevice {
    pub fn new(image: Vec<u8>, crash_at: usize) -> Self {
        CrashDevice {
            durable: MemDevice::new(image),
            cache: std::sync::Mutex::new(Vec::new()),
            writes: std::sync::atomic::AtomicUsize::new(0),
            crash_at,
        }
    }

    /// Number of write calls seen so far (including dropped ones).
    pub fn write_count(&self) -> usize {
        self.writes.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Cut the power. `keep` decides, for each still-cached write in issue
    /// order, whether it reached the media.
    pub fn power_loss(&self, mut keep: impl FnMut(usize) -> bool) -> Vec<u8> {
        let cache = std::mem::take(&mut *self.cache.lock().unwrap());
        for (i, (off, data)) in cache.iter().enumerate() {
            if keep(i) {
                self.durable.write_all_at(*off, data).unwrap();
            }
        }
        self.durable.snapshot()
    }
}

impl BlockDevice for CrashDevice {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.durable.read_exact_at(offset, buf)?;
        // The running system sees its own cached writes.
        for (off, data) in self.cache.lock().unwrap().iter() {
            let (a0, a1) = (*off, *off + data.len() as u64);
            let (b0, b1) = (offset, offset + buf.len() as u64);
            let (s, e) = (a0.max(b0), a1.min(b1));
            if s < e {
                buf[(s - b0) as usize..(e - b0) as usize].copy_from_slice(&data[(s - a0) as usize..(e - a0) as usize]);
            }
        }
        Ok(())
    }
    fn len(&self) -> u64 {
        self.durable.len()
    }
}

impl BlockDeviceMut for CrashDevice {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let n = self.writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if offset + buf.len() as u64 > self.len() {
            return Err(eof());
        }
        if n < self.crash_at {
            self.cache.lock().unwrap().push((offset, buf.to_vec()));
        }
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        if self.write_count() <= self.crash_at {
            let cache = std::mem::take(&mut *self.cache.lock().unwrap());
            for (off, data) in cache {
                self.durable.write_all_at(off, &data)?;
            }
        }
        Ok(())
    }
}
