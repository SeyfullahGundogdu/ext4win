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
