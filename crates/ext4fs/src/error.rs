use std::fmt;
use std::io;

/// Errors returned by the ext4 reader.
#[derive(Debug)]
pub enum Error {
    /// Error from the underlying block device.
    Io(io::Error),
    /// The on-disk structures are inconsistent.
    Corrupt(String),
    /// The filesystem (or a file) uses a feature this reader cannot handle.
    Unsupported(String),
    /// Path component not found.
    NotFound,
    /// A non-final path component (or an expected directory) is not a directory.
    NotADirectory,
    /// Expected a symbolic link.
    NotASymlink,
    /// Too many symbolic links were followed while resolving a path.
    SymlinkLoop,
    /// Inode number out of range.
    InvalidInode(u32),
    /// File contents are encrypted (fscrypt) and cannot be read without a key.
    Encrypted,
    /// Not enough free blocks or inodes.
    NoSpace,
    /// A directory entry with that name already exists.
    Exists,
    /// Directory is not empty.
    NotEmpty,
    /// The operation needs a non-directory.
    IsADirectory,
    /// Invalid file name or argument.
    InvalidName(String),
    /// Too many hard links.
    TooManyLinks,
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Corrupt(m) => write!(f, "filesystem corrupt: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::NotFound => write!(f, "no such file or directory"),
            Error::NotADirectory => write!(f, "not a directory"),
            Error::NotASymlink => write!(f, "not a symbolic link"),
            Error::SymlinkLoop => write!(f, "too many levels of symbolic links"),
            Error::InvalidInode(n) => write!(f, "invalid inode number {n}"),
            Error::Encrypted => write!(f, "file is encrypted"),
            Error::NoSpace => write!(f, "no space left on device"),
            Error::Exists => write!(f, "file exists"),
            Error::NotEmpty => write!(f, "directory not empty"),
            Error::IsADirectory => write!(f, "is a directory"),
            Error::InvalidName(m) => write!(f, "invalid argument: {m}"),
            Error::TooManyLinks => write!(f, "too many links"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub(crate) fn corrupt<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Corrupt(msg.into()))
}
