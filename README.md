# ext4win

Read (and, experimentally, write) Linux **ext2 / ext3 / ext4** drives on
Windows: browse them in Explorer and play, copy or open files with any app.
Written in Rust.

It is a user-mode filesystem on top of [WinFsp](https://winfsp.dev) (the
Windows equivalent of FUSE), so it needs no unsigned kernel driver and no
test-signing mode. The volume is mounted **read-only**, and the device is only
ever opened for reading.

## Layout

| crate | what |
|---|---|
| `crates/ext4fs` | Pure-Rust, platform-independent ext2/3/4 reader (no dependencies). |
| `crates/ext4win` | Windows CLI + WinFsp glue (hand-written FFI; the WinFsp DLL is loaded at runtime, so building needs no WinFsp SDK or clang). |

## Requirements

* WinFsp 2.x: `winget install WinFsp.WinFsp`
* Rust (MSVC toolchain) to build: `cargo build --release`
* To read physical disks you must run from an **Administrator** terminal.
  Image files work without admin rights.

## Usage

```powershell
ext4win list                          # find ext partitions (reads only partition tables + superblocks)
ext4win mount disk1p2                 # mount disk 1, partition 2 at a free drive letter
ext4win mount disk1p2 L:              # ...at L:
ext4win mount --all                   # every ext partition found
ext4win mount D:\images\rootfs.img    # an image file
ext4win mount D:\images\test.img T: --rw   # read-write (experimental, see below)
ext4win verify D:\images\test.img     # checksums + consistency check
ext4win info disk1p2                  # superblock details
ext4win ls   disk1p2 /home/me/Music   # browse without mounting
ext4win cat  disk1p2 /etc/os-release  # read a file without mounting
```

`mount` stays in the foreground and unmounts on Ctrl+C. When elevated,
drive letters are registered through the Mount Manager, so the drive shows up in
the normal (non-elevated) Explorer too.

## What works

* ext4 extents (incl. unwritten/preallocated), ext2/3 indirect block maps
  (up to triple-indirect), holes / sparse files
* 64bit, flex_bg, meta_bg, sparse_super, sparse_super2, huge_file, large_dir,
  1 KiB to 64 KiB blocks, 128-byte and larger inodes (bigalloc is untested)
* htree (dir_index) directories (tested with 10,000 entries), inline data
* Symlinks (fast and slow, relative and absolute) appear as real **Windows
  symbolic links**: Explorer shows the shortcut arrow, `dir` shows
  `<SYMLINK>`/`<SYMLINKD>`, and Windows follows them when you open them.
  Absolute Linux targets like `/home/x` become volume-relative links (`\home\x`)
  that stay inside the mounted drive. Because tools can tell they are links,
  recursive searches and copies don't loop through them. Pass
  `--follow-symlinks` to show links as the files and folders they point to instead.
* **Journal replay**: if the filesystem was not cleanly unmounted (power loss,
  yanked USB drive), the JBD2 journal is replayed *in memory* the way Linux does
  on mount, so you see the latest data. Nothing is written back. Use `--no-journal` to skip it.
* Nanosecond timestamps, including creation (crtime) time
* Names: case-preserving with case-sensitive storage. Lookups fall back to
  case-insensitive matching for Windows apps. Characters Windows forbids
  (`: * ? " < > | \`, trailing dots/spaces) are mapped into the U+F000 range
  (the same convention as WinFsp, Cygwin and WSL). Dot-files are marked hidden.
* fscrypt-encrypted directories and files are refused (access denied).

## Writing (experimental)

`mount --rw` enables writes on journaled ext3/ext4 filesystems.
Every metadata change is journaled (JBD2, crash-safe), file data is written
in `data=ordered` fashion, and all metadata_csum checksums are maintained.
Commits are batched for up to 1 second (like Linux's journal commit
interval; FlushFileBuffers and unmount write immediately): after a crash
the filesystem is consistent but the last second of changes may be
missing. `--sync` makes every operation durable at once (much slower).
ext2 and journal-less filesystems are writable only with
`--allow-no-journal` (in-place writes, like Linux without a journal: a
crash can need e2fsck). Physical disks additionally need `--allow-disk-rw`.
See [docs/WRITE_SUPPORT.md](docs/WRITE_SUPPORT.md) for the design, what is
supported and how it is tested. Only use it on data you have backed up.
Not writable: encrypted and casefolded directories; filesystems with
bigalloc, quota, verity or pending orphans are refused for read-write.

## Not yet

* Mapping Linux permissions to Windows ACLs. Everyone gets read access.
* Fast-commit journal area, external journal devices, xattrs exposed as EAs.

## Tests

```powershell
cargo test --release
```

The `ext4fs` tests run against real mkfs-generated images (ext2 with
triple-indirect files, ext3 with 128-byte inodes, ext4 with symlinks, holes,
htree directories and encryption, and an ext4 image that only makes sense after
journal replay). A differential test walks every image with the independent
[`ext4-view`](https://crates.io/crates/ext4-view) crate and checks that both
readers see exactly the same tree, metadata and file bytes. The images come
from the ext4-view-rs project; see `crates/ext4fs/tests/data/NOTICE.md`.
