# ext4win

Read (and, experimentally, write) Linux **ext2 / ext3 / ext4** drives on
Windows: browse them in Explorer and play, copy or open files with any app.
Written in Rust.

It is a user-mode filesystem on top of [WinFsp](https://winfsp.dev) (the
Windows equivalent of FUSE), so it needs no unsigned kernel driver and no
test-signing mode. By default the volume is mounted **read-only** and the device
is only ever opened for reading; writing must be asked for explicitly.

> [!WARNING]
> **Use with real disks and partitions at your own risk.** Read-only mounting
> has been tried on a real Linux ext4 partition (a 2 TB disk); writing has
> been tested only on disk *image files* (generated with mkfs/mke2fs or taken
> from public test suites), never on a real drive. Read-only mounts do not
> write, but the read-write mode (`--rw`) is **experimental**: a bug can
> corrupt the filesystem and lose data, and Windows programs, antivirus
> scanners or indexers may write to a mounted volume without you noticing.
>
> * Prefer working on an image file (`dd`/`dd for Windows` copy of the drive)
>   rather than the drive itself.
> * Before using `--rw` on a physical disk (which additionally needs
>   `--allow-disk-rw`), have a **verified backup** of everything on it.
> * Never mount a partition that Linux (or another tool) is using at the same
>   time, e.g. in a dual-boot setup with Windows Fast Startup / hibernation.
> * After writing, check the filesystem on Linux with `e2fsck -f` before
>   trusting it.

## Layout

| crate | what |
|---|---|
| `crates/ext4fs` | Pure-Rust, platform-independent ext2/3/4 reader and journaled writer (no dependencies). |
| `crates/ext4win` | Windows CLI + WinFsp glue (FFI; the WinFsp DLL is loaded at runtime, so building needs no WinFsp SDK or clang). |

## Requirements

* WinFsp 2.x: `winget install WinFsp.WinFsp`
* Rust (MSVC toolchain) to build: `cargo build --release`
* Physical disks need either the ext4win service (below) or an elevated
  terminal (on Windows 11: enable `sudo` under Settings > System > For
  developers, then prefix commands with `sudo`). Image files work without
  admin rights.

## Usage

```powershell
ext4win list                          # find ext partitions (reads only partition tables + superblocks)
ext4win mount disk1p2                 # mount disk 1, partition 2 at a free drive letter
ext4win mount disk1p2 L:              # ...at L:
ext4win mount label:home H:           # by filesystem label (disk numbers can change)
ext4win mount uuid:1a2b3c4d           # by UUID, or any unique prefix of 4+ characters
ext4win mount --all                   # every ext partition found
ext4win mount D:\images\rootfs.img    # an image file
ext4win mount D:\images\test.img T: --rw   # read-write (experimental, see below)
ext4win verify D:\images\test.img     # checksums + consistency check
ext4win info disk1p2                  # superblock details
ext4win ls   disk1p2 /home/me/Music   # browse without mounting
ext4win cat  disk1p2 /etc/os-release  # read a file without mounting
ext4win help mount                    # every option, with examples
```

`mount` and `umount` play the Windows device connect/disconnect sounds (the
ones set in Control Panel > Sound), only when run from a terminal.

`list` prints a table of source, type, size, label and UUID; when the service
runs it, a MOUNTED column also shows where each one is mounted.

Tab completion for PowerShell: add this line to your profile
(`notepad $PROFILE`), then open a new terminal. `ext4win completions` also
supports bash, zsh, fish and elvish.

```powershell
ext4win completions powershell | Out-String | Invoke-Expression
```

### The ext4win service

Install the service once from an elevated terminal:

```powershell
sudo ext4win service install    # copies ext4win.exe to %ProgramFiles%\ext4win, starts it, auto-starts with Windows
```

From then on `mount` asks the service and returns at once, with no
elevation needed for read-only mounts of physical disks:

```powershell
ext4win mount disk1p2 L:        # mounted until you unmount it (or reboot)
ext4win mounts                  # what the service has mounted, and by whom
ext4win umount L:               # or: ext4win umount all
ext4win service status          # / start / stop / uninstall (elevated)
```

The service runs as LocalSystem and listens on the local named pipe
`\\.\pipe\ext4win` (interactive users only, no remote clients). It opens image
files and creates folder mount points *as the requesting user*, so you can
only mount images you could open yourself. Read-write mounts of physical disks
still require an elevated client. A mount can be unmounted by whoever made it
or by an elevated user. Stopping the service, or shutting Windows down,
unmounts everything cleanly. Requests are logged to
`%ProgramFiles%\ext4win\service.log`. Rerun `service install` after rebuilding
to update the installed copy.

Without the service, `mount` stays in the foreground and unmounts on Ctrl+C
(`--foreground` forces this even when the service is running). When elevated,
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

## License

Copyright (C) 2026 the ext4win authors.

ext4win is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

The test images in `crates/ext4fs/tests/data/` come from ext4-view-rs and keep
their own license (MIT OR Apache-2.0); see the `NOTICE.md` there.

## References

Projects used, read or checked during development:

* **[ext4-view-rs](https://github.com/nicholasbishop/ext4-view-rs)**
  ([crate](https://crates.io/crates/ext4-view)), Nicholas Bishop, MIT OR
  Apache-2.0: the independent reader every image is compared against, and the
  source of the committed test images (`test_data/`, see
  `crates/ext4fs/tests/data/NOTICE.md`).
* **[e2fsprogs](https://git.kernel.org/pub/scm/fs/ext2/e2fsprogs.git)**
  (Theodore Ts'o and contributors): the `tests/*/image.gz` corpus (219
  images) used for read, write, Windows and crash testing; `e2fsck` 1.47.3,
  built from the [kernel.org release](https://mirrors.edge.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/),
  as the final checker of written images (see `scripts/e2fsck/`).
* **[WinFsp](https://github.com/winfsp/winfsp)** ([winfsp.dev](https://winfsp.dev)),
  Bill Zissimopoulos: the user-mode filesystem layer; its `winfsp.h`,
  `fsctl.h`, `fsop.c` and memfs sample define the FFI used here.
* **[Android SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools)**
  `mke2fs`: generated the fresh test images for each feature combination.
* **[MSYS2](https://www.msys2.org)**: toolchain used to build e2fsck on Windows.
* Rust crates: [`windows-sys`](https://crates.io/crates/windows-sys) (Win32
  bindings), [`ruzstd`](https://crates.io/crates/ruzstd) (zstd decoding of
  test images).

Format and behaviour references (the code comments name the kernel functions
whose behaviour is followed):

* Linux kernel [`fs/ext4`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/fs/ext4)
  and [`fs/jbd2`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/fs/jbd2).
* [ext4 data structures and algorithms](https://docs.kernel.org/filesystems/ext4/)
  (kernel documentation) and the
  [ext4 Disk Layout](https://ext4.wiki.kernel.org/index.php/Ext4_Disk_Layout) wiki page.
