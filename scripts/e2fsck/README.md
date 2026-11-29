# Checking written images with the real e2fsck

e2fsprogs is not packaged for MSYS2, but it builds there from the official
source (tested with 1.47.3 from kernel.org, after `pacman -S gcc make pkgconf`):

```
tar xf e2fsprogs-1.47.3.tar.xz; mkdir build; cd build
CFLAGS='-O2 -include io.h' ../e2fsprogs-1.47.3/configure --disable-nls \
  --disable-fuse2fs --disable-uuidd --disable-defrag --disable-tdb
make libs && make -C e2fsck e2fsck      # -> build/e2fsck/e2fsck.exe
```

(`-include io.h` fixes a missing declaration of `_get_osfhandle`.) Run it
from an MSYS2 shell or with `C:\msys64\usr\bin` on PATH, and only on image
files. Set `E2FSCK` to the built `e2fsck.exe`.

* `check_dir.sh DIR [rm] [replay]` - `e2fsck -fn` on every `*.img` in DIR;
  `replay` first replays the journal (`-E journal_only`), for crash images.
* `compare_findings.py ORIG WRITTEN` - finding kinds that appear only after
  writing (for test images that are already damaged before).

Images to check: `OUT_DIR=... cargo run --release --example fsmatrix|crashfuzz|corpus`.
