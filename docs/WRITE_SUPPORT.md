# Write support: design and plan

Writing ext4 is where a bug stops being "can't read a file" and becomes
"corrupted someone's disk". So the rules come first, then the plan.

## Ground rules

1. **Read-only stays the default.** Writing needs an explicit `mount --rw`.
2. **Refuse rather than guess.** A read-write mount is refused when the filesystem:
   * needs journal recovery (replay must be written to disk first, and that
     is its own milestone), or has its error flag set;
   * has `ro_compat` or `incompat` features we don't fully implement for
     writing: bigalloc, quota, verity, orphan_file present, MMP, ea_inode,
     casefold, encrypt (inside encrypted dirs);
   * has no journal (no crash safety). A `--rw-unsafe-no-journal` flag might
     come later.
3. **Every metadata change goes through the journal** (JBD2, `data=ordered`):
   file data first, then the journal transaction (descriptor + metadata
   copies + commit), and only then checkpoint to the final locations. After a
   crash at any point, Linux (or our own replay) sees either the old state or
   the new one.
4. **Checksums are always correct.** With `metadata_csum`, Linux refuses
   (or e2fsck "fixes") blocks with bad checksums, so every block we write is
   re-checksummed. The same code verifies existing checksums on read.
5. **Test only on images.** Never on the user's real disks.

## Validation strategy

* **Oracle reads:** the `ext4-view` crate verifies checksums and structure,
  so after every write test we walk the image with it.
* **Our own `fsck-lite`:** bitmaps match the extent/indirect maps, free
  counts match the bitmaps, link counts match directory references,
  checksums verify, and no block is owned twice.
* **Real e2fsck:** the gold standard, but it isn't available on this Windows
  box (Android's platform-tools ship `mke2fs` only). Options: a WSL distro,
  or a CI job on Linux. That decision is for later.
* **Crash testing:** a fault-injecting device drops all writes after the Nth
  one; replay must always give a consistent filesystem.

## Status

* **Phase 1 (checksums): done.** All 12,829 checksums in the test images
  verify. Extent-tree interior blocks are not covered by any image yet.
* **Phase 2 (journaled transactions): done.** `Ext4::open_rw`, `begin`,
  `commit`, `close`. Dirty journals are replayed to disk on rw open, and
  replay verifies JBD2 checksums. Crash sweeps cut power after every write,
  both in order and with a randomly reordered/lost write cache, and always
  find either the old or the new state, consistent before and after
  recovery. `ext4-view` replays our journals and agrees. Read-write opens are
  refused with pending orphans (orphan file or `s_last_orphan`).
  Known limitations: one transaction at a time, and a single transaction
  cannot exceed the journal's free log space. Each durable commit costs 4
  flushes; group commit (below) batches many transactions into one.
* **Phase 3 (allocators): done.** Group descriptors, lazy bitmap init
  matching `ext4_init_block_bitmap`, contiguous-first block allocation with
  root reserve, Orlov-lite inode allocation (directories spread, files near
  parent), double-free and metadata-free guards, `itable_unused`,
  bitmap/descriptor/superblock checksums and counters. Superblock counters
  are recomputed from the groups at rw open, as the kernel does. New inodes
  are zeroed and checksummed at allocation. `fsck-lite` (`Ext4::check`,
  `ext4win verify`) is clean on all pristine images; allocation is
  all-or-nothing under crash sweeps; 150 random alloc/free transactions
  restore the bitmaps byte for byte.
* **Phase 4 (file data): done** for extent-mapped files. `write_file`,
  `truncate`, `fallocate` (incl. KEEP_SIZE) on `Transaction`. Ordered data
  (file blocks flushed before the metadata commit; never journaled);
  frees deferred to commit so a transaction never reuses blocks the
  committed metadata still references. Extent trees are rebuilt with
  correct depth (in-inode / leaves / index), node reuse, checksummed
  tails, 32768/32767 length limits; unwritten extents split exactly on
  write; holes, partial blocks, EOF gaps and truncated tails read as zeros;
  `i_blocks`, `i_size`, mtime/ctime (ns) maintained. Verified by a byte
  model over hundreds of random write/truncate/fallocate rounds, depth-2
  trees (19 checksummed extent blocks) accepted by ext4-view, collapse
  back to the inode without leaks, and crash sweeps (append is
  all-or-nothing). Block-mapped (ext2/ext3-style) files and directories
  are written through a rebuilt indirect tree (direct, single, double,
  triple indirect; nodes reused/allocated/freed, journaled as metadata);
  on filesystems without the extents feature new files are block-mapped
  too. fallocate on block-mapped files is refused (EOPNOTSUPP, as in the
  kernel). Inline-data files and directories are converted on first
  write like ext4_convert_inline_data: the bytes (or entries plus "." and
  "..") move to a real block, the system.data ibody xattr is removed with
  the kernel's value-compaction rules (other xattrs such as SELinux labels
  are preserved), the flag is cleared and an extent tree started. Tested on
  a synthetic inline file and on every inline file/dir of the e2fsprogs
  inline images (examples/inline_probe.rs): clean images stay clean.
  Note: ext4-view 0.9.3 ignores the unwritten flag of extents, so it is
  not used as an oracle for files with preallocated ranges.
* **Phase 5 (namespace): done** for extent-mapped directories.
  `create`, `mkdir`, `symlink` (fast < 60 bytes, else one block), `link`,
  `unlink`, `rmdir`, `rename` (replace, cross-directory, `..` fix-up,
  subtree guard), `lookup`, `list_dir` on `Transaction`. Directory blocks
  are journaled metadata with checksum tails; insertion reuses/splits/grows
  like namei.c. htree directories keep their index: names are hashed with
  the kernel's legacy/half-MD4/TEA (signed and unsigned) hashes and
  `s_hash_seed`, inserted into the leaf the index selects, and full
  leaves are split by hash at the size midpoint with the collision
  ("continued") bit like `do_split`; a full root grows the tree by a level
  and full interior nodes split (up to the depth limit, 2 index levels, or
  3 with large_dir; beyond that the directory is de-indexed into a valid
  linear one). Removals keep the index. fsck-lite verifies every entry's
  hash placement, validated against e2fsprogs' htree test images (clean
  ones clean, broken ones flagged like e2fsck). Kernel link-count rules
  (dir_nlink overflow to 1), random i_generation, crtime, flag
  inheritance, xattr-block refcounts on delete. Refused: encrypted and
  casefold directories. Verified with
  fsck-lite, whole-tree comparison against ext4-view, a namespace model
  over 250 random rounds, a 10,000-entry htree directory, and a crash sweep
  of a multi-operation transaction (all-or-nothing at 64 crash points).
* **Phase 6 (metadata): done.** `Transaction::set_attr` (permissions,
  uid/gid incl. high 16 bits, atime/mtime/crtime with nanoseconds and
  post-2038 epoch bits; ctime set to now). FILETIME conversion both ways.
* **Phase 7 (WinFsp read-write): done.** `ext4win mount <image> X: --rw`.
  Create/mkdir (with allocation-size preallocation trimmed at cleanup),
  Overwrite, Write (write-to-EOF, constrained paging I/O), SetFileSize,
  SetBasicInfo (times, read-only attribute <-> write bits), CanDelete +
  delete-on-cleanup, Rename (replace, case-only), Flush, SetSecurity
  accepted and ignored. Windows names map back to the exact ext4 bytes.
  A reader/writer lock keeps readers away from half-checkpointed commits;
  handles and directory caches refresh after every commit. Validated by
  scripted sessions on a mounted image (create, append, nested mkdir,
  20 MB copy with matching hash, overwrite, renames, read-only toggle,
  timestamps, SetLength, random overwrite, deletes, Unicode names, 300
  small files, disk-full abort): afterwards checksums, fsck-lite and a full
  ext4-view walk are all clean. `--stop-file` gives scripts a clean
  unmount.
* **Unjournaled rw (opt-in): done.** `RwOptions { allow_no_journal }` /
  `--allow-no-journal`: ext2-style in-place metadata writes with
  barriers; the clean flag is cleared while mounted. With it the e2fsprogs
  corpus write workload is clean on all 74 eligible images.
* **Group commit (performance): done.** `Ext4::set_group_commit(interval)`
  batches committed transactions in memory (visible to all reads at once)
  and writes them as one journal transaction when the interval passes, the
  group grows large, on `sync()` (FlushFileBuffers) or at close - the
  kernel's commit-interval model. Blocks freed in a not-yet-durable group
  are not reusable until it is written (jbd2's rule; crash-tested: an old
  file is never clobbered by new data after a crash). Crashes leave a
  consistent filesystem holding a prefix of the groups. `ext4win mount
  --rw` uses a 1 s interval (`--sync` for per-operation durability).
  Stress: robocopy of 10,559 files / 370 MB into a fresh 1 GiB mke2fs
  image: 185 s synchronous, 13 s with group commit; round trip byte-exact,
  checksums, fsck-lite and an ext4-view walk all clean.
* **make_indexed_dir: done.** A full one-block directory on a dir_index
  filesystem is converted to an htree (entries moved to a new leaf, block 0
  rebuilt as dx_root with the default hash) before it grows, as the kernel
  does; verified by the placement check and ext4-view htree lookups.
* **Crash through the Windows path:** the mount process was killed in the
  middle of a robocopy; the image replayed cleanly (rw recovery and
  read-only), checksums and fsck-lite clean, 3,205 files byte-exact, 1
  in-flight file truncated, 0 corrupted.
* `scripts/winfsp_rw_smoke.ps1`: the Windows-API smoke test used above.
* **Randomized Windows-API stress** (`scripts/winfsp_random_stress.py`):
  8 threads x 10,000 random create/append/overwrite/truncate/rename/move/
  mkdir/rmdir/delete operations on a mounted 3 GiB (1 KiB-block) image,
  mirrored on an NTFS shadow tree: 0 outcome mismatches, 0 tree
  differences; afterwards checksums, fsck-lite and ext4-view all clean.
  The same run on a nearly full image hit ENOSPC under concurrency and the
  image stayed fully consistent.
* **mke2fs feature matrix** (`examples/fsmatrix.rs`): 25 fresh images from
  Android's mke2fs covering ext2, ext3, ext4 default, 1/2/4 KiB blocks,
  no metadata_csum (crc16 uninit_bg and no checksums at all), csum_seed,
  128-byte inodes, no 64bit/flex_bg/extent/dir_index/filetype/
  sparse_super, sparse_super2, meta_bg, large_dir, inline_data, tiny
  journal, no journal. Two rw sessions each (tree of files, 3 MiB file in
  pieces, sparse file, a 2,000-name directory, rename/unlink/truncate after
  reopening), then fsck-lite, checksums, a byte model and ext4-view: all
  23 writable combinations clean, synchronous and with group commit
  (bigalloc and quota are refused for writing, by design).
* **Group-commit bug fixed (found by the Windows stress on 128 MiB
  1 KiB-block images):** when a transaction could not join the open group
  without first writing it (group full, or transaction too big to batch),
  the group's deferred frees were applied during that write while the
  transaction still held pre-free copies of the bitmap/descriptor/
  superblock blocks; writing it afterwards undid the frees (descriptor and
  bitmap free counts disagreeing in every group, leaked blocks, and file
  content differences after block reuse). Now the waiting transaction's
  copies of exactly those blocks are rebased onto the frees after the group
  is written (`rebase_frees`), so both writes stay individually
  consistent; `begin()` also writes a nearly full group first, and
  `commit()` holds the transaction lock until its changes are in the group.
  Regression test `group_commit_forced_flush_keeps_deferred_frees` (fails
  without the fix) and a crash sweep of that path
  (`group_commit_forced_flush_is_crash_consistent`: clean, no leaks, at
  every sampled power cut, reordered cache included). Reads that straddle a device write are retried and not
  cached (cache generation counter). Afterwards: smoke test plus 4x2,000
  random ops on fresh metadata_csum, crc16 (uninit_bg) and ext3 images
  through Windows, all clean; likewise every other writable matrix image
  (2 KiB blocks, block-mapped, ext2 and no-journal unjournaled, 128-byte
  inodes, 32-bit, inline_data, meta_bg, large_dir, no flex_bg/dir_index/
  filetype/sparse_super, sparse_super2, tiny journal, no checksums,
  csum_seed). `EXT4WIN_DEBUG_ACCT=1` reports the first
  operation after which descriptor and bitmap counts disagree.
* After the fix, 8 threads x 6,000 random Windows-API operations on a fresh
  2 GiB 1 KiB-block metadata_csum image (8,812 entries, 546,347 blocks in
  use): 0 outcome mismatches, 0 tree differences, 10,663 checksums OK,
  fsck-lite clean. Filling a 40 MiB image to ENOSPC through Windows
  (copies refused with "not enough space", thousands of failed writes,
  creates and renames under 4 threads) leaves it fully consistent.
* Windows stress on the e2fsprogs test images (`scripts/winfsp_corpus_stress.sh`):
  each of the 74 images that are clean and writable was mounted `--rw`
  (unjournaled ones with `--allow-no-journal`) and given 2 x 300 random
  operations. All 74 verify clean afterwards (checksums + fsck-lite). The
  6 that never filled up match the NTFS shadow exactly; on the others
  (mostly 1-8 MiB) the only differences are operations refused with
  ENOSPC.
* Crash through the Windows path after the group-commit fix: three rounds
  of killing the mount process (taskkill /F) 5-9 s into a 4-thread random
  stress on a fresh 256 MiB image. Each time the image is clean read-only
  (journal replayed in memory) and again after a read-write mount replayed
  it to disk (845, 2,502 and 2,850 files survived). Same on ext3
  (block-mapped files, 1 KiB blocks): three rounds, clean before and after
  recovery (1,591, 4,458 and 5,396 files).
* Media-size file through Windows on a 1 GiB 4 KiB-block image: a 300 MiB
  copy (hash equal), then a 200-byte in-place write at offset 123,456,789
  and SetLength to 250 MiB; ext4-view reads exactly the expected bytes
  (crc32c compared against a Python model) and the image verifies clean.
* 4 KiB blocks through Windows: 8 x 5,000 random ops on a 512 MiB crc16
  (uninit_bg, no metadata_csum) image: 0 mismatches, clean; 6 x 4,000 on a
  64 MiB metadata_csum image driven to full (7,418 ENOSPC refusals, 15,536
  of 16,384 blocks used): clean, descriptor/bitmap counts agreed after
  every operation (EXT4WIN_DEBUG_ACCT).
* Randomized crash fuzzing (`examples/crashfuzz.rs`): a seeded random
  workload (create with preallocation, writes, truncates, renames incl.
  replace, unlinks, mkdirs, occasional syncs) under group commit on a
  CrashDevice, power cut at 40 random points per seed, write cache kept in
  order or randomly reordered/lost. 21 journaled mke2fs feature
  combinations x 6 seeds x 300 ops: 10,080 crash images, every one opens
  (journal replay) and is clean under fsck-lite and the checksum verifier.
  The same on the 23 journaled, clean e2fsprogs test images (3 seeds x
  150 ops x 20 cuts x 2 cache modes each; several hit ENOSPC): all clean.
  Longer soak (30 seeds x 400 ops x 30 cuts x 2 modes) on the tiny-journal,
  1 KiB-block, crc16 and ext3 images: 7,200 crash images, all clean; and
  (20 seeds x 400 ops x 25 cuts x 2) on inline_data, meta_bg, large_dir,
  block-mapped and 128-byte-inode images: 5,000 more, all clean.
* Superblock bookkeeping like the kernel: mount count, s_mtime/s_wtime,
  VALID cleared while mounted, needs_recovery while journaled-mounted,
  free counters recomputed at mount, s_max_mnt_count 0 -> 20
  (ext4_setup_super), and s_kbytes_written (lifetime writes) advanced on
  every superblock write (ext4_commit_super).
* Persistence: after 4 x 3,000 random Windows ops, unmount and a
  read-only remount (fresh process, nothing cached) show a tree identical
  to the NTFS shadow (2,237 entries, all file contents equal).
* **Real e2fsck (1.47.3, built from source, see scripts/e2fsck):** all
  written images checked with `e2fsck -fn`. Clean: the 23 writable mke2fs
  combinations after the library workload (synchronous and group commit),
  the same 23 after the Windows smoke test plus random stress, and 288
  crash images (6 combinations x 48 power cuts; journal replayed by e2fsck
  itself, then checked). On the e2fsprogs corpus, 33 of the 74 originals
  already have e2fsck findings; comparing finding kinds before and after the
  write workload found one bug: **rw open checked for pending orphans
  before replaying the journal**, so orphans that only exist in the
  journal (f_clear_orphan_file) were missed and orphan_present was then
  cleared at unmount, losing them. The check now also runs on the replayed
  state (regression test `orphans_that_only_appear_after_journal_replay_refuse_rw`).
  The only remaining new finding kind is on f_uninit_disable, which ships
  with a stale bg_itable_unused but no gdt_csum/metadata_csum: like the
  kernel we ignore that field there, and e2fsck then also flags the new
  inodes as lying in the "unused" area (it already flags the image itself).
* On ext2/ext3 (block-mapped files) the Windows allocation size is only a
  hint and ignored (fallocate is EOPNOTSUPP there); creating files with an
  allocation size used to fail on such filesystems.
* Performance notes: a cold first read on Windows costs roughly the same
  on the ext4 mount as on NTFS (it is dominated by antivirus scanning of
  newly opened files, measured 24.8 s vs 0.25 s warm for 2,556 files on
  NTFS).

## Phases

| # | Phase | Result |
|---|---|---|
| 1 | **Checksums**: crc32c and crc16; superblock, group descriptor, inode, extent-tail, dir-leaf-tail, htree-tail, bitmap checksums. `verify` API. | Every checksum in the real test images verifies. |
| 2 | **Writable device + transactions**: `BlockDeviceMut`, dirty-block tracking, JBD2 log writer (csum v3), commit, checkpoint, `needs_recovery` flag handling, clean unmount. Replay to disk. | A transaction that rewrites a block survives simulated crashes. |
| 3 | **Allocators**: block and inode bitmaps, group descriptor and superblock counters, `BLOCK_UNINIT`/`INODE_UNINIT`, flex_bg-aware goal allocation. | Allocate/free round trips keep fsck-lite clean. |
| 4 | **File data**: overwrite in place, extend (extent insert, leaf split, depth growth), truncate, unwritten-extent conversion, sparse writes. | Hash-equal writes of large/sparse files; ext4-view agrees. |
| 5 | **Namespace**: create/unlink file, mkdir/rmdir, rename (incl. across dirs), linear and htree directory insert/remove, link counts, `dir_nlink`. | Thousands of create/delete/rename ops keep fsck-lite clean. |
| 6 | **Metadata**: timestamps, Windows read-only attribute to mode, symlink create, ownership for new files. | |
| 7 | **WinFsp glue**: Create, Overwrite, Write, SetFileSize, SetBasicInfo, Rename, SetDelete/CanDelete, Cleanup, Flush; `mount --rw`. | Explorer copy/rename/delete on a mounted image. |
| 8 | **Crash and stress testing**, then real-world validation with e2fsck. | |

## Phase 1 details: checksum formulas (metadata_csum)

`crc32c(seed, data)` below is the kernel's raw CRC32C: no final XOR, with
the caller passing the seed.

* **fs seed** = `s_checksum_seed` when `metadata_csum_seed` is set, else
  `crc32c(~0, s_uuid)`.
* **superblock**: `crc32c(~0, sb[0..0x3FC])`, stored at `0x3FC`.
* **group descriptor**: `crc32c(seed, le32(group))`, then the descriptor
  with `bg_checksum` (0x1E) zeroed, over `desc_size` bytes; the low 16 bits
  are stored. Without metadata_csum but with `gdt_csum`: crc16 over uuid,
  group and descriptor.
* **inode seed** = `crc32c(crc32c(fs_seed, le32(ino)), le32(i_generation))`.
* **inode**: inode seed, then the whole on-disk inode with `i_checksum_lo`
  (0x7C) and `i_checksum_hi` (0x82, if `extra_isize` covers it) zeroed.
* **extent block**: inode seed over `12 + 12*eh_max` bytes; the tail
  follows at that offset.
* **dir leaf block**: inode seed over `bs - 12`; tail entry `{0, 12, 0, 0xDE, csum}`.
* **htree node**: inode seed over `count_offset + count*8`, then the 4
  reserved tail bytes, then 4 zero bytes in place of the checksum; the tail
  sits at `count_offset + limit*8`. `count_offset` is 32 for the root and 8
  for interior nodes.
* **bitmaps**: fs seed over `blocks_per_group/8` or `inodes_per_group/8`;
  lo/hi 16 bits in the group descriptor.
