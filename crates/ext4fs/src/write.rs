//! Read-write opens, crash-safe transactions, journal recovery to disk,
//! and clean close.
//!
//! Commit protocol, one transaction at a time (`data=ordered`-style; file
//! data writes, added in later phases, go first):
//!
//! 1. Write the log: descriptor block(s), block copies, commit block. Flush.
//! 2. Journal superblock: `s_start = s_first`, `s_sequence = seq`. Flush.
//!    From here on, a crash is repaired by replaying the transaction.
//! 3. Checkpoint: write every block to its home location. Flush.
//! 4. Journal superblock: `s_start = 0`, `s_sequence = seq + 1`. Flush.
//!
//! A crash before step 2 is durable leaves the journal empty and every home
//! block untouched (old state). After it, replay yields the new state. The
//! journal never holds more than one transaction, so revoke records are
//! never needed.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::device::{BlockDevice, BlockDeviceMut};
use crate::error::{corrupt, Error, Result};
use crate::journal::{JournalInfo, JournalWriter, JBD2_MAGIC};
use crate::superblock::*;
use crate::util::*;
use crate::verify::{self, CsumKind};
use crate::{Ext4, JournalReport, OpenOptions};

const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x10000;
const STATE_VALID: u16 = 0x1;
const STATE_ERROR: u16 = 0x2;

/// Incompatible features whose on-disk rules we follow when writing.
const RW_INCOMPAT_OK: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_META_BG
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_FLEX_BG
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGEDIR
    | INCOMPAT_INLINE_DATA
    | INCOMPAT_ENCRYPT;

/// Read-only-compatible features we keep consistent: sparse_super,
/// large_file, huge_file, gdt_csum, dir_nlink, extra_isize, metadata_csum.
const RW_RO_COMPAT_OK: u32 = 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40 | RO_COMPAT_METADATA_CSUM;

fn now_secs() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Counts bytes written, for the superblock's s_kbytes_written.
struct CountingDevice {
    inner: Arc<dyn BlockDeviceMut>,
    n: Arc<std::sync::atomic::AtomicU64>,
}

impl BlockDevice for CountingDevice {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.inner.read_exact_at(offset, buf)
    }
    fn len(&self) -> u64 {
        self.inner.len()
    }
}

impl BlockDeviceMut for CountingDevice {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        self.inner.write_all_at(offset, buf)?;
        self.n.fetch_add(buf.len() as u64, Ordering::SeqCst);
        Ok(())
    }
    fn flush(&self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Options for `Ext4::open_rw_with`.
#[derive(Debug, Clone, Default)]
pub struct RwOptions {
    /// Allow writing a filesystem without a journal (ext2, or ext4 made
    /// without one). Like Linux, metadata is then written in place: a crash
    /// can leave inconsistencies for e2fsck, and the state's "clean" flag is
    /// cleared while mounted so e2fsck checks it after a crash.
    pub allow_no_journal: bool,
}

/// Changes committed to memory but not yet to disk (group commit).
#[derive(Default)]
pub struct GroupState {
    pub(crate) meta: BTreeMap<u64, Arc<[u8]>>,
    pub(crate) data: BTreeMap<u64, Arc<[u8]>>,
    /// Frees are applied only when the group is written, so no block freed
    /// in a not-yet-durable group can be reused (jbd2's rule).
    pub(crate) frees: Vec<(u64, u64)>,
    pub(crate) since: Option<std::time::Instant>,
}

impl GroupState {
    fn is_empty(&self) -> bool {
        self.meta.is_empty() && self.data.is_empty() && self.frees.is_empty()
    }
}

/// A set of block changes that become durable together or not at all.
pub struct Transaction<'a> {
    pub(crate) fs: &'a Ext4,
    /// Metadata blocks: journaled.
    blocks: BTreeMap<u64, Vec<u8>>,
    /// File data blocks: written in place before the metadata commit
    /// (`data=ordered`), never journaled.
    data: BTreeMap<u64, Vec<u8>>,
    /// Block runs freed by this transaction. They are released only at
    /// commit, so nothing allocated in the same transaction can reuse a
    /// block the still-committed metadata points to (as jbd2 does).
    pub(crate) pending_frees: Vec<(u64, u64)>,
    /// Transactions are serialized so allocators never race.
    _lock: Option<std::sync::MutexGuard<'a, ()>>,
}

impl<'a> Transaction<'a> {
    /// Current contents of a block as this transaction sees them.
    pub fn block(&mut self, n: u64) -> Result<&[u8]> {
        Ok(self.block_mut(n)?)
    }

    /// The blocks this transaction holds copies of.
    pub(crate) fn held_blocks(&self) -> std::collections::BTreeSet<u64> {
        self.blocks.keys().copied().collect()
    }

    /// A block to modify. The first access copies it from disk.
    pub fn block_mut(&mut self, n: u64) -> Result<&mut [u8]> {
        if !self.blocks.contains_key(&n) {
            self.fs.check_txn_block(n)?;
            let b = self.fs.block(n)?;
            self.blocks.insert(n, b.to_vec());
        }
        Ok(self.blocks.get_mut(&n).unwrap())
    }

    /// Modify an on-disk inode; its checksum is restamped afterwards.
    pub fn update_inode(&mut self, ino: u32, f: impl FnOnce(&mut [u8])) -> Result<()> {
        let (blk, off) = self.fs.inode_location(ino)?;
        let isz = usize::from(self.fs.sb.inode_size);
        let seed = self.fs.csum_seed();
        let b = self.block_mut(blk)?;
        let raw = &mut b[off..off + isz];
        f(raw);
        if let Some(seed) = seed {
            verify::stamp_inode(seed, ino, raw);
        }
        Ok(())
    }

    /// Restamp the checksum tail of directory leaf block `blk` owned by
    /// directory inode `dir_ino` (call after editing entries).
    pub fn restamp_dir_leaf(&mut self, dir_ino: u32, blk: u64) -> Result<()> {
        let Some(seed) = self.fs.csum_seed() else { return Ok(()) };
        let gen = le32(&self.fs.read_inode(dir_ino)?.raw, 0x64);
        let iseed = verify::inode_seed(seed, dir_ino, gen);
        let b = self.block_mut(blk)?;
        if !verify::dir_leaf_has_tail(b) {
            return corrupt(format!("directory block {blk} has no checksum tail"));
        }
        verify::stamp_dir_leaf(iseed, b);
        Ok(())
    }

    /// Stage a file data block (whole block) for ordered write-back.
    pub(crate) fn put_data(&mut self, n: u64, content: Vec<u8>) -> Result<()> {
        if self.blocks.contains_key(&n) {
            return corrupt(format!("block {n} used as both metadata and data in one transaction"));
        }
        self.fs.check_txn_block(n)?;
        debug_assert_eq!(content.len() as u64, self.fs.block_size);
        self.data.insert(n, content);
        Ok(())
    }

    /// Current contents of a file data block, as this transaction sees it.
    pub(crate) fn data_block(&self, n: u64) -> Result<Vec<u8>> {
        if let Some(d) = self.data.get(&n) {
            return Ok(d.clone());
        }
        let mut b = vec![0u8; self.fs.block_size as usize];
        self.fs.read_bytes(n * self.fs.block_size, &mut b)?;
        Ok(b)
    }

    /// Metadata blocks changed so far.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.data.is_empty() && self.pending_frees.is_empty()
    }
}

impl Ext4 {
    /// Open read-write. Refuses filesystems we cannot keep consistent, and
    /// replays a dirty journal to disk first, like Linux does on mount.
    pub fn open_rw(dev: Arc<dyn BlockDeviceMut>) -> Result<Ext4> {
        Self::open_rw_with(dev, &RwOptions::default())
    }

    pub fn open_rw_with(dev: Arc<dyn BlockDeviceMut>, opts: &RwOptions) -> Result<Ext4> {
        let rdev: Arc<dyn BlockDevice> = dev.clone();
        let mut fs = Ext4::open_with(rdev, &OpenOptions { replay_journal: false, ..Default::default() })?;
        fs.journal = JournalReport::default();
        let journaled = fs.sb.has_compat(COMPAT_HAS_JOURNAL) && fs.sb.journal_inum != 0;
        if !journaled && !opts.allow_no_journal {
            return Err(Error::Unsupported(
                "cannot open read-write: filesystem has no (internal) journal, so writes would not be crash-safe".into(),
            ));
        }
        if !journaled && fs.sb.has_incompat(INCOMPAT_RECOVER) {
            return Err(Error::Unsupported("needs_recovery set without a journal; run e2fsck".into()));
        }
        fs.check_writable()?;
        fs.wdev = Some(Arc::new(CountingDevice { inner: dev, n: fs.written.clone() }));
        if !journaled {
            fs.unjournaled = true;
            return fs.finish_rw_open(false);
        }

        let mut info = JournalInfo::load(&fs)?.ok_or_else(|| Error::Corrupt("journal superblock missing".into()))?;
        let mut next_seq = info.sequence;
        if info.start != 0 {
            next_seq = fs.recover_to_disk()?;
            info = JournalInfo::load(&fs)?.ok_or_else(|| Error::Corrupt("journal superblock missing".into()))?;
            // The replayed state is what counts: it may add orphans (orphan
            // file entries or s_last_orphan) that Linux would process at
            // mount and we cannot, so check again. The replay itself stays
            // on disk, as after a Linux mount; the filesystem is consistent.
            fs.check_writable()?;
        }
        if info.start != 0 {
            return corrupt("journal still not empty after recovery");
        }
        *fs.jw.lock().unwrap() = Some(JournalWriter::new(info, next_seq)?);
        fs.finish_rw_open(true)
    }

    /// Counters and "in use" flags, as ext4_setup_super() does.
    fn finish_rw_open(mut self, journaled: bool) -> Result<Ext4> {
        let fs = &mut self;
        // Like the kernel at mount: superblock free counters are only kept
        // lazily, so recompute them from the group descriptors.
        let (mut free_blocks, mut free_inodes) = (0u64, 0u64);
        for g in 0..fs.sb.group_count() {
            let d = fs.group_desc(g)?;
            free_blocks += u64::from(d.free_blocks);
            free_inodes += u64::from(d.free_inodes);
        }
        let is64 = fs.sb.has_incompat(INCOMPAT_64BIT);

        // Mark the filesystem in use, exactly like ext4_setup_super().
        fs.mount_state = fs.sb.state;
        let sb = fs.write_superblock(|raw| {
            raw[0x0C..0x10].copy_from_slice(&(free_blocks as u32).to_le_bytes());
            if is64 {
                raw[0x158..0x15C].copy_from_slice(&((free_blocks >> 32) as u32).to_le_bytes());
            }
            raw[0x10..0x14].copy_from_slice(&(free_inodes as u32).to_le_bytes());
            let state = le16(raw, 0x3A) & !STATE_VALID;
            raw[0x3A..0x3C].copy_from_slice(&state.to_le_bytes());
            // ext4_setup_super: a zero (signed) maximum mount count becomes
            // EXT4_DFL_MAX_MNT_COUNT; mke2fs normally stores -1 (disabled).
            if le16(raw, 0x36) as i16 == 0 {
                raw[0x36..0x38].copy_from_slice(&20u16.to_le_bytes());
            }
            let mnt = le16(raw, 0x34).wrapping_add(1);
            raw[0x34..0x36].copy_from_slice(&mnt.to_le_bytes());
            raw[0x2C..0x30].copy_from_slice(&now_secs().to_le_bytes());
            if journaled {
                let inc = le32(raw, 0x60) | INCOMPAT_RECOVER;
                raw[0x60..0x64].copy_from_slice(&inc.to_le_bytes());
            }
        })?;
        fs.sb = sb;
        Ok(self)
    }

    pub fn is_writable(&self) -> bool {
        self.wdev.is_some() && !self.closed.load(Ordering::SeqCst)
    }

    fn check_writable(&self) -> Result<()> {
        let sb = &self.sb;
        let no = |m: String| Err(Error::Unsupported(format!("cannot open read-write: {m}")));
        if sb.state & STATE_ERROR != 0 {
            return no("filesystem is marked as having errors; run e2fsck first".into());
        }
        let bad = sb.feature_incompat & !RW_INCOMPAT_OK;
        if bad != 0 {
            return no(format!("incompatible features {bad:#x} are not supported for writing"));
        }
        // orphan_present is fine when there is in fact nothing to clean up.
        let mut ro = sb.feature_ro_compat;
        if ro & RO_COMPAT_ORPHAN_PRESENT != 0 && self.orphan_file_is_empty()? {
            ro &= !RO_COMPAT_ORPHAN_PRESENT;
        }
        let bad = ro & !RW_RO_COMPAT_OK;
        if bad != 0 {
            let hint = if bad & RO_COMPAT_ORPHAN_PRESENT != 0 {
                " (the orphan file has pending deletions; mount once on Linux or run e2fsck)"
            } else {
                " (e.g. bigalloc, quota, verity)"
            };
            return no(format!("ro_compat features {bad:#x} are not supported for writing{hint}"));
        }
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        if le32(&raw, 0xE8) != 0 {
            return no("the orphan inode list has pending deletions; mount once on Linux or run e2fsck".into());
        }
        Ok(())
    }

    /// True when the orphan file (orphan_file feature) holds no entries.
    fn orphan_file_is_empty(&self) -> Result<bool> {
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        let ino = le32(&raw, 0x280);
        if ino == 0 {
            return Ok(true);
        }
        let inode = self.read_inode(ino)?;
        if inode.size > 64 << 20 {
            return corrupt("orphan file is implausibly large");
        }
        let data = self.read_all(&inode)?;
        let bs = self.block_size as usize;
        // Each block: le32 inode numbers, then an 8-byte tail (magic, csum).
        Ok(data.chunks(bs).all(|b| b.len() < 8 || b[..b.len() - 8].iter().all(|&x| x == 0)))
    }

    /// The metadata_csum seed, when the filesystem uses metadata_csum.
    pub fn csum_seed(&self) -> Option<u32> {
        match self.csum().ok()?.0 {
            CsumKind::Metadata(s) => Some(s),
            _ => None,
        }
    }

    /// Block number and byte offset of an inode in its inode table.
    pub fn inode_location(&self, ino: u32) -> Result<(u64, usize)> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(Error::InvalidInode(ino));
        }
        let ipg = self.sb.inodes_per_group;
        let table = *self.inode_tables.get(((ino - 1) / ipg) as usize).ok_or(Error::InvalidInode(ino))?;
        let byte = table * self.block_size + u64::from((ino - 1) % ipg) * u64::from(self.sb.inode_size);
        Ok((byte / self.block_size, (byte % self.block_size) as usize))
    }

    fn wdev(&self) -> Result<&Arc<dyn BlockDeviceMut>> {
        match &self.wdev {
            Some(w) if !self.closed.load(Ordering::SeqCst) => Ok(w),
            _ => Err(Error::Unsupported("filesystem is not open read-write".into())),
        }
    }

    /// Blocks a transaction may not touch: the journal's own log.
    fn check_txn_block(&self, n: u64) -> Result<()> {
        if n >= self.sb.blocks_count {
            return corrupt(format!("block {n} beyond end of filesystem"));
        }
        if let Some(jw) = self.jw.lock().unwrap().as_ref() {
            if jw.info.exts.iter().any(|e| n >= e.physical && n < e.physical + e.len) {
                return Err(Error::Unsupported(format!("block {n} belongs to the journal")));
            }
        }
        Ok(())
    }

    pub fn begin(&self) -> Result<Transaction<'_>> {
        self.wdev()?;
        if self.failed.load(Ordering::SeqCst) || (!self.unjournaled && self.jw.lock().unwrap().is_none()) {
            return Err(Error::Unsupported("an earlier write failed; filesystem left for recovery".into()));
        }
        let lock = self.txn_lock.lock().unwrap_or_else(|e| e.into_inner());
        // Write a nearly full group now, before anything reads it into a
        // new transaction (see `commit`).
        if self.group_cfg.lock().unwrap().is_some() {
            let size = {
                let g = self.group.lock().unwrap();
                g.meta.len() + 3 * g.frees.len() + 8
            };
            if size > self.transaction_capacity() / 4 {
                self.sync_locked()?;
            }
        }
        Ok(Transaction { fs: self, blocks: BTreeMap::new(), data: BTreeMap::new(), pending_frees: Vec::new(), _lock: Some(lock) })
    }

    /// Largest number of blocks one transaction may change.
    pub fn transaction_capacity(&self) -> usize {
        if self.unjournaled {
            return usize::MAX / 8;
        }
        self.jw.lock().unwrap().as_ref().map_or(0, |j| j.capacity())
    }

    /// Batch commits like the kernel's journal commit interval: committed
    /// changes are visible immediately but become durable together at most
    /// `interval` later (or on `sync`, a full group, or close). After a
    /// crash the filesystem is consistent and reflects a prefix of the
    /// commits. `None` (the default) makes every commit durable at once.
    pub fn set_group_commit(&self, interval: Option<std::time::Duration>) -> Result<()> {
        if interval.is_none() {
            self.sync()?;
        }
        *self.group_cfg.lock().unwrap() = interval;
        Ok(())
    }

    /// Commit a transaction: durable now, or batched (see `set_group_commit`).
    pub fn commit(&self, txn: Transaction<'_>) -> Result<()> {
        let interval = *self.group_cfg.lock().unwrap();
        let Some(interval) = interval else {
            return self.commit_now(txn);
        };
        // The transaction lock stays held until the changes are in the
        // group (and the cache): a transaction that began in between would
        // read the old bitmaps/descriptors and overwrite these changes.
        let mut txn = txn;
        // Keep each group well inside the journal: frees touch bitmaps,
        // descriptors and the superblock, so leave generous room.
        let cap = self.transaction_capacity();
        let incoming = txn.blocks.len() + 3 * txn.pending_frees.len() + 8;
        let current = {
            let g = self.group.lock().unwrap();
            g.meta.len() + 3 * g.frees.len() + 8
        };
        if current + incoming > cap / 2 {
            // Writing the group applies its deferred frees to the bitmaps,
            // descriptors and superblock, but this transaction holds copies
            // of some of those blocks made without them: writing it
            // afterwards would undo the frees. Rebase those copies.
            let frees = self.group.lock().unwrap().frees.clone();
            self.sync_locked()?;
            txn.rebase_frees(&frees)?;
            if incoming > cap / 2 {
                // Too big to batch: write it on its own, synchronously.
                return self.commit_now(txn);
            }
        }
        let meta = std::mem::take(&mut txn.blocks);
        let data = std::mem::take(&mut txn.data);
        let frees = std::mem::take(&mut txn.pending_frees);
        {
            let mut g = self.group.lock().unwrap();
            let mut cache = self.cache.lock().unwrap();
            for (b, d) in meta {
                let a: Arc<[u8]> = d.into();
                cache.update(b, Some(a.clone()));
                g.meta.insert(b, a);
            }
            for (b, d) in data {
                cache.update(b, None);
                g.data.insert(b, d.into());
            }
            g.frees.extend(frees);
            g.since.get_or_insert_with(std::time::Instant::now);
            self.pending_any.store(true, Ordering::SeqCst);
        }
        drop(txn); // release the transaction lock
        let due = self.group.lock().unwrap().since.is_some_and(|t| t.elapsed() >= interval);
        if due {
            self.sync()?;
        }
        Ok(())
    }

    /// Write the current group if its interval has passed.
    pub fn sync_if_due(&self) -> Result<()> {
        let Some(interval) = *self.group_cfg.lock().unwrap() else { return Ok(()) };
        let due = self.group.lock().unwrap().since.is_some_and(|t| t.elapsed() >= interval);
        if due {
            self.sync()?;
        }
        Ok(())
    }

    /// Make every committed change durable now (fsync/FlushFileBuffers).
    pub fn sync(&self) -> Result<()> {
        if self.wdev.is_none() {
            return Ok(());
        }
        let _guard = self.txn_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_locked()
    }

    /// `sync` with the transaction lock already held by the caller.
    fn sync_locked(&self) -> Result<()> {
        {
            // Move group -> flushing atomically w.r.t. readers (same lock
            // order as patch_pending), keeping it visible while written.
            let mut f = self.flushing.lock().unwrap();
            let mut g = self.group.lock().unwrap();
            if g.is_empty() {
                return Ok(());
            }
            *f = std::mem::take(&mut *g);
        }
        let (meta, data, frees) = {
            let f = self.flushing.lock().unwrap();
            (f.meta.clone(), f.data.clone(), f.frees.clone())
        };
        let mut t = Transaction {
            fs: self,
            blocks: meta.into_iter().map(|(b, d)| (b, d.to_vec())).collect(),
            data: BTreeMap::new(),
            pending_frees: frees.clone(),
            _lock: None,
        };
        // Data of blocks freed in this same group need not be written.
        let freed = |b: u64| frees.iter().any(|&(s, l)| b >= s && b < s + l);
        for (b, d) in data {
            if !freed(b) {
                t.data.insert(b, d.to_vec());
            }
        }
        let r = self.commit_now(t);
        {
            // Readers patch under the flushing lock and then check the cache
            // generation: bump it before they can see the group gone.
            let mut f = self.flushing.lock().unwrap();
            *f = GroupState::default();
            self.cache.lock().unwrap().gen += 1;
        }
        if self.group.lock().unwrap().is_empty() {
            self.pending_any.store(false, Ordering::SeqCst);
        }
        r
    }

    /// Make a transaction durable (see the module docs for the protocol).
    fn commit_now(&self, txn: Transaction<'_>) -> Result<()> {
        let mut txn = txn;
        // Deferred frees become bitmap/counter changes inside this commit.
        txn.apply_pending_frees()?;
        if self.unjournaled {
            return self.commit_unjournaled(txn);
        }
        let dev = self.wdev()?.clone();
        let mut guard = self.jw.lock().unwrap();
        let Some(jw) = guard.as_mut() else {
            return Err(Error::Unsupported("an earlier write failed; filesystem left for recovery".into()));
        };
        let bs = self.block_size;
        // Ordered data: file contents reach the disk before the metadata
        // that makes them reachable is committed.
        if !txn.data.is_empty() {
            let r: Result<()> = (|| {
                for (&blk, d) in &txn.data {
                    dev.write_all_at(blk * bs, d)?;
                }
                dev.flush()?;
                Ok(())
            })();
            let mut cache = self.cache.lock().unwrap();
            for &blk in txn.data.keys() {
                cache.update(blk, None);
            }
            drop(cache);
            if let Err(e) = r {
                *guard = None;
                return Err(e);
            }
        }
        if txn.blocks.is_empty() {
            return Ok(());
        }
        let list: Vec<(u64, &[u8])> = txn.blocks.iter().map(|(&b, d)| (b, d.as_slice())).collect();
        let seq = jw.next_seq;
        let log = jw.build(seq, &list)?; // fails cleanly if too big: nothing written yet
        let jsb = jw.superblock_phys() * bs;
        let first = jw.info.first;

        let result: Result<()> = (|| {
            for (p, data) in &log {
                dev.write_all_at(p * bs, data)?;
            }
            dev.flush()?;
            dev.write_all_at(jsb, &jw.superblock(seq, first))?;
            dev.flush()?;
            for &(blk, data) in &list {
                dev.write_all_at(blk * bs, data)?;
            }
            dev.flush()?;
            dev.write_all_at(jsb, &jw.superblock(seq.wrapping_add(1), 0))?;
            dev.flush()?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                jw.next_seq = seq.wrapping_add(1);
                let mut cache = self.cache.lock().unwrap();
                for (&blk, data) in &txn.blocks {
                    cache.update(blk, Some(data.clone().into()));
                }
                Ok(())
            }
            Err(e) => {
                // State on disk is "old" or "new after replay"; stop writing
                // and leave the needs_recovery flag set for the next mount.
                *guard = None;
                self.cache.lock().unwrap().clear();
                Err(e)
            }
        }
    }

    /// ext2-style commit: data, then metadata in place, with barriers. Not
    /// atomic: a crash in between needs e2fsck (the state flag says so).
    fn commit_unjournaled(&self, txn: Transaction<'_>) -> Result<()> {
        let dev = self.wdev()?.clone();
        let bs = self.block_size;
        let r: Result<()> = (|| {
            for (&b, d) in &txn.data {
                dev.write_all_at(b * bs, d)?;
            }
            dev.flush()?;
            for (&b, d) in &txn.blocks {
                dev.write_all_at(b * bs, d)?;
            }
            dev.flush()?;
            Ok(())
        })();
        let mut cache = self.cache.lock().unwrap();
        for &b in txn.data.keys() {
            cache.update(b, None);
        }
        match r {
            Ok(()) => {
                for (&b, d) in &txn.blocks {
                    cache.update(b, Some(d.clone().into()));
                }
                Ok(())
            }
            Err(e) => {
                cache.clear();
                self.failed.store(true, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    /// Replay a dirty journal onto the disk. Returns the next sequence number.
    fn recover_to_disk(&mut self) -> Result<u32> {
        let dev = self.wdev()?.clone();
        let r = crate::journal::replay(self)?;
        let bs = self.block_size;
        let mut buf = vec![0u8; bs as usize];
        let mut blocks: Vec<_> = r.overlay.iter().collect();
        blocks.sort_by_key(|(b, _)| **b);
        for (&blk, remap) in blocks {
            self.dev.read_exact_at(remap.phys * bs, &mut buf)?;
            if remap.escaped {
                buf[..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
            }
            dev.write_all_at(blk * bs, &buf)?;
        }
        dev.flush()?;
        let info = JournalInfo::load(self)?.ok_or_else(|| Error::Corrupt("journal superblock missing".into()))?;
        let jw = JournalWriter { info, next_seq: r.next_seq };
        dev.write_all_at(jw.superblock_phys() * bs, &jw.superblock(r.next_seq, 0))?;
        dev.flush()?;

        self.cache.lock().unwrap().clear();
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        self.sb = Superblock::parse(&raw)?;
        self.block_size = self.sb.block_size();
        self.load_group_descriptors()?;
        self.journal = JournalReport {
            needed_recovery: true,
            transactions: r.transactions,
            blocks: r.overlay.len(),
            warnings: r.warnings,
        };
        Ok(r.next_seq)
    }

    /// Rewrite the primary superblock directly (not journaled): used only
    /// for the mount/unmount flags, as Linux does.
    fn write_superblock(&self, f: impl FnOnce(&mut [u8])) -> Result<Superblock> {
        let dev = self.wdev()?;
        let mut raw = [0u8; 1024];
        self.read_bytes(SUPERBLOCK_OFFSET, &mut raw)?;
        f(&mut raw);
        // s_kbytes_written: lifetime KiB written, kept up to date on every
        // superblock write like ext4_commit_super (remainder carried).
        // This superblock write itself is the 1024 added here.
        let bytes = self.written.swap(0, Ordering::SeqCst) + 1024;
        let kib = bytes / 1024;
        self.written.fetch_add(bytes % 1024, Ordering::SeqCst);
        let old = u64::from_le_bytes(raw[0x178..0x180].try_into().unwrap());
        raw[0x178..0x180].copy_from_slice(&old.saturating_add(kib).to_le_bytes());
        raw[0x30..0x34].copy_from_slice(&now_secs().to_le_bytes()); // s_wtime
        if self.sb.has_ro_compat(RO_COMPAT_METADATA_CSUM) {
            verify::stamp_superblock(&mut raw);
        }
        dev.write_all_at(SUPERBLOCK_OFFSET, &raw)?;
        self.written.fetch_sub(1024, Ordering::SeqCst); // already counted above
        dev.flush()?;
        self.cache.lock().unwrap().update(SUPERBLOCK_OFFSET / self.block_size, None);
        Superblock::parse(&raw)
    }

    /// Clean unmount: clear needs_recovery and restore the mount-time state.
    /// Safe to call more than once; also run on drop.
    pub fn close(&self) -> Result<()> {
        if self.wdev.is_none() || self.closed.load(Ordering::SeqCst) {
            return Ok(());
        }
        if self.unjournaled || self.jw.lock().unwrap().is_some() {
            self.sync()?;
        }
        if self.failed.load(Ordering::SeqCst) || (!self.unjournaled && self.jw.lock().unwrap().is_none()) {
            self.closed.store(true, Ordering::SeqCst);
            return Err(Error::Unsupported(
                "a write failed earlier; the filesystem was left marked for recovery".into(),
            ));
        }
        let state = self.mount_state;
        // We never add orphans, so a (verified empty) orphan file stays
        // empty: clear orphan_present like Linux does on unmount.
        let clear_orphan = self.sb.feature_ro_compat & RO_COMPAT_ORPHAN_PRESENT != 0 && self.orphan_file_is_empty()?;
        self.write_superblock(|raw| {
            raw[0x3A..0x3C].copy_from_slice(&state.to_le_bytes());
            let inc = le32(raw, 0x60) & !INCOMPAT_RECOVER;
            raw[0x60..0x64].copy_from_slice(&inc.to_le_bytes());
            if clear_orphan {
                let ro = le32(raw, 0x64) & !RO_COMPAT_ORPHAN_PRESENT;
                raw[0x64..0x68].copy_from_slice(&ro.to_le_bytes());
            }
        })?;
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

impl Drop for Ext4 {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
