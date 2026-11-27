//! A small FIFO-with-second-chance block cache for metadata.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

pub struct BlockCache {
    map: HashMap<u64, (Arc<[u8]>, bool)>,
    order: VecDeque<u64>,
    cap: usize,
    /// Bumped by every `update`/`clear`, i.e. after every write to the
    /// device and every change of pending (group-commit) state.
    pub gen: u64,
}

impl BlockCache {
    pub fn new(cap: usize) -> Self {
        BlockCache { map: HashMap::new(), order: VecDeque::new(), cap: cap.max(16), gen: 0 }
    }

    pub fn get(&mut self, n: u64) -> Option<Arc<[u8]>> {
        let e = self.map.get_mut(&n)?;
        e.1 = true;
        Some(e.0.clone())
    }

    pub fn insert(&mut self, n: u64, b: Arc<[u8]>) {
        if self.map.contains_key(&n) {
            return;
        }
        while self.map.len() >= self.cap {
            let Some(victim) = self.order.pop_front() else { break };
            match self.map.get_mut(&victim) {
                Some(e) if e.1 => {
                    e.1 = false;
                    self.order.push_back(victim);
                }
                _ => {
                    self.map.remove(&victim);
                }
            }
        }
        self.map.insert(n, (b, false));
        self.order.push_back(n);
    }

    /// Replace (or drop) a cached block after it was rewritten.
    pub fn update(&mut self, n: u64, b: Option<Arc<[u8]>>) {
        self.gen += 1;
        match b {
            Some(b) => {
                if let Some(e) = self.map.get_mut(&n) {
                    e.0 = b;
                } else {
                    self.insert(n, b);
                }
            }
            None => {
                self.map.remove(&n);
            }
        }
    }

    pub fn clear(&mut self) {
        self.gen += 1;
        self.map.clear();
        self.order.clear();
    }
}
