//! Off-loop character persistence.
//!
//! The game loop only writes the latest row into a small map and wakes the
//! writer. A dedicated thread owns every MariaDB call, so a slow or unavailable
//! database cannot hold the state lock or stall a tick or a join.
//!
//! The map is keyed by account id, so a burst of saves for one account
//! collapses to the newest row. Memory stays bounded by the number of
//! characters, not by how long the database is down.

use crate::database::{CharacterSave, Database};
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use tracing::{info, warn};

#[derive(Default)]
struct Pending {
    saves: HashMap<u64, CharacterSave>,
    closed: bool,
}

struct Queue {
    pending: Mutex<Pending>,
    signal: Condvar,
}

/// Handle for the character writer thread. `save` only updates the pending map
/// and never waits for MariaDB.
pub struct CharacterStore {
    queue: Arc<Queue>,
    worker: Option<JoinHandle<()>>,
}

fn lock_pending(queue: &Queue) -> std::sync::MutexGuard<'_, Pending> {
    queue
        .pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl CharacterStore {
    pub fn start(database: Database) -> Self {
        let queue = Arc::new(Queue {
            pending: Mutex::new(Pending::default()),
            signal: Condvar::new(),
        });
        let worker_queue = queue.clone();
        let worker = thread::Builder::new()
            .name("character-store".into())
            .spawn(move || {
                loop {
                    let batch = {
                        let mut pending = lock_pending(&worker_queue);
                        while pending.saves.is_empty() && !pending.closed {
                            pending = worker_queue
                                .signal
                                .wait(pending)
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                        }
                        if pending.closed && pending.saves.is_empty() {
                            break;
                        }
                        std::mem::take(&mut pending.saves)
                    };
                    for (_, save) in batch {
                        match database.save(&save) {
                            Ok(true) => {}
                            Ok(false) => warn!(
                                "character save for {} (account {}) wrote no row; another row owns the name",
                                save.name, save.account_id
                            ),
                            Err(error) => {
                                warn!("character save failed for {}: {error}", save.name)
                            }
                        }
                    }
                }
                info!("character writer stopped");
            })
            .expect("spawn character writer");
        Self {
            queue,
            worker: Some(worker),
        }
    }

    /// Queue the newest row for this account. Older queued rows are replaced.
    pub fn save(&self, save: CharacterSave) {
        let mut pending = lock_pending(&self.queue);
        pending.saves.insert(save.account_id, save);
        self.queue.signal.notify_one();
    }
}

impl Drop for CharacterStore {
    fn drop(&mut self) {
        {
            let mut pending = lock_pending(&self.queue);
            pending.closed = true;
        }
        self.queue.signal.notify_all();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
