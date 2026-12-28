use super::{CapturedFrame, now_epoch_ms};
use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

pub(super) const QUEUE_CAPACITY: usize = 4096;
/// Payloads that wait for the disk. More than that is dropped, so a slow disk cannot fill the
/// memory.
pub(super) const QUEUE_BYTES: usize = 32 * 1024 * 1024;
/// Queued writes committed in one transaction.
pub(super) const BATCH: usize = 256;
const WARN_INTERVAL: Duration = Duration::from_secs(30);
const SCHEMA: i64 = 2;

pub(super) enum Op {
    Insert {
        id: u64,
        summary: String,
        detail: String,
    },
    Summary {
        id: u64,
        summary: String,
    },
    Frame(Box<CapturedFrame>, Vec<u8>),
    /// Sees everything that was queued before.
    Read(Box<dyn FnOnce(&Connection) + Send>),
    /// Lets the writer notice a clear or an eviction.
    Wake,
}

impl Op {
    fn bytes(&self) -> usize {
        match self {
            Self::Insert {
                summary, detail, ..
            } => summary.len() + detail.len(),
            Self::Summary { summary, .. } => summary.len(),
            Self::Frame(_, payload) => payload.len(),
            Self::Read(_) | Self::Wake => 0,
        }
    }

    fn id(&self) -> Option<u64> {
        match self {
            Self::Insert { id, .. } | Self::Summary { id, .. } => Some(*id),
            Self::Frame(frame, _) => Some(frame.exchange_id),
            Self::Read(_) | Self::Wake => None,
        }
    }
}

struct Queued {
    /// Older generations were cleared.
    generation: u64,
    op: Op,
}

#[derive(Default)]
struct Shared {
    /// Raised by a clear. The writer looks at it before each write, so a clear is not lost when the
    /// queue is full. The same goes for `oldest`.
    generation: AtomicU64,
    /// Records with a lower ID were evicted.
    oldest: AtomicU64,
    bytes: AtomicUsize,
    dropped: AtomicU64,
    failed: AtomicU64,
    last_drop_warn_ms: AtomicU64,
}

/// Records whose content did not reach the database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CapturePersistStats {
    /// Writes dropped because the disk was too slow.
    pub dropped_writes: u64,
    /// SQLite statements that failed.
    pub failed_writes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Place {
    Memory,
    /// Deleted when it is no longer used.
    Temporary(PathBuf),
    File(PathBuf),
}

/// Has the content of the records.
pub(super) struct Database {
    writer: mpsc::SyncSender<Queued>,
    shared: Arc<Shared>,
    pub(super) place: Place,
}

/// The summaries of the newest records, oldest first, each with its number of frames.
pub(super) type Stored = Vec<(String, u64)>;

impl Database {
    pub(super) fn open(place: Place, max_entries: usize) -> Result<(Self, Stored)> {
        let conn = match &place {
            Place::Memory => {
                let conn = Connection::open_in_memory()?;
                create(&conn)?;
                conn
            }
            Place::Temporary(path) => {
                remove(path);
                open_file(path)?
            }
            Place::File(path) => open_file(path)?,
        };
        let stored = load(&conn, max_entries)?;
        let shared = Arc::<Shared>::default();
        let (writer, queue) = mpsc::sync_channel(QUEUE_CAPACITY);
        let (writer_shared, writer_place) = (shared.clone(), place.clone());
        std::thread::Builder::new()
            .name("calibox-capture-db".into())
            .spawn(move || {
                run(conn, queue, writer_shared);
                if let Place::Temporary(path) = writer_place {
                    remove(&path);
                }
            })
            .context("cannot start the capture writer")?;
        Ok((
            Self {
                writer,
                shared,
                place,
            },
            stored,
        ))
    }

    pub(super) fn generation(&self) -> u64 {
        self.shared.generation.load(Ordering::Acquire)
    }

    pub(super) fn clear(&self) {
        self.shared.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn evict_before(&self, id: u64) {
        self.shared.oldest.fetch_max(id, Ordering::AcqRel);
    }

    pub(super) fn wake(&self) {
        self.write(self.generation(), Op::Wake);
    }

    pub(super) fn stats(&self) -> CapturePersistStats {
        CapturePersistStats {
            dropped_writes: self.shared.dropped.load(Ordering::Relaxed),
            failed_writes: self.shared.failed.load(Ordering::Relaxed),
        }
    }

    /// Never blocks.
    pub(super) fn write(&self, generation: u64, op: Op) {
        let bytes = op.bytes();
        let queued = self.shared.bytes.fetch_add(bytes, Ordering::AcqRel);
        if queued.saturating_add(bytes) <= QUEUE_BYTES
            && self.writer.try_send(Queued { generation, op }).is_ok()
        {
            return;
        }
        self.shared.bytes.fetch_sub(bytes, Ordering::AcqRel);
        if bytes == 0 {
            return;
        }
        let dropped = self.shared.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        let now = now_epoch_ms().max(0) as u64;
        let last = self.shared.last_drop_warn_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= WARN_INTERVAL.as_millis() as u64
            && self
                .shared
                .last_drop_warn_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                dropped,
                "the disk is too slow for the capture; some content is missing"
            );
        }
    }

    /// Waits until everything queued before is written.
    pub(super) fn read<T: Send + 'static>(
        &self,
        query: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Option<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        let op = Op::Read(Box::new(move |conn| {
            let _ = tx.send(query(conn));
        }));
        let generation = self.generation();
        self.writer.send(Queued { generation, op }).ok()?;
        rx.recv().ok()?.ok()
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn remove(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(with_suffix(path, suffix));
    }
}

fn open_file(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    calibox_transport::protect_database(path);
    let open = || -> rusqlite::Result<Connection> {
        let conn = Connection::open(path)?;
        create(&conn)?;
        calibox_transport::protect_database(path);
        Ok(conn)
    };
    open().with_context(|| format!("cannot open {}", path.display()))
}

fn create(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version != SCHEMA {
        conn.execute_batch(
            "DROP TABLE IF EXISTS capture_frames;
             DROP TABLE IF EXISTS capture_exchanges;
             PRAGMA auto_vacuum = INCREMENTAL;
             VACUUM;",
        )?;
    }
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA journal_size_limit = 4194304;
         CREATE TABLE IF NOT EXISTS capture_exchanges (
             id INTEGER PRIMARY KEY,
             summary TEXT NOT NULL,
             detail TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS capture_frames (
             exchange_id INTEGER NOT NULL,
             seq INTEGER NOT NULL,
             frame TEXT NOT NULL,
             payload BLOB NOT NULL,
             PRIMARY KEY (exchange_id, seq)
         );
         PRAGMA user_version = {SCHEMA};"
    ))
}

fn load(conn: &Connection, max_entries: usize) -> Result<Stored> {
    let mut query = conn.prepare(
        "SELECT summary, (SELECT COUNT(*) FROM capture_frames WHERE exchange_id = id)
         FROM capture_exchanges ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = query.query_map([max_entries as i64], |row| {
        Ok((row.get(0)?, row.get::<_, i64>(1)?.max(0) as u64))
    })?;
    let mut stored = rows.collect::<rusqlite::Result<Stored>>()?;
    stored.reverse();
    Ok(stored)
}

/// Counts failed statements and reports them at a bounded rate.
struct Failures {
    shared: Arc<Shared>,
    last_warn: Option<Instant>,
}

impl Failures {
    fn check<T>(&mut self, result: rusqlite::Result<T>) -> bool {
        let Err(error) = result else {
            return true;
        };
        let failed = self.shared.failed.fetch_add(1, Ordering::Relaxed) + 1;
        if self
            .last_warn
            .is_none_or(|at| at.elapsed() >= WARN_INTERVAL)
        {
            self.last_warn = Some(Instant::now());
            tracing::warn!(%error, failed, "cannot save captured traffic");
        }
        false
    }
}

fn run(conn: Connection, queue: mpsc::Receiver<Queued>, shared: Arc<Shared>) {
    let mut failures = Failures {
        shared: shared.clone(),
        last_warn: None,
    };
    let (mut generation, mut oldest) = (0, 0);
    while let Ok(first) = queue.recv() {
        let open = failures.check(conn.execute_batch("BEGIN"));
        let before = (generation, oldest);
        let mut shrink = false;
        let mut next = Some(first);
        let mut handled = 0;
        while let Some(queued) = next {
            shared.bytes.fetch_sub(queued.op.bytes(), Ordering::AcqRel);
            let current = shared.generation.load(Ordering::Acquire);
            if current != generation
                && failures.check(conn.execute("DELETE FROM capture_frames", []))
                && failures.check(conn.execute("DELETE FROM capture_exchanges", []))
            {
                generation = current;
                shrink = true;
            }
            let evicted = shared.oldest.load(Ordering::Acquire);
            if evicted > oldest {
                let frames = "DELETE FROM capture_frames WHERE exchange_id < ?1";
                let exchanges = "DELETE FROM capture_exchanges WHERE id < ?1";
                if failures.check(conn.execute(frames, [evicted as i64]))
                    && failures.check(conn.execute(exchanges, [evicted as i64]))
                {
                    oldest = evicted;
                }
            }
            let stale =
                queued.generation != current || queued.op.id().is_some_and(|id| id < evicted);
            match queued.op {
                Op::Read(query) => query(&conn),
                _ if stale => {}
                op => apply(&conn, op, &mut failures),
            }
            handled += 1;
            next = (handled < BATCH).then(|| queue.try_recv().ok()).flatten();
        }
        if open && !failures.check(conn.execute_batch("COMMIT")) {
            let _ = conn.execute_batch("ROLLBACK");
            // What was deleted there has to be deleted again.
            (generation, oldest) = before;
        } else if shrink {
            failures.check(conn.execute_batch("PRAGMA incremental_vacuum;"));
        }
    }
}

fn apply(conn: &Connection, op: Op, failures: &mut Failures) {
    let result = match op {
        Op::Insert {
            id,
            summary,
            detail,
        } => conn
            .prepare_cached(
                "INSERT INTO capture_exchanges (id, summary, detail) VALUES (?1, ?2, ?3)",
            )
            .and_then(|mut insert| insert.execute(params![id as i64, summary, detail])),
        Op::Summary { id, summary } => conn
            .prepare_cached("UPDATE capture_exchanges SET summary = ?2 WHERE id = ?1")
            .and_then(|mut update| update.execute(params![id as i64, summary])),
        Op::Frame(frame, payload) => {
            let text = serde_json::to_string(&frame).unwrap_or_default();
            conn.prepare_cached(
                "INSERT INTO capture_frames (exchange_id, seq, frame, payload) VALUES (?1, ?2, ?3, ?4)",
            )
            .and_then(|mut insert| {
                insert.execute(params![
                    frame.exchange_id as i64,
                    frame.seq as i64,
                    text,
                    payload
                ])
            })
        }
        Op::Read(_) | Op::Wake => return,
    };
    failures.check(result);
}
