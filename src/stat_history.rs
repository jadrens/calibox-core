//! Sparse traffic history in `stat.db`: a row exists only if a key had traffic in that period.
//! Every record goes into all three steps at once, and each step is kept for its own time.
//! `stat_history_start` holds what the periods around the start of this run already contained.

use crate::{
    state::{STAT_DB_SCHEMA, StatStore},
    stats::{Amount, HistoryBatch},
};
use anyhow::Result;
use calibox_config::StatsRetention;
use calibox_webapi::{ControlError, HistoryQuery, StatsScope};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::{sync::LazyLock, time::Instant};
use time::{Date, Month, OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

const DAY: i64 = 86_400;
const MAX_KEYS_PER_PERIOD: usize = 200;
const OTHER: &str = "(other)";
const TOTAL: i64 = 0;
const DIMENSIONS: [&str; 5] = ["inbounds", "outbounds", "apps", "domains", "users"];

/// Traffic of this run only.
const RUNTIME_ROWS: &str = "(SELECT h.step, h.dimension, h.start, h.key_id,
        h.upload - IFNULL(s.upload, 0) AS upload,
        h.download - IFNULL(s.download, 0) AS download,
        h.connections - IFNULL(s.connections, 0) AS connections
     FROM stat_history h LEFT JOIN stat_history_start s
       ON s.step = h.step AND s.dimension = h.dimension
      AND s.start = h.start AND s.key_id = h.key_id
     WHERE h.upload > IFNULL(s.upload, 0) OR h.download > IFNULL(s.download, 0)
        OR h.connections > IFNULL(s.connections, 0))";

static STARTED: LazyLock<Instant> = LazyLock::new(Instant::now);
static RUN: LazyLock<i64> = LazyLock::new(|| {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    now.as_nanos() as i64 ^ i64::from(std::process::id())
});

pub(crate) fn mark_started() {
    LazyLock::force(&STARTED);
}

pub(crate) fn started_at() -> i64 {
    crate::state::now_epoch() - STARTED.elapsed().as_secs() as i64
}

pub(crate) fn rfc3339(ts: i64) -> String {
    let offset = UtcOffset::from_whole_seconds(utc_offset(ts) as i32).unwrap_or(UtcOffset::UTC);
    OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|t| t.to_offset(offset).format(&Rfc3339).ok())
        .unwrap_or_default()
}

/// Devices without a battery-backed clock start in 1970 until NTP has answered.
pub(crate) fn clock_is_set(now: i64) -> bool {
    now >= 1_704_067_200
}

#[cfg(unix)]
fn utc_offset(ts: i64) -> i64 {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ts = ts as libc::time_t;
    // SAFETY: both pointers are valid for the call.
    if unsafe { libc::localtime_r(&ts, &mut tm) }.is_null() {
        return 0;
    }
    tm.tm_gmtoff as i64
}

#[cfg(windows)]
fn utc_offset(ts: i64) -> i64 {
    OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|t| UtcOffset::local_offset_at(t).ok())
        .map_or(0, |offset| i64::from(offset.whole_seconds()))
}

fn from_local(local: i64) -> i64 {
    let guess = local - utc_offset(local);
    local - utc_offset(guess)
}

fn parse_date(raw: &str) -> Option<i64> {
    let mut parts = raw.splitn(3, '-');
    let year = parts.next()?.parse().ok()?;
    let month = Month::try_from(parts.next()?.parse::<u8>().ok()?).ok()?;
    let day = parts.next()?.parse().ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    Some(date.midnight().assume_utc().unix_timestamp())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Minutes,
    Hour,
    Day,
}

impl Step {
    const ALL: [Self; 3] = [Self::Minutes, Self::Hour, Self::Day];

    fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|step| step.name() == raw)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Minutes => "5m",
            Self::Hour => "1h",
            Self::Day => "1d",
        }
    }

    fn secs(self) -> i64 {
        match self {
            Self::Minutes => 300,
            Self::Hour => 3_600,
            Self::Day => DAY,
        }
    }

    fn default_range(self) -> i64 {
        match self {
            Self::Minutes => DAY,
            Self::Hour => 7 * DAY,
            Self::Day => 365 * DAY,
        }
    }

    fn keep(self, retention: &StatsRetention) -> Option<i64> {
        match self {
            Self::Minutes => retention.minutes,
            Self::Hour => retention.hours,
            Self::Day => retention.days,
        }
        .secs()
        .map(|secs| i64::try_from(secs).unwrap_or(i64::MAX))
    }

    /// Start of the period that holds `ts`, in local time.
    fn start_of(self, ts: i64) -> i64 {
        let offset = utc_offset(ts);
        let local = (ts + offset).div_euclid(self.secs()) * self.secs();
        match self {
            Self::Day => from_local(local),
            _ => local - offset,
        }
    }
}

pub(crate) struct Request {
    pub(crate) scope: StatsScope,
    step: Step,
    from: i64,
    to: i64,
    by: Option<usize>,
    key: Option<String>,
    limit: usize,
}

impl Request {
    pub(crate) fn parse(query: HistoryQuery, now: i64) -> Result<Self, ControlError> {
        let step = match query.step.as_deref() {
            None => Step::Day,
            Some(raw) => Step::parse(raw).ok_or(ControlError::Invalid)?,
        };
        let time = |raw: &str, end: bool| {
            if let Some(local) = parse_date(raw) {
                return Ok(from_local(local + if end { DAY } else { 0 }));
            }
            raw.parse::<i64>()
                .ok()
                .filter(|ts| (0..=253_402_300_799).contains(ts))
                .ok_or(ControlError::Invalid)
        };
        let to = match query.to.as_deref() {
            Some(raw) => time(raw, true)?,
            None => now + 1,
        };
        let mut from = match query.from.as_deref() {
            Some(raw) => time(raw, false)?,
            None => to - step.default_range(),
        };
        if from >= to {
            return Err(ControlError::Invalid);
        }
        if query.scope == StatsScope::Runtime {
            from = from.max(started_at());
        }
        let by = match query.by.as_deref() {
            None => None,
            Some(raw) => Some(
                DIMENSIONS
                    .iter()
                    .position(|name| *name == raw)
                    .ok_or(ControlError::Invalid)?,
            ),
        };
        if query.key.is_some() && by.is_none() {
            return Err(ControlError::Invalid);
        }
        Ok(Self {
            scope: query.scope,
            step,
            from: step.start_of(from),
            to,
            by,
            key: query.key,
            limit: query.limit.unwrap_or(50).min(1_000),
        })
    }

    fn body(&self, first: Option<i64>, points: Vec<(i64, Amount)>, keys: Vec<Value>) -> Value {
        let mut sum = Amount::default();
        let points: Vec<_> = points
            .into_iter()
            .map(|(start, a)| {
                sum.upload = sum.upload.saturating_add(a.upload);
                sum.download = sum.download.saturating_add(a.download);
                sum.connections = sum.connections.saturating_add(a.connections);
                json!({
                    "start": rfc3339(start),
                    "upload": a.upload,
                    "download": a.download,
                    "connections": a.connections,
                })
            })
            .collect();
        let mut body = json!({
            "step": self.step.name(),
            "from": rfc3339(self.from),
            "to": rfc3339(self.to),
            "first": first.map(rfc3339),
            "startedAt": rfc3339(started_at()),
            "upload": sum.upload,
            "download": sum.download,
            "connections": sum.connections,
            "points": points,
        });
        if self.by.is_some() && self.key.is_none() {
            body["keys"] = Value::Array(keys);
        }
        body
    }

    pub(crate) fn empty(&self) -> Value {
        self.body(None, Vec::new(), Vec::new())
    }
}

fn sql(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn amount(row: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Amount> {
    let get = |i| row.get::<_, i64>(i).map(|v| v.max(0) as u64);
    Ok(Amount {
        upload: get(at)?,
        download: get(at + 1)?,
        connections: get(at + 2)?,
    })
}

fn key_id(tx: &Transaction<'_>, dimension: i64, key: &str) -> rusqlite::Result<i64> {
    let found = tx
        .prepare_cached("SELECT id FROM stat_history_keys WHERE dimension = ?1 AND key = ?2")?
        .query_row(params![dimension, key], |row| row.get(0))
        .optional()?;
    if let Some(id) = found {
        return Ok(id);
    }
    tx.prepare_cached("INSERT INTO stat_history_keys (dimension, key) VALUES (?1, ?2)")?
        .execute(params![dimension, key])?;
    Ok(tx.last_insert_rowid())
}

fn add(
    tx: &Transaction<'_>,
    table: &str,
    step: Step,
    dimension: i64,
    start: i64,
    key_id: i64,
    a: Amount,
) -> rusqlite::Result<()> {
    tx.prepare_cached(&format!(
        "INSERT INTO {table} (step, dimension, start, key_id, upload, download, connections)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT DO UPDATE SET
             upload = upload + excluded.upload,
             download = download + excluded.download,
             connections = connections + excluded.connections"
    ))?
    .execute(params![
        step.secs(),
        dimension,
        start,
        key_id,
        sql(a.upload),
        sql(a.download),
        sql(a.connections),
    ])?;
    Ok(())
}

/// Folds all but the largest keys of a finished period into `(other)`.
fn fold(tx: &Transaction<'_>, step: Step, dimension: i64, start: i64) -> rusqlite::Result<()> {
    let small = tx
        .prepare_cached(
            "SELECT h.key_id, h.upload, h.download, h.connections
             FROM stat_history h JOIN stat_history_keys k ON k.id = h.key_id
             WHERE h.step = ?1 AND h.dimension = ?2 AND h.start = ?3 AND k.key <> ?4
             ORDER BY h.upload + h.download DESC LIMIT -1 OFFSET ?5",
        )?
        .query_map(
            params![
                step.secs(),
                dimension,
                start,
                OTHER,
                MAX_KEYS_PER_PERIOD as i64
            ],
            |row| Ok((row.get::<_, i64>(0)?, amount(row, 1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if small.is_empty() {
        return Ok(());
    }
    let other = key_id(tx, dimension, OTHER)?;
    let mut remove = tx.prepare_cached(
        "DELETE FROM stat_history WHERE step = ?1 AND dimension = ?2 AND start = ?3 AND key_id = ?4",
    )?;
    let mut at_start = tx.prepare_cached(
        "DELETE FROM stat_history_start
         WHERE step = ?1 AND dimension = ?2 AND start = ?3 AND key_id = ?4
         RETURNING upload, download, connections",
    )?;
    for (id, a) in small {
        remove.execute(params![step.secs(), dimension, start, id])?;
        add(tx, "stat_history", step, dimension, start, other, a)?;
        let before = at_start
            .query_row(params![step.secs(), dimension, start, id], |row| {
                amount(row, 0)
            })
            .optional()?;
        if let Some(a) = before {
            add(tx, "stat_history_start", step, dimension, start, other, a)?;
        }
    }
    Ok(())
}

fn meta(conn: &Connection, key: &str) -> rusqlite::Result<Option<i64>> {
    conn.query_row("SELECT value FROM stat_meta WHERE key = ?1", [key], |row| {
        row.get(0)
    })
    .optional()
}

fn set_meta(conn: &Connection, key: &str, value: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO stat_meta (key, value) VALUES (?1, ?2)",
        params![key, value],
    )?;
    Ok(())
}

/// Before the first record of a run: everything in the periods since its start is older.
fn begin_run(tx: &Transaction<'_>, run: i64, started: i64) -> rusqlite::Result<()> {
    if meta(tx, "history_run")? == Some(run) {
        return Ok(());
    }
    tx.execute("DELETE FROM stat_history_start", [])?;
    for step in Step::ALL {
        for dimension in TOTAL..=DIMENSIONS.len() as i64 {
            tx.execute(
                "INSERT INTO stat_history_start SELECT * FROM stat_history
                 WHERE step = ?1 AND dimension = ?2 AND start >= ?3",
                params![step.secs(), dimension, step.start_of(started)],
            )?;
        }
    }
    set_meta(tx, "history_run", run)
}

impl StatStore {
    pub(crate) fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(STAT_DB_SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn record_history(
        &self,
        batch: &HistoryBatch,
        now: i64,
        retention: &StatsRetention,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        begin_run(&tx, *RUN, started_at())?;
        let last = meta(&tx, "history_at")?;
        let mut rows = vec![(TOTAL, key_id(&tx, TOTAL, "")?, batch.total())];
        for (i, key, a) in batch.entries() {
            let dimension = i as i64 + 1;
            rows.push((dimension, key_id(&tx, dimension, key)?, a));
        }
        for step in Step::ALL {
            let start = step.start_of(now);
            for (dimension, id, a) in &rows {
                add(&tx, "stat_history", step, *dimension, start, *id, *a)?;
            }
            let Some(done) = last.map(|last| step.start_of(last)) else {
                continue;
            };
            if done == start {
                continue;
            }
            for dimension in TOTAL..=DIMENSIONS.len() as i64 {
                fold(&tx, step, dimension, done)?;
                if let Some(keep) = step.keep(retention) {
                    tx.prepare_cached(
                        "DELETE FROM stat_history
                         WHERE step = ?1 AND dimension = ?2 AND start < ?3",
                    )?
                    .execute(params![
                        step.secs(),
                        dimension,
                        now.saturating_sub(keep)
                    ])?;
                }
            }
            if step == Step::Day {
                tx.execute(
                    "DELETE FROM stat_history_keys
                     WHERE id NOT IN (SELECT key_id FROM stat_history)",
                    [],
                )?;
            }
        }
        set_meta(&tx, "history_at", now)?;
        tx.commit()?;
        Ok(())
    }

    /// Moves the history of this run from memory into `stat.db`.
    pub(crate) fn absorb_history(&self, memory: &Self) -> Result<()> {
        let from = memory.conn.lock();
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        begin_run(&tx, *RUN, started_at())?;
        let mut stmt = from.prepare(
            "SELECT h.step, h.dimension, h.start, k.key, h.upload, h.download, h.connections
             FROM stat_history h JOIN stat_history_keys k ON k.id = h.key_id",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let secs: i64 = row.get(0)?;
            let Some(step) = Step::ALL.into_iter().find(|step| step.secs() == secs) else {
                continue;
            };
            let dimension = row.get(1)?;
            let id = key_id(&tx, dimension, &row.get::<_, String>(3)?)?;
            add(
                &tx,
                "stat_history",
                step,
                dimension,
                row.get(2)?,
                id,
                amount(row, 4)?,
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn clear_history(&self) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute_batch(
            "DELETE FROM stat_history;
             DELETE FROM stat_history_start;
             DELETE FROM stat_history_keys;
             DELETE FROM stat_meta WHERE key = 'history_at';",
        )?;
        set_meta(&tx, "history_reset_at", crate::state::now_epoch())?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn history(&self, request: &Request) -> Result<Value> {
        let conn = self.conn.lock();
        let step = request.step.secs();
        let (rows, oldest) = match request.scope {
            StatsScope::All => ("stat_history", 0),
            // Nothing of this run has been recorded yet.
            StatsScope::Runtime if meta(&conn, "history_run")? != Some(*RUN) => {
                return Ok(request.empty());
            }
            StatsScope::Runtime => (RUNTIME_ROWS, request.step.start_of(started_at())),
        };
        let first = conn.query_row(
            &format!(
                "SELECT MIN(start) FROM {rows} WHERE step = ?1 AND dimension = ?2 AND start >= ?3"
            ),
            params![step, TOTAL, oldest],
            |row| row.get(0),
        )?;
        let (dimension, key) = match (&request.key, request.by) {
            (Some(key), Some(by)) => (by as i64 + 1, key.as_str()),
            _ => (TOTAL, ""),
        };
        let points = conn
            .prepare_cached(&format!(
                "SELECT start, upload, download, connections FROM {rows}
                 WHERE step = ?1 AND dimension = ?2 AND start >= ?3 AND start < ?4
                   AND key_id = (SELECT id FROM stat_history_keys WHERE dimension = ?2 AND key = ?5)
                 ORDER BY start"
            ))?
            .query_map(
                params![step, dimension, request.from, request.to, key],
                |row| Ok((row.get(0)?, amount(row, 1)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut keys = Vec::new();
        if let (Some(by), None) = (request.by, &request.key) {
            keys = conn
                .prepare_cached(&format!(
                    "SELECT k.key, SUM(h.upload), SUM(h.download), SUM(h.connections)
                     FROM {rows} h JOIN stat_history_keys k ON k.id = h.key_id
                     WHERE h.step = ?1 AND h.dimension = ?2 AND h.start >= ?3 AND h.start < ?4
                     GROUP BY h.key_id
                     ORDER BY SUM(h.upload) + SUM(h.download) DESC, k.key LIMIT ?5"
                ))?
                .query_map(
                    params![
                        step,
                        by as i64 + 1,
                        request.from,
                        request.to,
                        request.limit as i64
                    ],
                    |row| {
                        let a = amount(row, 1)?;
                        Ok(json!({
                            "key": row.get::<_, String>(0)?,
                            "upload": a.upload,
                            "download": a.download,
                            "connections": a.connections,
                        }))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
        }
        Ok(request.body(first, points, keys))
    }
}

/// Merges the histories of the root and the VPN service. Both only ever add to a copy of the
/// other one, so the larger value of a row already holds the smaller one.
#[cfg(unix)]
pub(crate) fn merge(target: &mut Connection, sources: &[&std::path::Path]) -> Result<()> {
    use rusqlite::OpenFlags;
    let mut opened = Vec::new();
    for path in sources.iter().filter(|path| path.is_file()) {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        let known: bool = conn.query_row(
            "SELECT COUNT(*) = 2 FROM sqlite_master WHERE name IN ('stat_history', 'stat_meta')",
            [],
            |row| row.get(0),
        )?;
        if known {
            let reset = meta(&conn, "history_reset_at")?.unwrap_or(0);
            opened.push((conn, reset));
        }
    }
    let reset = opened.iter().map(|(_, reset)| *reset).max().unwrap_or(0);
    let mut recorded = 0;
    let tx = target.transaction()?;
    for (conn, _) in opened.iter().filter(|(_, own)| *own == reset) {
        recorded = recorded.max(meta(conn, "history_at")?.unwrap_or(0));
        let mut stmt = conn.prepare(
            "SELECT h.step, h.dimension, h.start, k.key, h.upload, h.download, h.connections
             FROM stat_history h JOIN stat_history_keys k ON k.id = h.key_id",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let dimension: i64 = row.get(1)?;
            let id = key_id(&tx, dimension, &row.get::<_, String>(3)?)?;
            tx.prepare_cached(
                "INSERT INTO stat_history
                     (step, dimension, start, key_id, upload, download, connections)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT DO UPDATE SET
                     upload = MAX(upload, excluded.upload),
                     download = MAX(download, excluded.download),
                     connections = MAX(connections, excluded.connections)",
            )?
            .execute(params![
                row.get::<_, i64>(0)?,
                dimension,
                row.get::<_, i64>(2)?,
                id,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ])?;
        }
    }
    for (key, value) in [("history_at", recorded), ("history_reset_at", reset)] {
        if value > 0 {
            set_meta(&tx, key, value)?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(step: &str, from: i64, to: i64) -> HistoryQuery {
        HistoryQuery {
            step: Some(step.into()),
            from: Some(from.to_string()),
            to: Some(to.to_string()),
            by: Some("domains".into()),
            ..Default::default()
        }
    }

    fn read(store: &StatStore, query: HistoryQuery, now: i64) -> Value {
        store.history(&Request::parse(query, now).unwrap()).unwrap()
    }

    fn rows(store: &StatStore, step: Step) -> i64 {
        let conn = store.conn.lock();
        conn.query_row(
            "SELECT COUNT(*) FROM stat_history WHERE step = ?1",
            [step.secs()],
            |row| row.get(0),
        )
        .unwrap()
    }

    // Run with TZ set to check zones with and without DST.
    #[test]
    fn periods_start_on_local_boundaries() {
        for day in 0..800 {
            let ts = 1_767_225_600 + day * DAY + 40_000;
            let start = Step::Day.start_of(ts);
            assert!(start <= ts && ts - start < DAY + 3_600);
            assert_eq!(Step::Day.start_of(start), start);
            let date = &rfc3339(start)[..10];
            assert!(rfc3339(start).contains("T00:00:00"), "{}", rfc3339(start));
            assert_eq!(from_local(parse_date(date).unwrap()), start);
            let next = from_local(parse_date(date).unwrap() + DAY);
            assert_eq!(Step::Day.start_of(next), next);
            assert_eq!(Step::Day.start_of(next - 1), start);
        }
        for bad in ["2026-02-30", "2026-13-01", "2026", "x-y-z"] {
            assert!(parse_date(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn history_adds_up_in_every_step_and_forgets_old_periods() -> Result<()> {
        let store = StatStore::in_memory()?;
        let keep = StatsRetention::default();
        let t0 = Step::Day.start_of(1_780_000_000) + 1_000;
        for (offset, up) in [(0, 1), (60, 2), (300, 4), (3_600, 8), (DAY, 16)] {
            let batch = HistoryBatch::of_domains(&[("a.example", up, 10), ("b.example", 0, up)]);
            store.record_history(&batch, t0 + offset, &keep)?;
        }
        let now = t0 + DAY;
        for (step, points) in [("5m", 4), ("1h", 3), ("1d", 2)] {
            let body = read(&store, query(step, t0, now + 1), now);
            assert_eq!(body["points"].as_array().unwrap().len(), points, "{step}");
            assert_eq!(body["upload"], 31, "{step}");
            assert_eq!(body["download"], 81, "{step}");
            assert_eq!(body["connections"], 10, "{step}");
            assert_eq!(body["keys"][0]["key"], "a.example");
            assert_eq!(body["keys"][1]["download"], 31);
        }
        let one = HistoryQuery {
            key: Some("b.example".into()),
            ..query("1d", t0, now + 1)
        };
        let body = read(&store, one, now);
        assert_eq!(
            (&body["upload"], &body["download"]),
            (&json!(0), &json!(31))
        );
        assert!(body.get("keys").is_none());

        let later = now + 100 * DAY;
        store.record_history(
            &HistoryBatch::of_domains(&[("c.example", 1, 1)]),
            later,
            &keep,
        )?;
        assert_eq!(rows(&store, Step::Minutes), 2);
        assert_eq!(rows(&store, Step::Hour), 2);
        assert_eq!(rows(&store, Step::Day), 8);

        store.clear_history()?;
        assert_eq!(rows(&store, Step::Day), 0);
        Ok(())
    }

    #[test]
    fn finished_periods_keep_the_largest_keys() -> Result<()> {
        let store = StatStore::in_memory()?;
        let keep = StatsRetention::default();
        let names: Vec<_> = (0..500).map(|i| format!("{i}.example")).collect();
        let many: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.as_str(), 0, i as u64 + 1))
            .collect();
        let t0 = Step::Day.start_of(1_780_000_000);
        store.record_history(&HistoryBatch::of_domains(&many), t0, &keep)?;
        assert_eq!(rows(&store, Step::Minutes), 501);
        store.record_history(&HistoryBatch::of_domains(&[("x", 0, 1)]), t0 + 300, &keep)?;
        assert_eq!(rows(&store, Step::Minutes), 1 + 200 + 1 + 2);
        let body = read(&store, query("5m", t0, t0 + 300), t0 + 300);
        assert_eq!(body["download"], 125_250);
        assert_eq!(body["keys"][0]["key"], OTHER);
        assert_eq!(body["keys"][0]["download"], 45_150);
        assert_eq!(body["keys"][1]["download"], 500);
        Ok(())
    }

    #[test]
    fn runtime_scope_leaves_out_earlier_runs() -> Result<()> {
        let keep = StatsRetention::default();
        let store = StatStore::in_memory()?;
        let now = crate::state::now_epoch();
        let names: Vec<_> = (0..300).map(|i| format!("{i}.example")).collect();
        let older: Vec<_> = names.iter().map(|name| (name.as_str(), 0, 100)).collect();
        store.record_history(&HistoryBatch::of_domains(&older), now, &keep)?;
        store.conn.lock().execute(
            "UPDATE stat_meta SET value = 1 WHERE key = 'history_run'",
            [],
        )?;
        let ask = |scope, now| {
            let query = HistoryQuery {
                scope,
                by: Some("domains".into()),
                limit: Some(1_000),
                ..Default::default()
            };
            read(&store, query, now)
        };
        assert_eq!(ask(StatsScope::Runtime, now)["points"], json!([]));

        let memory = StatStore::in_memory()?;
        memory.record_history(
            &HistoryBatch::of_domains(&[("7.example", 0, 5)]),
            now,
            &keep,
        )?;
        store.absorb_history(&memory)?;
        let batch = HistoryBatch::of_domains(&[("7.example", 0, 2), ("new.example", 0, 1)]);
        store.record_history(&batch, now, &keep)?;
        let runtime = ask(StatsScope::Runtime, now);
        assert_eq!(runtime["download"], 8);
        assert_eq!(runtime["connections"], 3);
        assert_eq!(
            runtime["keys"],
            json!([
                {"key": "7.example", "upload": 0, "download": 7, "connections": 2},
                {"key": "new.example", "upload": 0, "download": 1, "connections": 1},
            ])
        );
        assert_eq!(ask(StatsScope::All, now)["download"], 30_008);

        // Folding the finished day must not turn older traffic into traffic of this run.
        let next = now + DAY;
        store.record_history(
            &HistoryBatch::of_domains(&[("7.example", 0, 1)]),
            next,
            &keep,
        )?;
        let runtime = ask(StatsScope::Runtime, next);
        assert_eq!(runtime["download"], 9);
        let keys = runtime["keys"].as_array().unwrap();
        let sum: u64 = keys.iter().map(|k| k["download"].as_u64().unwrap()).sum();
        assert_eq!(sum, 9);
        Ok(())
    }

    #[test]
    fn bad_queries_are_rejected() {
        let now = 1_780_000_000;
        for bad in [
            HistoryQuery {
                step: Some("2h".into()),
                ..Default::default()
            },
            HistoryQuery {
                by: Some("hosts".into()),
                ..Default::default()
            },
            HistoryQuery {
                key: Some("a".into()),
                ..Default::default()
            },
            query("1h", now, now),
            query("1h", -5, now),
        ] {
            assert!(Request::parse(bad, now).is_err());
        }
        assert!(Request::parse(HistoryQuery::default(), now).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn merged_histories_count_shared_rows_once_and_stay_deleted() -> Result<()> {
        let keep = StatsRetention::default();
        let (a, b) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let paths = [a.path().join("stat.db"), b.path().join("stat.db")];
        let sources = [paths[0].as_path(), paths[1].as_path()];
        let t0 = 1_780_000_000;
        let batch = |up| HistoryBatch::of_domains(&[("a.example", up, 0)]);
        let left = StatStore::open(a.path())?;
        left.record_history(&batch(5), t0, &keep)?;
        let right = StatStore::open(b.path())?;
        merge(&mut right.conn.lock(), &sources)?;
        right.record_history(&batch(7), t0 + 1, &keep)?;

        let merged = StatStore::in_memory()?;
        merge(&mut merged.conn.lock(), &sources)?;
        assert_eq!(read(&merged, query("1d", t0, t0 + 2), t0)["upload"], 12);

        left.clear_history()?;
        let merged = StatStore::in_memory()?;
        merge(&mut merged.conn.lock(), &sources)?;
        assert_eq!(rows(&merged, Step::Day), 0);
        Ok(())
    }
}
