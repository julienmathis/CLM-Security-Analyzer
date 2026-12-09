//! Local state: rule checkpoints, aggregated series, seen values and findings.
//!
//! `SQLite` (embedded, single file on a volume) keeps the container self-contained. All
//! calls run on the blocking thread pool so the async runtime is never stalled.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};

use crate::finding::Finding;

/// Current schema version, stored in `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 4;

const SCHEMA_V1: &str = "
CREATE TABLE rule_state (
    rule_id    TEXT PRIMARY KEY,
    rule_hash  TEXT NOT NULL,
    first_run  INTEGER NOT NULL,
    last_end   INTEGER NOT NULL
);
CREATE TABLE series (
    rule_id      TEXT NOT NULL,
    group_key    TEXT NOT NULL,
    bucket_start INTEGER NOT NULL,
    value        REAL NOT NULL,
    PRIMARY KEY (rule_id, group_key, bucket_start)
) WITHOUT ROWID;
CREATE TABLE seen_values (
    rule_id    TEXT NOT NULL,
    value      TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    hits       INTEGER NOT NULL,
    PRIMARY KEY (rule_id, value)
) WITHOUT ROWID;
CREATE TABLE findings (
    fingerprint TEXT PRIMARY KEY,
    rule_id     TEXT NOT NULL,
    group_key   TEXT NOT NULL,
    severity    TEXT NOT NULL,
    detected_at INTEGER NOT NULL,
    payload     TEXT NOT NULL
);
CREATE INDEX findings_by_rule_group ON findings (rule_id, group_key, detected_at);
";

/// Version 2: advisory AI triage, one per finding (the latest one).
const SCHEMA_V2: &str = "
CREATE TABLE triage (
    fingerprint TEXT PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    payload     TEXT NOT NULL
);
";

/// Version 3: journal of every AI call, and the results of AI log reviews.
const SCHEMA_V3: &str = "
CREATE TABLE ai_calls (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at    INTEGER NOT NULL,
    duration_ms   INTEGER NOT NULL,
    purpose       TEXT NOT NULL,
    trigger       TEXT NOT NULL,
    provider      TEXT NOT NULL,
    model         TEXT NOT NULL,
    effort        TEXT NOT NULL,
    subject       TEXT,
    label         TEXT,
    outcome       TEXT NOT NULL,
    error         TEXT,
    request_chars INTEGER NOT NULL,
    input_tokens  INTEGER,
    output_tokens INTEGER
);
CREATE INDEX ai_calls_by_time ON ai_calls (started_at);
CREATE TABLE log_reviews (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    payload    TEXT NOT NULL
);
";

/// Version 4: last run of each scheduled log review.
const SCHEMA_V4: &str = "
CREATE TABLE ai_schedules (
    name      TEXT PRIMARY KEY,
    last_run  INTEGER NOT NULL,
    last_end  INTEGER NOT NULL,
    outcome   TEXT NOT NULL,
    review_id INTEGER,
    error     TEXT
);
";

/// Last run of a scheduled log review.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ScheduleRun {
    pub name: String,
    /// When the last attempt started.
    pub last_run: i64,
    /// End of the window of the last successful run (0 before the first success).
    pub last_end: i64,
    /// `ok` or `error`.
    pub outcome: String,
    /// The review the last successful run produced.
    pub review_id: Option<i64>,
    /// Why the last attempt failed.
    pub error: Option<String>,
}

/// One call to an AI provider, as journaled. Holds no prompt or answer content: only
/// what was asked about, by whom, and how it went.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct AiCallRecord {
    /// Set by the store.
    pub id: i64,
    pub started_at: i64,
    pub duration_ms: i64,
    /// `triage`, `log_review` or `model_list`.
    pub purpose: String,
    /// `auto` or `manual`.
    pub trigger: String,
    pub provider: String,
    pub model: String,
    pub effort: String,
    /// Finding fingerprint or log review id.
    pub subject: Option<String>,
    /// Human-readable subject (finding title, review query).
    pub label: Option<String>,
    /// `ok`, `error` or `skipped` (budget reached, nothing sent).
    pub outcome: String,
    pub error: Option<String>,
    /// Size of the prompt sent, in characters.
    pub request_chars: i64,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
}

/// Totals of the AI calls over a period.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct AiCallTotals {
    pub calls: i64,
    pub errors: i64,
    pub skipped: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
}

/// Errors raised by the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database schema version {0} is newer than this binary supports")]
    FutureSchema(i64),
    #[error("database lock poisoned by a panicked task")]
    Poisoned,
    #[error("blocking task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("cannot serialise finding: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Persisted progress of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleState {
    pub rule_hash: String,
    /// When the rule was first evaluated (start of its learning period).
    pub first_run: i64,
    /// End of the last window successfully evaluated.
    pub last_end: i64,
}

/// What the store knows about a rule's past runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct RuleActivity {
    pub first_run: Option<i64>,
    pub last_end: Option<i64>,
    pub findings: i64,
    pub last_finding_at: Option<i64>,
}

/// Findings of one severity on one UTC day.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DayCount {
    /// Start of the day (Unix seconds).
    pub day: i64,
    pub severity: String,
    pub count: i64,
}

/// One point of an aggregated series.
#[derive(Debug, Clone, PartialEq)]
pub struct SeriesPoint {
    pub group: String,
    pub bucket_start: i64,
    pub value: f64,
}

/// Handle on the state database. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// Opens (and migrates) the database at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::init(Connection::open(path)?)
    }

    /// In-memory database, for tests and dry runs.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self, StoreError> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::FutureSchema(version));
        }
        if version < SCHEMA_VERSION {
            let tx = conn.transaction()?;
            if version < 1 {
                tx.execute_batch(SCHEMA_V1)?;
            }
            if version < 2 {
                tx.execute_batch(SCHEMA_V2)?;
            }
            if version < 3 {
                tx.execute_batch(SCHEMA_V3)?;
            }
            if version < 4 {
                tx.execute_batch(SCHEMA_V4)?;
            }
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn with<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| StoreError::Poisoned)?;
            f(&mut guard)
        })
        .await?
    }

    /// Progress of a rule, if it has run before.
    pub async fn rule_state(&self, rule_id: &str) -> Result<Option<RuleState>, StoreError> {
        let rule_id = rule_id.to_owned();
        self.with(move |c| {
            Ok(c.query_row(
                "SELECT rule_hash, first_run, last_end FROM rule_state WHERE rule_id = ?1",
                [&rule_id],
                |r| {
                    Ok(RuleState {
                        rule_hash: r.get(0)?,
                        first_run: r.get(1)?,
                        last_end: r.get(2)?,
                    })
                },
            )
            .optional()?)
        })
        .await
    }

    /// Records the progress of a rule.
    pub async fn save_rule_state(&self, rule_id: &str, state: RuleState) -> Result<(), StoreError> {
        let rule_id = rule_id.to_owned();
        self.with(move |c| {
            c.execute(
                "INSERT INTO rule_state (rule_id, rule_hash, first_run, last_end)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (rule_id) DO UPDATE SET
                    rule_hash = excluded.rule_hash,
                    first_run = excluded.first_run,
                    last_end = excluded.last_end",
                params![rule_id, state.rule_hash, state.first_run, state.last_end],
            )?;
            Ok(())
        })
        .await
    }

    /// Forgets the history of a rule (its definition changed).
    pub async fn reset_rule(&self, rule_id: &str) -> Result<(), StoreError> {
        let rule_id = rule_id.to_owned();
        self.with(move |c| {
            let tx = c.transaction()?;
            for table in ["rule_state", "series", "seen_values"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE rule_id = ?1"),
                    [&rule_id],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Inserts or overwrites series points.
    pub async fn upsert_series(
        &self,
        rule_id: &str,
        points: Vec<SeriesPoint>,
    ) -> Result<(), StoreError> {
        if points.is_empty() {
            return Ok(());
        }
        let rule_id = rule_id.to_owned();
        self.with(move |c| {
            let tx = c.transaction()?;
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO series (rule_id, group_key, bucket_start, value)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (rule_id, group_key, bucket_start) DO UPDATE SET value = excluded.value",
                )?;
                for p in &points {
                    stmt.execute(params![rule_id, p.group, p.bucket_start, p.value])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Series of every group of a rule over `[from, to)`, sorted by time.
    pub async fn series(
        &self,
        rule_id: &str,
        from: i64,
        to: i64,
    ) -> Result<HashMap<String, Vec<(i64, f64)>>, StoreError> {
        let rule_id = rule_id.to_owned();
        self.with(move |c| {
            let mut stmt = c.prepare_cached(
                "SELECT group_key, bucket_start, value FROM series
                 WHERE rule_id = ?1 AND bucket_start >= ?2 AND bucket_start < ?3
                 ORDER BY group_key, bucket_start",
            )?;
            let mut out: HashMap<String, Vec<(i64, f64)>> = HashMap::new();
            let rows = stmt.query_map(params![rule_id, from, to], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, f64>(2)?,
                ))
            })?;
            for row in rows {
                let (group, ts, value) = row?;
                out.entry(group).or_default().push((ts, value));
            }
            Ok(out)
        })
        .await
    }

    /// Records observed values and returns those never seen before, in input order.
    pub async fn observe_values(
        &self,
        rule_id: &str,
        values: Vec<(String, u64)>,
        now: i64,
    ) -> Result<Vec<String>, StoreError> {
        let rule_id = rule_id.to_owned();
        self.with(move |c| {
            let tx = c.transaction()?;
            let mut new_values = Vec::new();
            {
                let mut insert = tx.prepare_cached(
                    "INSERT INTO seen_values (rule_id, value, first_seen, last_seen, hits)
                     VALUES (?1, ?2, ?3, ?3, ?4)
                     ON CONFLICT (rule_id, value) DO NOTHING",
                )?;
                let mut update = tx.prepare_cached(
                    "UPDATE seen_values SET last_seen = ?3, hits = hits + ?4
                     WHERE rule_id = ?1 AND value = ?2",
                )?;
                for (value, hits) in &values {
                    let hits = i64::try_from(*hits).unwrap_or(i64::MAX);
                    if insert.execute(params![rule_id, value, now, hits])? == 1 {
                        new_values.push(value.clone());
                    } else {
                        update.execute(params![rule_id, value, now, hits])?;
                    }
                }
            }
            tx.commit()?;
            Ok(new_values)
        })
        .await
    }

    /// Time of the latest finding recorded for a rule and group.
    pub async fn last_finding_at(
        &self,
        rule_id: &str,
        group_key: &str,
    ) -> Result<Option<i64>, StoreError> {
        let (rule_id, group_key) = (rule_id.to_owned(), group_key.to_owned());
        self.with(move |c| {
            Ok(c.query_row(
                "SELECT MAX(detected_at) FROM findings WHERE rule_id = ?1 AND group_key = ?2",
                [&rule_id, &group_key],
                |r| r.get::<_, Option<i64>>(0),
            )?)
        })
        .await
    }

    /// Stores a finding. Returns `false` if a finding with the same fingerprint exists.
    pub async fn record_finding(&self, finding: &Finding) -> Result<bool, StoreError> {
        let payload = serde_json::to_string(finding)?;
        let (fp, rule_id, group, severity, at) = (
            finding.fingerprint.clone(),
            finding.rule_id.clone(),
            finding.group_key().to_owned(),
            finding.severity.as_str(),
            finding.detected_at,
        );
        self.with(move |c| {
            let inserted = c.execute(
                "INSERT INTO findings (fingerprint, rule_id, group_key, severity, detected_at, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (fingerprint) DO NOTHING",
                params![fp, rule_id, group, severity, at, payload],
            )?;
            Ok(inserted == 1)
        })
        .await
    }

    /// Activity summary of every rule that has run: progress and findings.
    pub async fn rule_activity(&self) -> Result<HashMap<String, RuleActivity>, StoreError> {
        self.with(|c| {
            let mut out: HashMap<String, RuleActivity> = HashMap::new();
            let mut stmt = c.prepare("SELECT rule_id, first_run, last_end FROM rule_state")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (id, first_run, last_end) = row?;
                let entry = out.entry(id).or_default();
                entry.first_run = Some(first_run);
                entry.last_end = Some(last_end);
            }
            let mut stmt = c.prepare(
                "SELECT rule_id, COUNT(*), MAX(detected_at) FROM findings GROUP BY rule_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (id, count, last) = row?;
                let entry = out.entry(id).or_default();
                entry.findings = count;
                entry.last_finding_at = Some(last);
            }
            Ok(out)
        })
        .await
    }

    /// Findings detected since `since`, most recent first, as stored (JSON), at most
    /// `limit`. A finding that was triaged carries its triage under `"triage"`.
    pub async fn recent_findings(
        &self,
        limit: u32,
        since: i64,
    ) -> Result<Vec<serde_json::Value>, StoreError> {
        self.with(move |c| {
            let mut stmt = c.prepare(
                "SELECT f.payload, t.payload FROM findings f
                 LEFT JOIN triage t ON t.fingerprint = f.fingerprint
                 WHERE f.detected_at >= ?1
                 ORDER BY f.detected_at DESC, f.fingerprint LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![since, limit], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (finding, triage) = row?;
                // A payload that no longer parses is skipped rather than failing the list.
                if let Some(v) = with_triage(&finding, triage.as_deref()) {
                    out.push(v);
                }
            }
            Ok(out)
        })
        .await
    }

    /// One finding (with its triage, if any).
    pub async fn finding(
        &self,
        fingerprint: &str,
    ) -> Result<Option<serde_json::Value>, StoreError> {
        let fingerprint = fingerprint.to_owned();
        self.with(move |c| {
            let row = c
                .query_row(
                    "SELECT f.payload, t.payload FROM findings f
                     LEFT JOIN triage t ON t.fingerprint = f.fingerprint
                     WHERE f.fingerprint = ?1",
                    [&fingerprint],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .optional()?;
            Ok(row.and_then(|(f, t)| with_triage(&f, t.as_deref())))
        })
        .await
    }

    /// Stores (or replaces) the triage of a finding.
    pub async fn save_triage(
        &self,
        fingerprint: &str,
        created_at: i64,
        triage: &serde_json::Value,
    ) -> Result<(), StoreError> {
        let (fp, payload) = (fingerprint.to_owned(), serde_json::to_string(triage)?);
        self.with(move |c| {
            c.execute(
                "INSERT INTO triage (fingerprint, created_at, payload) VALUES (?1, ?2, ?3)
                 ON CONFLICT (fingerprint) DO UPDATE
                 SET created_at = excluded.created_at, payload = excluded.payload",
                params![fp, created_at, payload],
            )?;
            Ok(())
        })
        .await
    }

    /// Triage of a finding, if any.
    pub async fn triage_of(
        &self,
        fingerprint: &str,
    ) -> Result<Option<serde_json::Value>, StoreError> {
        let fingerprint = fingerprint.to_owned();
        self.with(move |c| {
            let payload: Option<String> = c
                .query_row(
                    "SELECT payload FROM triage WHERE fingerprint = ?1",
                    [&fingerprint],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(payload.and_then(|p| serde_json::from_str(&p).ok()))
        })
        .await
    }

    /// Appends a call to the AI journal and returns its id.
    pub async fn record_ai_call(&self, call: AiCallRecord) -> Result<i64, StoreError> {
        self.with(move |c| {
            c.execute(
                "INSERT INTO ai_calls (started_at, duration_ms, purpose, trigger, provider,
                    model, effort, subject, label, outcome, error, request_chars,
                    input_tokens, output_tokens)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    call.started_at,
                    call.duration_ms,
                    call.purpose,
                    call.trigger,
                    call.provider,
                    call.model,
                    call.effort,
                    call.subject,
                    call.label,
                    call.outcome,
                    call.error,
                    call.request_chars,
                    call.input_tokens,
                    call.output_tokens,
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
        .await
    }

    /// AI calls since `since`, most recent first.
    pub async fn ai_calls(&self, limit: u32, since: i64) -> Result<Vec<AiCallRecord>, StoreError> {
        self.with(move |c| {
            let mut stmt = c.prepare(
                "SELECT id, started_at, duration_ms, purpose, trigger, provider, model, effort,
                        subject, label, outcome, error, request_chars, input_tokens,
                        output_tokens
                 FROM ai_calls WHERE started_at >= ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![since, limit], |r| {
                Ok(AiCallRecord {
                    id: r.get(0)?,
                    started_at: r.get(1)?,
                    duration_ms: r.get(2)?,
                    purpose: r.get(3)?,
                    trigger: r.get(4)?,
                    provider: r.get(5)?,
                    model: r.get(6)?,
                    effort: r.get(7)?,
                    subject: r.get(8)?,
                    label: r.get(9)?,
                    outcome: r.get(10)?,
                    error: r.get(11)?,
                    request_chars: r.get(12)?,
                    input_tokens: r.get(13)?,
                    output_tokens: r.get(14)?,
                })
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .await
    }

    /// Totals of the AI calls since `since`.
    pub async fn ai_call_totals(&self, since: i64) -> Result<AiCallTotals, StoreError> {
        self.with(move |c| {
            Ok(c.query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(outcome = 'error'), 0),
                        COALESCE(SUM(outcome = 'skipped'), 0),
                        COALESCE(SUM(input_tokens), 0),
                        COALESCE(SUM(output_tokens), 0)
                 FROM ai_calls WHERE started_at >= ?1",
                [since],
                |r| {
                    Ok(AiCallTotals {
                        calls: r.get(0)?,
                        errors: r.get(1)?,
                        skipped: r.get(2)?,
                        input_tokens: r.get(3)?,
                        output_tokens: r.get(4)?,
                    })
                },
            )?)
        })
        .await
    }

    /// Stores a log review and returns its id.
    pub async fn save_log_review(
        &self,
        created_at: i64,
        review: &serde_json::Value,
    ) -> Result<i64, StoreError> {
        let payload = serde_json::to_string(review)?;
        self.with(move |c| {
            c.execute(
                "INSERT INTO log_reviews (created_at, payload) VALUES (?1, ?2)",
                params![created_at, payload],
            )?;
            Ok(c.last_insert_rowid())
        })
        .await
    }

    /// Last run of every scheduled review that ran at least once.
    pub async fn schedule_runs(&self) -> Result<Vec<ScheduleRun>, StoreError> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT name, last_run, last_end, outcome, review_id, error \
                 FROM ai_schedules ORDER BY name",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(ScheduleRun {
                    name: r.get(0)?,
                    last_run: r.get(1)?,
                    last_end: r.get(2)?,
                    outcome: r.get(3)?,
                    review_id: r.get(4)?,
                    error: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .await
    }

    /// Records the last run of a scheduled review, replacing the previous one.
    pub async fn save_schedule_run(&self, run: ScheduleRun) -> Result<(), StoreError> {
        self.with(move |c| {
            c.execute(
                "INSERT INTO ai_schedules (name, last_run, last_end, outcome, review_id, error) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT (name) DO UPDATE SET last_run = excluded.last_run, \
                 last_end = excluded.last_end, outcome = excluded.outcome, \
                 review_id = excluded.review_id, error = excluded.error",
                params![
                    run.name,
                    run.last_run,
                    run.last_end,
                    run.outcome,
                    run.review_id,
                    run.error
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Forgets the runs of a scheduled review (when it is deleted).
    pub async fn forget_schedule(&self, name: &str) -> Result<(), StoreError> {
        let name = name.to_owned();
        self.with(move |c| {
            c.execute("DELETE FROM ai_schedules WHERE name = ?1", [name])?;
            Ok(())
        })
        .await
    }

    /// Latest log reviews, most recent first, each with its `id`.
    pub async fn log_reviews(&self, limit: u32) -> Result<Vec<serde_json::Value>, StoreError> {
        self.with(move |c| {
            let mut stmt =
                c.prepare("SELECT id, payload FROM log_reviews ORDER BY id DESC LIMIT ?1")?;
            let rows = stmt.query_map([limit], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, payload) = row?;
                if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&payload) {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("id".into(), id.into());
                    }
                    out.push(v);
                }
            }
            Ok(out)
        })
        .await
    }

    /// Number of findings per UTC day and severity since `since`.
    pub async fn finding_histogram(&self, since: i64) -> Result<Vec<DayCount>, StoreError> {
        self.with(move |c| {
            let mut stmt = c.prepare(
                "SELECT (detected_at / 86400) * 86400 AS day, severity, COUNT(*)
                 FROM findings WHERE detected_at >= ?1
                 GROUP BY day, severity ORDER BY day",
            )?;
            let rows = stmt.query_map([since], |r| {
                Ok(DayCount {
                    day: r.get(0)?,
                    severity: r.get(1)?,
                    count: r.get(2)?,
                })
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .await
    }

    /// Deletes data older than `cutoff` (Unix seconds). Returns the number of rows removed.
    pub async fn purge(&self, cutoff: i64) -> Result<usize, StoreError> {
        self.with(move |c| {
            let tx = c.transaction()?;
            let mut removed = tx.execute("DELETE FROM series WHERE bucket_start < ?1", [cutoff])?;
            removed += tx.execute("DELETE FROM seen_values WHERE last_seen < ?1", [cutoff])?;
            removed += tx.execute("DELETE FROM findings WHERE detected_at < ?1", [cutoff])?;
            removed += tx.execute(
                "DELETE FROM triage WHERE fingerprint NOT IN (SELECT fingerprint FROM findings)",
                [],
            )?;
            removed += tx.execute("DELETE FROM ai_calls WHERE started_at < ?1", [cutoff])?;
            removed += tx.execute("DELETE FROM log_reviews WHERE created_at < ?1", [cutoff])?;
            tx.commit()?;
            Ok(removed)
        })
        .await
    }
}

/// Parses a stored finding and attaches its triage under `"triage"`.
fn with_triage(finding: &str, triage: Option<&str>) -> Option<serde_json::Value> {
    let mut v: serde_json::Value = serde_json::from_str(finding).ok()?;
    if let (Some(obj), Some(t)) = (
        v.as_object_mut(),
        triage.and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok()),
    ) {
        obj.insert("triage".into(), t);
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rule_state_roundtrip_and_reset() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.rule_state("r").await.unwrap(), None);
        let state = RuleState {
            rule_hash: "h".into(),
            first_run: 10,
            last_end: 20,
        };
        store.save_rule_state("r", state.clone()).await.unwrap();
        assert_eq!(store.rule_state("r").await.unwrap(), Some(state));
        store.reset_rule("r").await.unwrap();
        assert_eq!(store.rule_state("r").await.unwrap(), None);
    }

    #[tokio::test]
    async fn series_upsert_and_range() {
        let store = Store::open_in_memory().unwrap();
        let p = |g: &str, t, v| SeriesPoint {
            group: g.into(),
            bucket_start: t,
            value: v,
        };
        store
            .upsert_series("r", vec![p("a", 0, 1.0), p("a", 60, 2.0), p("b", 60, 5.0)])
            .await
            .unwrap();
        store
            .upsert_series("r", vec![p("a", 60, 3.0)])
            .await
            .unwrap();
        let s = store.series("r", 0, 120).await.unwrap();
        assert_eq!(s["a"], vec![(0, 1.0), (60, 3.0)]);
        assert_eq!(s["b"], vec![(60, 5.0)]);
        assert!(store.series("r", 61, 120).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn observe_values_reports_only_new_ones() {
        let store = Store::open_in_memory().unwrap();
        let new = store
            .observe_values("r", vec![("alice".into(), 2), ("bob".into(), 1)], 100)
            .await
            .unwrap();
        assert_eq!(new, vec!["alice", "bob"]);
        let new = store
            .observe_values("r", vec![("alice".into(), 1), ("carol".into(), 1)], 200)
            .await
            .unwrap();
        assert_eq!(new, vec!["carol"]);
    }

    #[tokio::test]
    async fn purge_removes_old_rows() {
        let store = Store::open_in_memory().unwrap();
        store
            .upsert_series(
                "r",
                vec![SeriesPoint {
                    group: String::new(),
                    bucket_start: 0,
                    value: 1.0,
                }],
            )
            .await
            .unwrap();
        assert_eq!(store.purge(10).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn dashboard_queries_summarise_findings() {
        use crate::finding::{Finding, FindingDraft, FindingKind};
        let rule: crate::rules::Rule = toml::from_str(
            r#"
            id = "r"
            title = "t"
            query = "q"
            interval = "5m"
            severity = "high"
            [detection]
            type = "threshold"
            window = "5m"
            threshold = 1
            "#,
        )
        .unwrap();
        let store = Store::open_in_memory().unwrap();
        let day = 1_700_006_400; // midnight UTC
        for (i, at) in [day + 10, day + 20, day + 86_400 + 5]
            .into_iter()
            .enumerate()
        {
            let draft = FindingDraft {
                kind: FindingKind::Threshold,
                group: Some(format!("g{i}")),
                window_start: at - 300,
                window_end: at,
                summary: String::new(),
                observed: None,
                expected: None,
                score: None,
            };
            assert!(
                store
                    .record_finding(&Finding::new(&rule, draft, at))
                    .await
                    .unwrap()
            );
        }
        store
            .save_rule_state(
                "r",
                RuleState {
                    rule_hash: "h".into(),
                    first_run: day,
                    last_end: day + 100,
                },
            )
            .await
            .unwrap();

        let recent = store.recent_findings(2, day).await.unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0]["detected_at"], day + 86_400 + 5);
        assert!(recent[0].get("triage").is_none());

        // A triage is attached to its finding, replaced on re-triage, purged with it.
        let fp = recent[0]["fingerprint"].as_str().unwrap().to_owned();
        let triage = serde_json::json!({"verdict": "suspicious", "confidence": 40});
        store.save_triage(&fp, day, &triage).await.unwrap();
        let updated = serde_json::json!({"verdict": "likely_benign", "confidence": 70});
        store.save_triage(&fp, day + 1, &updated).await.unwrap();
        let recent = store.recent_findings(2, day).await.unwrap();
        assert_eq!(recent[0]["triage"]["verdict"], "likely_benign");
        assert_eq!(
            store.finding(&fp).await.unwrap().unwrap()["triage"]["confidence"],
            70
        );
        assert!(store.finding("missing").await.unwrap().is_none());

        let histogram = store.finding_histogram(day).await.unwrap();
        assert_eq!(
            histogram
                .iter()
                .map(|d| (d.day, d.count))
                .collect::<Vec<_>>(),
            vec![(day, 2), (day + 86_400, 1)]
        );

        let activity = store.rule_activity().await.unwrap();
        let r = &activity["r"];
        assert_eq!(
            (r.findings, r.last_finding_at, r.last_end),
            (3, Some(day + 86_405), Some(day + 100))
        );
    }

    #[test]
    fn reopening_a_file_keeps_the_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        drop(Store::open(&path).unwrap());
        assert!(Store::open(&path).is_ok());
    }

    #[tokio::test]
    async fn version_1_databases_gain_the_triage_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA_V1).unwrap();
            conn.pragma_update(None, "user_version", 1).unwrap();
            conn.execute(
                "INSERT INTO findings VALUES ('fp', 'r', '', 'high', 10, '{\"fingerprint\":\"fp\"}')",
                [],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let triage = serde_json::json!({"verdict": "suspicious"});
        store.save_triage("fp", 20, &triage).await.unwrap();
        assert_eq!(
            store.finding("fp").await.unwrap().unwrap()["triage"],
            triage
        );
        // Purging the finding purges its triage.
        store.purge(100).await.unwrap();
        assert!(store.triage_of("fp").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn schedule_runs_are_upserted_and_forgotten() {
        let store = Store::open_in_memory().unwrap();
        assert!(store.schedule_runs().await.unwrap().is_empty());
        let ok = ScheduleRun {
            name: "daily".into(),
            last_run: 100,
            last_end: 90,
            outcome: "ok".into(),
            review_id: Some(7),
            error: None,
        };
        store.save_schedule_run(ok.clone()).await.unwrap();
        let failed = ScheduleRun {
            last_run: 200,
            outcome: "error".into(),
            error: Some("budget".into()),
            ..ok.clone()
        };
        store.save_schedule_run(failed.clone()).await.unwrap();
        assert_eq!(store.schedule_runs().await.unwrap(), vec![failed]);
        store.forget_schedule("daily").await.unwrap();
        assert!(store.schedule_runs().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ai_calls_are_journaled_totalled_and_purged() {
        let store = Store::open_in_memory().unwrap();
        let call = |at, outcome: &str, tokens| AiCallRecord {
            started_at: at,
            purpose: "triage".into(),
            trigger: "auto".into(),
            outcome: outcome.into(),
            input_tokens: tokens,
            output_tokens: tokens.map(|t| t / 10),
            ..AiCallRecord::default()
        };
        store
            .record_ai_call(call(10, "ok", Some(1000)))
            .await
            .unwrap();
        store.record_ai_call(call(20, "error", None)).await.unwrap();
        let id = store
            .record_ai_call(call(30, "skipped", None))
            .await
            .unwrap();
        let calls = store.ai_calls(10, 0).await.unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].id, id, "most recent first");
        assert_eq!(store.ai_calls(10, 15).await.unwrap().len(), 2);
        let totals = store.ai_call_totals(0).await.unwrap();
        assert_eq!(
            totals,
            AiCallTotals {
                calls: 3,
                errors: 1,
                skipped: 1,
                input_tokens: 1000,
                output_tokens: 100
            }
        );

        let review = store
            .save_log_review(25, &serde_json::json!({"summary": "quiet"}))
            .await
            .unwrap();
        let reviews = store.log_reviews(5).await.unwrap();
        assert_eq!(reviews[0]["id"], review);
        assert_eq!(reviews[0]["summary"], "quiet");

        store.purge(26).await.unwrap();
        assert_eq!(store.ai_calls(10, 0).await.unwrap().len(), 1);
        assert!(store.log_reviews(5).await.unwrap().is_empty());
    }
}
