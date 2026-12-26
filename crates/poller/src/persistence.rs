//! State persistence for cursors, cooldowns, and NoActivity states.

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use txwatch_config::AppConfig;
use txwatch_rules::{CooldownTracker, EscalationTracker, NewCallerTracker, NoActivityState};

/// Persisted state document containing cursors, cooldowns, escalations, and NoActivity states.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct StateDocument {
    #[serde(default)]
    pub cursors: HashMap<String, String>,
    #[serde(default)]
    pub cooldowns: HashMap<String, CooldownTracker>,
    /// Per-contract escalation trackers persisted across restarts (issue #588).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub escalations: HashMap<String, EscalationTracker>,
    /// NoActivity states keyed by contract name, then by stable rule identity.
    #[serde(default)]
    pub no_activity: HashMap<String, HashMap<String, NoActivityState>>,
    /// Persisted known callers for `NewCaller` rules, keyed by contract name (issue #580).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub known_callers: HashMap<String, NewCallerTracker>,
    /// Unix seconds of each contract's last successful poll, keyed by cursor
    /// key. Written at most once per [`POLL_HEARTBEAT_SECS`] per contract and
    /// read by `txwatch status` (#638).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub polled_at: HashMap<String, i64>,
    /// Last observed decoded/XDR storage values for `StorageChanged` rules,
    /// keyed by `<contract_id>:<durability>:<key>` (issue #576).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub storage_values: HashMap<String, String>,
    /// Active `TtlExpiring` alert state mapping `<contract_id>:<rule_index>`
    /// to the `liveUntilLedgerSeq` for which an alert was already emitted (issue #574).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub ttl_alert_state: HashMap<String, u32>,
}

/// How often a contract's `polled_at` is written to disk while nothing else
/// about it changes, so an idle instance does not rewrite the state file on
/// every poll.
pub const POLL_HEARTBEAT_SECS: i64 = 60;

impl StateDocument {
    pub fn from_cursors(cursors: HashMap<String, String>) -> Self {
        Self {
            cursors,
            ..Self::default()
        }
    }

    pub fn from_parts(
        cursors: HashMap<String, String>,
        cooldowns: HashMap<String, CooldownTracker>,
        no_activity: HashMap<String, HashMap<String, NoActivityState>>,
    ) -> Self {
        Self {
            cursors,
            cooldowns,
            escalations: HashMap::new(),
            no_activity,
            known_callers: HashMap::new(),
            polled_at: HashMap::new(),
            storage_values: HashMap::new(),
            ttl_alert_state: HashMap::new(),
        }
    }

    pub fn with_escalations(mut self, escalations: HashMap<String, EscalationTracker>) -> Self {
        self.escalations = escalations;
        self
    }
}

/// Another process holds the state lock (#441, #442). Returned (inside an
/// `anyhow::Error`) by [`acquire_state_lock`] so callers can tell "already
/// running" apart from I/O failures and report the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateLockHeld {
    /// The lock file.
    pub lock_path: PathBuf,
    /// PID recorded by the owner, when it could be read.
    pub pid: Option<u32>,
}

impl std::fmt::Display for StateLockHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.pid {
            Some(pid) => write!(
                f,
                "another TxWatch instance (pid {}) holds the state lock '{}'",
                pid,
                self.lock_path.display()
            ),
            None => write!(
                f,
                "another TxWatch instance holds the state lock '{}'",
                self.lock_path.display()
            ),
        }
    }
}

impl std::error::Error for StateLockHeld {}

/// An exclusive OS advisory lock on `<state path>.lock`, held for as long as
/// this value lives (#441). The lock is released by the OS when the handle is
/// closed — including when the process is killed — so a crash never leaves a
/// stale lock behind (#442). The file itself is never deleted: removing it
/// would let a new instance lock a fresh file while the old one still runs.
#[derive(Debug)]
pub struct StateLock {
    file: Option<fs::File>,
    path: Option<PathBuf>,
}

impl StateLock {
    /// The lock file, or `None` when no state path is configured.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Whether a lock is actually held (a state path is configured).
    pub fn is_held(&self) -> bool {
        self.file.is_some()
    }
}

/// Lock file for a state path: `<state path>.lock`.
pub fn state_lock_path(state_path: &str) -> PathBuf {
    PathBuf::from(format!("{}.lock", state_path))
}

fn read_lock_pid(lock_path: &Path) -> Option<u32> {
    fs::read_to_string(lock_path).ok()?.trim().parse().ok()
}

/// Take the instance lock for `state_path` (see [`AppConfig::state_path`]),
/// failing fast with [`StateLockHeld`] when another process holds it (#441).
/// The owning PID is written into the lock file for diagnostics (#442).
pub fn acquire_state_lock(state_path: Option<&str>) -> Result<StateLock> {
    use std::io::{Seek, SeekFrom, Write};

    let Some(state_path) = state_path else {
        return Ok(StateLock {
            file: None,
            path: None,
        });
    };
    let lock_path = state_lock_path(state_path);
    if let Some(parent) = lock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // Do not truncate before locking: the file may belong to a running owner.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("failed to open lock file '{}'", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            let pid = read_lock_pid(&lock_path);
            return Err(anyhow::Error::new(StateLockHeld { lock_path, pid }));
        }
        Err(fs::TryLockError::Error(e)) => {
            return Err(e).with_context(|| format!("failed to lock '{}'", lock_path.display()));
        }
    }
    file.set_len(0)
        .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
        .and_then(|()| writeln!(file, "{}", std::process::id()))
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed to record pid in '{}'", lock_path.display()))?;
    Ok(StateLock {
        file: Some(file),
        path: Some(lock_path),
    })
}

/// Parse a persisted state file. The legacy format is a flat
/// `{cursor_key: cursor}` map; the current format is a [`StateDocument`].
/// Every field of `StateDocument` is `#[serde(default)]`, so a legacy map
/// would parse as an empty document — try the flat map first (issue #375).
///
/// Shared between [`load_state`] and [`write_state_update_blocking`] so a
/// legacy file is never rewritten as empty when one cursor is updated
/// (issue #561).
fn parse_state_document(content: &str) -> StateDocument {
    if let Ok(cursors) = serde_json::from_str::<HashMap<String, String>>(content) {
        StateDocument::from_cursors(cursors)
    } else if let Ok(doc) = serde_json::from_str::<StateDocument>(content) {
        doc
    } else {
        StateDocument::default()
    }
}

pub fn load_state(cfg: &AppConfig) -> StateDocument {
    let Some(path) = state_path(cfg) else {
        return StateDocument::default();
    };
    let Ok(content) = fs::read_to_string(path) else {
        return StateDocument::default();
    };
    prune_state(cfg, parse_state_document(&content))
}

/// Prune persisted tracker entries whose rule no longer exists in the config.
pub fn prune_state(cfg: &AppConfig, mut doc: StateDocument) -> StateDocument {
    let mut valid_contracts: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut valid_rule_hashes: std::collections::HashSet<String> = std::collections::HashSet::new();
    for contract in &cfg.contracts {
        // Issue #375: state is keyed by cursor key, as the writer stores it.
        // Issue #604: cursor keys are derived from the network id, never from
        // a custom network's display `name`, so renaming a custom network does
        // not orphan its persisted cursors.
        valid_contracts.insert(contract.cursor_key());
        for rule in &contract.rules {
            valid_rule_hashes.insert(txwatch_rules::rule_identity(rule));
        }
    }

    doc.cooldowns.retain(|key, _| valid_contracts.contains(key));
    doc.escalations
        .retain(|key, _| valid_contracts.contains(key));
    doc.polled_at.retain(|key, _| valid_contracts.contains(key));

    doc.no_activity.retain(|contract, states| {
        if !valid_contracts.contains(contract) {
            return false;
        }
        states.retain(|hash, _| valid_rule_hashes.contains(hash));
        !states.is_empty()
    });

    doc
}

pub fn save_state(cfg: &AppConfig, doc: &StateDocument) -> Result<()> {
    let Some(path) = state_path(cfg) else {
        return Ok(());
    };
    write_state_blocking(Path::new(path), doc)
}

/// Write `doc` to `path` atomically and durably: a temp file in the same
/// directory is written and fsynced, then renamed over the target, and the
/// directory is fsynced so the rename itself survives a crash or power loss.
/// An interrupted write therefore leaves the previous file intact rather than
/// an empty or truncated one.
///
/// This is synchronous and must only be called from a blocking context.
pub fn write_state_blocking(path: &Path, doc: &StateDocument) -> Result<()> {
    use std::io::Write;

    let raw = serde_json::to_string_pretty(doc).context("failed to serialize state document")?;

    // Issue #444: use a unique temp file name to prevent collisions between
    // concurrent writers (async state writer, save_cursors, reload migration, etc.)
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory '{}'", parent.display()))?;

    let mut temp_file = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temp file in '{}'", parent.display()))?;

    temp_file
        .write_all(raw.as_bytes())
        .with_context(|| "failed to write temp state file")?;
    temp_file
        .as_file()
        .sync_all()
        .with_context(|| "failed to fsync temp state file")?;

    temp_file
        .persist(path)
        .with_context(|| format!("failed to rename state file to '{}'", path.display()))?;

    sync_parent_dir(path)?;
    Ok(())
}

/// Fsync the directory containing `path` so a preceding rename is durable.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("failed to fsync directory '{}'", dir.display()))
}

/// Directories cannot be opened for fsync on this platform; the rename is
/// already durable once it returns.
#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> Result<()> {
    Ok(())
}

/// Merge a single [`StateUpdate`] into the state document already on disk and
/// write the result atomically.
///
/// Synchronous counterpart of the background writer task; used by tests that
/// need an immediate durable write. Parses through [`parse_state_document`]
/// so a legacy flat cursor file keeps every other cursor on rewrite
/// (issue #561). `pub(crate)` because nothing outside this crate calls it —
/// the live path goes through [`StateHandle::send`].
pub(crate) fn write_state_update_blocking(path: &Path, update: &StateUpdate) -> Result<()> {
    let mut doc = fs::read_to_string(path)
        .map(|content| parse_state_document(&content))
        .unwrap_or_default();
    doc.cursors
        .insert(update.cursor_key.clone(), update.cursor.clone());
    doc.cooldowns
        .insert(update.cursor_key.clone(), update.cooldowns.clone());
    if !update.escalations.is_empty() {
        doc.escalations
            .insert(update.cursor_key.clone(), update.escalations.clone());
    }
    doc.no_activity
        .insert(update.cursor_key.clone(), update.no_activity.clone());
    write_state_blocking(path, &doc)
}

#[derive(Debug, Clone)]
pub struct StateUpdate {
    pub cursor_key: String,
    pub cursor: String,
    pub cooldowns: CooldownTracker,
    pub escalations: EscalationTracker,
    pub no_activity: HashMap<String, NoActivityState>,
}

/// Messages understood by the state writer task.
enum WriterMessage {
    /// Merge one contract's latest state into the document and write it.
    Update(StateUpdate),
    /// Replace the whole document (e.g. the full snapshot taken on shutdown
    /// or reload) and write it.
    Replace(StateDocument),
    /// Record a contract's successful poll at the given Unix time.
    Polled { cursor_key: String, at: i64 },
    /// Acknowledge once every earlier message has been written.
    Flush(tokio::sync::oneshot::Sender<()>),
    /// Stop after every earlier message has been written. Explicit, so
    /// shutdown does not depend on every `StateHandle` clone being dropped.
    Shutdown,
}

#[derive(Clone)]
pub struct StateHandle {
    sender: Option<tokio::sync::mpsc::UnboundedSender<WriterMessage>>,
}

impl StateHandle {
    pub fn send(&self, update: StateUpdate) {
        if let Some(s) = &self.sender {
            let _ = s.send(WriterMessage::Update(update));
        }
    }

    /// Replace the persisted document with `doc`. Issue #438: used for the
    /// shutdown/reload flush so cooldown and NoActivity state are written
    /// alongside every contract's cursor instead of being dropped.
    pub fn replace(&self, doc: StateDocument) {
        if let Some(s) = &self.sender {
            let _ = s.send(WriterMessage::Replace(doc));
        }
    }

    /// Record that the contract with `cursor_key` polled successfully at `at`
    /// (Unix seconds). Only written when the previous write for it is at least
    /// [`POLL_HEARTBEAT_SECS`] old, or alongside any other change.
    pub fn record_poll(&self, cursor_key: &str, at: i64) {
        if let Some(s) = &self.sender {
            let _ = s.send(WriterMessage::Polled {
                cursor_key: cursor_key.to_owned(),
                at,
            });
        }
    }

    /// Wait until every message sent before this call has been written.
    pub async fn flush(&self) {
        let Some(s) = &self.sender else { return };
        let (tx, rx) = tokio::sync::oneshot::channel();
        if s.send(WriterMessage::Flush(tx)).is_ok() {
            let _ = rx.await;
        }
    }
}

pub struct StateWriter {
    handle: StateHandle,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl StateWriter {
    pub fn handle(&self) -> StateHandle {
        self.handle.clone()
    }

    pub async fn shutdown(mut self) {
        if let Some(sender) = self.handle.sender.take() {
            let _ = sender.send(WriterMessage::Shutdown);
        }
        if let Some(join) = self.join_handle.take() {
            let _ = join.await;
        }
    }
}

/// The file the state document is read from and written to: `state_file`,
/// falling back to `cursor_file`. Loading and writing must agree on this.
///
/// Issue #603: the config layer resolves both paths relative to the config
/// file, so the values here are already absolute (or explicitly relative to
/// the working directory when the user wrote them that way). No further
/// resolution happens in this module.
pub fn state_path(cfg: &AppConfig) -> Option<&str> {
    cfg.state_file.as_deref().or(cfg.cursor_file.as_deref())
}

/// Spawn the single task that owns writes to `state_path`.
///
/// Issue #439: the writer starts from `initial` (the document loaded at
/// startup) rather than an empty document, so the first write after startup
/// keeps every other contract's saved cursor, cooldowns and NoActivity state.
pub fn spawn_state_writer(state_path: Option<&str>, initial: StateDocument) -> StateWriter {
    let Some(path_str) = state_path else {
        return StateWriter {
            handle: StateHandle { sender: None },
            join_handle: None,
        };
    };
    let path = PathBuf::from(path_str);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WriterMessage>();
    let join = tokio::spawn(async move {
        let mut current_doc = initial;
        // When each contract's `polled_at` was last written to disk.
        let mut polled_written: HashMap<String, i64> = current_doc.polled_at.clone();
        while let Some(message) = rx.recv().await {
            match message {
                WriterMessage::Update(update) => {
                    current_doc
                        .cursors
                        .insert(update.cursor_key.clone(), update.cursor);
                    current_doc
                        .cooldowns
                        .insert(update.cursor_key.clone(), update.cooldowns);
                    if !update.escalations.is_empty() {
                        current_doc
                            .escalations
                            .insert(update.cursor_key.clone(), update.escalations);
                    }
                    current_doc
                        .no_activity
                        .insert(update.cursor_key, update.no_activity);
                }
                WriterMessage::Replace(mut doc) => {
                    // Snapshots are built from cursors, cooldowns and
                    // NoActivity state only; keep the poll times.
                    for (key, at) in std::mem::take(&mut current_doc.polled_at) {
                        doc.polled_at.entry(key).or_insert(at);
                    }
                    current_doc = doc;
                }
                WriterMessage::Polled { cursor_key, at } => {
                    current_doc.polled_at.insert(cursor_key.clone(), at);
                    let recent = polled_written
                        .get(&cursor_key)
                        .is_some_and(|written| at.saturating_sub(*written) < POLL_HEARTBEAT_SECS);
                    if recent {
                        continue;
                    }
                }
                WriterMessage::Flush(ack) => {
                    let _ = ack.send(());
                    continue;
                }
                WriterMessage::Shutdown => break,
            }
            // #446: write off the async workers; #445: never drop errors silently.
            polled_written.clone_from(&current_doc.polled_at);
            let doc = current_doc.clone();
            let target = path.clone();
            match tokio::task::spawn_blocking(move || write_state_blocking(&target, &doc)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(path = %path.display(), error = ?e, "failed to persist state")
                }
                Err(e) => tracing::error!(error = ?e, "state writer task panicked"),
            }
        }
    });
    StateWriter {
        handle: StateHandle { sender: Some(tx) },
        join_handle: Some(join),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state_path(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "txwatch_persistence_{}_{}_{}.json",
            name,
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_file(&path);
        path
    }

    fn read_doc(path: &Path) -> StateDocument {
        serde_json::from_str(&fs::read_to_string(path).expect("state file written"))
            .expect("state file is a StateDocument")
    }

    fn update(key: &str, cursor: &str) -> StateUpdate {
        StateUpdate {
            cursor_key: key.into(),
            cursor: cursor.into(),
            cooldowns: CooldownTracker::new(),
            escalations: EscalationTracker::new(),
            no_activity: HashMap::new(),
        }
    }

    /// Issue #439: with several contracts on disk, the first write after
    /// startup must not drop the contracts that have not advanced yet, even
    /// when the process then crashes without a graceful shutdown.
    #[tokio::test]
    async fn writer_keeps_every_contract_cursor_across_a_crash() {
        let path = temp_state_path("multi_contract_crash");
        let mut loaded = StateDocument::default();
        for (key, cursor) in [
            ("testnet:A", "100"),
            ("testnet:B", "200"),
            ("mainnet:C", "300"),
        ] {
            loaded.cursors.insert(key.into(), cursor.into());
        }
        let mut cooldowns = CooldownTracker::new();
        cooldowns.check("B", "AnyTransaction", 3600, chrono::Utc::now());
        loaded.cooldowns.insert("testnet:B".into(), cooldowns);
        loaded.no_activity.insert(
            "mainnet:C".into(),
            HashMap::from([("rule".to_string(), NoActivityState::default())]),
        );
        write_state_blocking(&path, &loaded).unwrap();

        let writer = spawn_state_writer(path.to_str(), loaded.clone());
        let handle = writer.handle();
        // Only contract A advances before the "crash".
        handle.send(update("testnet:A", "150"));
        handle.flush().await;
        // Crash: the writer task is torn down without a graceful shutdown.
        if let Some(join) = writer.join_handle.as_ref() {
            join.abort();
        }

        let on_disk = read_doc(&path);
        assert_eq!(
            on_disk.cursors.get("testnet:A").map(String::as_str),
            Some("150")
        );
        assert_eq!(
            on_disk.cursors.get("testnet:B").map(String::as_str),
            Some("200")
        );
        assert_eq!(
            on_disk.cursors.get("mainnet:C").map(String::as_str),
            Some("300")
        );
        assert!(
            on_disk.cooldowns.contains_key("testnet:B"),
            "B's cooldowns lost"
        );
        assert!(
            on_disk.no_activity.contains_key("mainnet:C"),
            "C's NoActivity lost"
        );
        let _ = fs::remove_file(&path);
    }

    /// `replace` swaps the whole document and later updates build on it.
    #[tokio::test]
    async fn writer_replace_then_update_keeps_the_replaced_document() {
        let path = temp_state_path("replace");
        let writer = spawn_state_writer(path.to_str(), StateDocument::default());
        let handle = writer.handle();

        let mut full = StateDocument::default();
        full.cursors.insert("testnet:A".into(), "1".into());
        full.cursors.insert("testnet:B".into(), "2".into());
        handle.replace(full);
        handle.send(update("testnet:B", "3"));
        writer.shutdown().await;

        let on_disk = read_doc(&path);
        assert_eq!(
            on_disk.cursors.get("testnet:A").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            on_disk.cursors.get("testnet:B").map(String::as_str),
            Some("3")
        );
        let _ = fs::remove_file(&path);
    }

    /// `flush` returns only after earlier messages are on disk.
    #[tokio::test]
    async fn flush_waits_for_pending_writes() {
        let path = temp_state_path("flush");
        let writer = spawn_state_writer(path.to_str(), StateDocument::default());
        let handle = writer.handle();
        for i in 0..50 {
            handle.send(update("testnet:A", &i.to_string()));
        }
        handle.flush().await;
        assert_eq!(
            read_doc(&path).cursors.get("testnet:A").map(String::as_str),
            Some("49")
        );
        writer.shutdown().await;
        let _ = fs::remove_file(&path);
    }

    /// Without a state path the writer is a no-op and `flush` still returns.
    #[tokio::test]
    async fn writer_without_path_is_a_no_op() {
        let writer = spawn_state_writer(None, StateDocument::default());
        let handle = writer.handle();
        handle.send(update("testnet:A", "1"));
        handle.flush().await;
        writer.shutdown().await;
    }

    /// Shutdown completes even while other `StateHandle` clones are alive
    /// (the reload loop keeps one for the whole run).
    #[tokio::test]
    async fn shutdown_does_not_wait_for_outstanding_handles() {
        let path = temp_state_path("shutdown");
        let writer = spawn_state_writer(path.to_str(), StateDocument::default());
        let outstanding = writer.handle();
        outstanding.send(update("testnet:A", "9"));
        tokio::time::timeout(std::time::Duration::from_secs(5), writer.shutdown())
            .await
            .expect("shutdown hung while a handle clone was alive");
        assert_eq!(
            read_doc(&path).cursors.get("testnet:A").map(String::as_str),
            Some("9")
        );
        drop(outstanding);
        let _ = fs::remove_file(&path);
    }

    /// Issue #561: `write_state_update_blocking` must not drop other cursors
    /// when the file on disk is a legacy flat `{contract_key: cursor}` map.
    /// Every field of `StateDocument` is `#[serde(default)]`, so a naive
    /// `serde_json::from_str::<StateDocument>` on the legacy map parses as an
    /// empty document and the rewrite loses every cursor but the one being
    /// updated.
    #[test]
    fn write_state_update_blocking_preserves_cursors_in_a_legacy_file() {
        let path = temp_state_path("legacy_update");
        // Legacy format: a bare map, no `version`, no `contracts` wrapper.
        let legacy = serde_json::json!({
            "testnet:A": "100",
            "testnet:B": "200",
            "mainnet:C": "300",
        });
        fs::write(&path, legacy.to_string()).unwrap();

        // Confirm the file really is the legacy shape, not a StateDocument
        // that happens to serialize flat — guards the test from silently
        // passing if the on-disk format ever changes.
        assert!(
            serde_json::from_str::<StateDocument>(&legacy.to_string()).is_ok(),
            "legacy map must parse as a StateDocument for this test to be meaningful",
        );
        assert!(
            serde_json::from_str::<HashMap<String, String>>(&legacy.to_string()).is_ok(),
            "legacy map must parse as a flat cursor map",
        );

        // Update one contract's cursor through the blocking helper.
        write_state_update_blocking(&path, &update("testnet:A", "150")).unwrap();

        let on_disk = read_doc(&path);
        assert_eq!(
            on_disk.cursors.get("testnet:A").map(String::as_str),
            Some("150"),
            "the updated cursor must be written",
        );
        assert_eq!(
            on_disk.cursors.get("testnet:B").map(String::as_str),
            Some("200"),
            "legacy cursor for B must survive the rewrite",
        );
        assert_eq!(
            on_disk.cursors.get("mainnet:C").map(String::as_str),
            Some("300"),
            "legacy cursor for C must survive the rewrite",
        );

        // A fresh load must see every cursor, migrated into StateDocument
        // form (a reload after this update is the common path).
        let reloaded = parse_state_document(&fs::read_to_string(&path).unwrap());
        assert_eq!(
            reloaded.cursors.len(),
            3,
            "reloading the rewritten file must keep every contract's cursor",
        );

        let _ = fs::remove_file(&path);
    }
}

#[cfg(test)]
mod state_lock_tests {
    use super::*;
    use std::collections::HashMap;

    fn temp_path(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "txwatch_persist_{}_{}_{}",
            name,
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(state_lock_path(path.to_str().unwrap()));
        path
    }

    fn cfg_with(cursor_file: Option<&Path>, state_file: Option<&Path>) -> AppConfig {
        AppConfig {
            cursor_file: cursor_file.map(|p| p.display().to_string()),
            state_file: state_file.map(|p| p.display().to_string()),
            ..AppConfig::default()
        }
    }

    fn doc_with_cursor(key: &str, cursor: &str) -> StateDocument {
        StateDocument::from_cursors(HashMap::from([(key.to_string(), cursor.to_string())]))
    }

    // ── #440: one state path for loading, saving, writing and locking ─────────

    #[test]
    fn state_path_prefers_state_file_and_falls_back_to_cursor_file() {
        let cursor = Path::new("/tmp/cursors.json");
        let state = Path::new("/tmp/state.json");
        assert_eq!(cfg_with(None, None).state_path(), None);
        assert_eq!(
            cfg_with(Some(cursor), None).state_path(),
            Some("/tmp/cursors.json")
        );
        assert_eq!(
            cfg_with(None, Some(state)).state_path(),
            Some("/tmp/state.json")
        );
        assert_eq!(
            cfg_with(Some(cursor), Some(state)).state_path(),
            Some("/tmp/state.json")
        );
    }

    #[tokio::test]
    async fn writer_and_loader_agree_for_every_setting_combination() {
        for (name, use_cursor, use_state) in [
            ("cursor_only", true, false),
            ("state_only", false, true),
            ("both", true, true),
        ] {
            let cursor_file = temp_path(&format!("{name}_cursor"));
            let state_file = temp_path(&format!("{name}_state"));
            let cfg = cfg_with(
                use_cursor.then_some(cursor_file.as_path()),
                use_state.then_some(state_file.as_path()),
            );
            let expected_file = if use_state { &state_file } else { &cursor_file };

            // What the writer task persists is what the next start loads.
            let writer = spawn_state_writer(cfg.state_path(), StateDocument::default());
            writer.handle().send(StateUpdate {
                cursor_key: "testnet:C1".into(),
                cursor: "4242".into(),
                cooldowns: Default::default(),
                escalations: Default::default(),
                no_activity: Default::default(),
            });
            writer.shutdown().await;

            assert!(
                expected_file.exists(),
                "{name}: state written to the wrong file"
            );
            if use_state && use_cursor {
                assert!(
                    !cursor_file.exists(),
                    "{name}: wrote to cursor_file instead of state_file"
                );
            }
            assert_eq!(
                load_state(&cfg)
                    .cursors
                    .get("testnet:C1")
                    .map(String::as_str),
                Some("4242"),
                "{name}: state written but not restored"
            );

            // save_state and the lock use the same path too.
            save_state(&cfg, &doc_with_cursor("testnet:C1", "5000")).unwrap();
            assert_eq!(
                load_state(&cfg)
                    .cursors
                    .get("testnet:C1")
                    .map(String::as_str),
                Some("5000")
            );
            let lock = acquire_state_lock(cfg.state_path()).unwrap();
            assert_eq!(
                lock.path(),
                Some(state_lock_path(expected_file.to_str().unwrap()).as_path())
            );
            drop(lock);

            for p in [&cursor_file, &state_file] {
                let _ = fs::remove_file(p);
                let _ = fs::remove_file(state_lock_path(p.to_str().unwrap()));
            }
        }
    }

    #[test]
    fn no_state_path_means_no_lock_and_no_file() {
        let lock = acquire_state_lock(None).unwrap();
        assert!(!lock.is_held());
        assert_eq!(lock.path(), None);
    }

    // ── #441: the lock is a real OS lock ──────────────────────────────────────

    #[test]
    fn second_acquire_fails_fast_while_the_lock_is_held() {
        let state = temp_path("held");
        let first = acquire_state_lock(state.to_str()).unwrap();
        assert!(first.is_held());

        let err = acquire_state_lock(state.to_str()).unwrap_err();
        let held = err
            .downcast_ref::<StateLockHeld>()
            .expect("a held lock is reported as StateLockHeld");
        assert_eq!(held.lock_path, state_lock_path(state.to_str().unwrap()));
        assert!(err.to_string().contains("holds the state lock"));

        drop(first);
        // Released on drop: the next instance gets it.
        let again = acquire_state_lock(state.to_str()).unwrap();
        assert!(again.is_held());
        drop(again);
        let _ = fs::remove_file(state_lock_path(state.to_str().unwrap()));
    }

    #[test]
    fn dropping_the_lock_does_not_delete_the_lock_file() {
        let state = temp_path("keep_file");
        let lock_file = state_lock_path(state.to_str().unwrap());
        drop(acquire_state_lock(state.to_str()).unwrap());
        assert!(
            lock_file.exists(),
            "deleting the lock file lets a new instance lock a fresh file while another runs"
        );
        let _ = fs::remove_file(lock_file);
    }

    // ── #442: owner PID and stale lock files ──────────────────────────────────

    #[test]
    fn owner_pid_is_written_to_the_lock_file() {
        let state = temp_path("pid");
        let lock = acquire_state_lock(state.to_str()).unwrap();
        // Windows locks block reads through other handles, so read it back
        // only where the advisory lock allows it.
        #[cfg(unix)]
        {
            let raw = fs::read_to_string(lock.path().unwrap()).unwrap();
            assert_eq!(raw.trim(), std::process::id().to_string());
            let err = acquire_state_lock(state.to_str()).unwrap_err();
            let held = err.downcast_ref::<StateLockHeld>().unwrap();
            assert_eq!(held.pid, Some(std::process::id()));
            assert!(err
                .to_string()
                .contains(&format!("pid {}", std::process::id())));
        }
        drop(lock);
        #[cfg(not(unix))]
        {
            let raw = fs::read_to_string(state_lock_path(state.to_str().unwrap())).unwrap();
            assert_eq!(raw.trim(), std::process::id().to_string());
        }
        let _ = fs::remove_file(state_lock_path(state.to_str().unwrap()));
    }

    #[test]
    fn a_stale_lock_file_left_by_a_crash_does_not_block() {
        let state = temp_path("stale");
        let lock_file = state_lock_path(state.to_str().unwrap());
        // A crashed instance leaves its file (with its PID) but no OS lock.
        fs::write(&lock_file, "999999\n").unwrap();

        let lock = acquire_state_lock(state.to_str()).expect("stale lock file must not block");
        assert!(lock.is_held());
        drop(lock);
        let raw = fs::read_to_string(&lock_file).unwrap();
        assert_eq!(
            raw.trim(),
            std::process::id().to_string(),
            "pid is replaced by the new owner"
        );
        let _ = fs::remove_file(lock_file);
    }
}