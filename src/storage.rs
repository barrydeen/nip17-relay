use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, TransactionBehavior};

use crate::nostr::{Event, Filter, KIND_DM_RELAY_LIST, KIND_GIFT_WRAP};
use crate::policy::{EventStore, SaveOutcome, StoreError, WotCacheSnapshot};

const WOT_META_REFRESHED_AT_KEY: &str = "refreshed_at_unix";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    tags_json TEXT NOT NULL,
    content TEXT NOT NULL,
    sig TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_tags (
    event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    tag_name TEXT NOT NULL,
    tag_value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_kind_created_id
    ON events(kind, created_at DESC, id ASC);

CREATE INDEX IF NOT EXISTS idx_events_pubkey_kind_created
    ON events(pubkey, kind, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_event_tags_name_value_event
    ON event_tags(tag_name, tag_value, event_id);

CREATE INDEX IF NOT EXISTS idx_event_tags_event_id
    ON event_tags(event_id);

CREATE TABLE IF NOT EXISTS wot_cache (
    pubkey TEXT PRIMARY KEY,
    hop INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS wot_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

/// SQLite-backed implementation of [`EventStore`].
///
/// Wraps a `rusqlite::Connection` behind `Arc<Mutex<_>>` and executes all
/// database operations on Tokio's blocking thread pool via `spawn_blocking`.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

impl SqliteStore {
    /// Open (or create) a SQLite database at `path`, configuring WAL mode and schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    StoreError::Database(format!(
                        "failed to create database directory {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        let conn = Connection::open(path_ref)?;
        Self::init_connection(conn, true)
    }

    /// Open an isolated in-memory SQLite database (primarily for tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn, false)
    }

    fn init_connection(conn: Connection, enable_wal: bool) -> Result<Self, StoreError> {
        if enable_wal {
            conn.execute_batch("PRAGMA journal_mode = WAL;")?;
        }
        conn.execute_batch(
            "PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn run_blocking<F, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| StoreError::Internal("sqlite mutex poisoned".into()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| StoreError::Internal(format!("sqlite blocking task failed: {e}")))?
    }
}

fn is_indexable_tag(tag: &[String]) -> bool {
    tag.len() >= 2 && tag[0].len() == 1 && tag[0].is_ascii()
}

fn insert_event_and_tags(
    tx: &rusqlite::Transaction<'_>,
    event: &Event,
) -> Result<(), StoreError> {
    let tags_json = serde_json::to_string(&event.tags)?;
    let raw_json = serde_json::to_string(event)?;

    tx.execute(
        "INSERT INTO events (id, pubkey, created_at, kind, tags_json, content, sig, raw_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            &event.id,
            &event.pubkey,
            event.created_at,
            i64::from(event.kind),
            &tags_json,
            &event.content,
            &event.sig,
            &raw_json,
        ],
    )?;

    let mut seen_tags: HashSet<(&str, &str)> = HashSet::new();
    let mut tag_stmt = tx.prepare_cached(
        "INSERT INTO event_tags (event_id, tag_name, tag_value) VALUES (?1, ?2, ?3)",
    )?;

    for tag in &event.tags {
        if is_indexable_tag(tag) {
            let name = tag[0].as_str();
            let value = tag[1].as_str();
            if seen_tags.insert((name, value)) {
                tag_stmt.execute(params![&event.id, name, value])?;
            }
        }
    }

    Ok(())
}

fn save_event_sync(conn: &mut Connection, event: &Event) -> Result<SaveOutcome, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let already_exists = tx
        .query_row(
            "SELECT 1 FROM events WHERE id = ?1 LIMIT 1",
            params![&event.id],
            |_| Ok(()),
        )
        .optional()?
        .is_some();

    if already_exists {
        return Ok(SaveOutcome::Duplicate);
    }

    if event.kind == KIND_DM_RELAY_LIST {
        let mut should_keep_existing = false;
        let mut had_existing = false;

        {
            let mut stmt = tx.prepare_cached(
                "SELECT id, created_at FROM events WHERE pubkey = ?1 AND kind = ?2",
            )?;
            let mut rows = stmt.query(params![&event.pubkey, i64::from(KIND_DM_RELAY_LIST)])?;

            while let Some(row) = rows.next()? {
                had_existing = true;
                let existing_id: String = row.get(0)?;
                let existing_created_at: i64 = row.get(1)?;

                // NIP-01 replaceable semantics: keep newest created_at;
                // on timestamp tie, keep lowest lexicographical id.
                if existing_created_at > event.created_at
                    || (existing_created_at == event.created_at
                        && existing_id.as_str() <= event.id.as_str())
                {
                    should_keep_existing = true;
                    break;
                }
            }
        }

        if should_keep_existing {
            return Ok(SaveOutcome::Duplicate);
        }

        let deleted = if had_existing {
            tx.execute(
                "DELETE FROM events WHERE pubkey = ?1 AND kind = ?2",
                params![&event.pubkey, i64::from(KIND_DM_RELAY_LIST)],
            )?
        } else {
            0
        };

        insert_event_and_tags(&tx, event)?;
        tx.commit()?;

        return Ok(if deleted > 0 {
            SaveOutcome::Replaced
        } else {
            SaveOutcome::Saved
        });
    }

    insert_event_and_tags(&tx, event)?;
    tx.commit()?;
    Ok(SaveOutcome::Saved)
}

fn append_in_clause(
    sql: &mut String,
    params: &mut Vec<Value>,
    column: &str,
    values: impl IntoIterator<Item = Value>,
) {
    sql.push_str(column);
    sql.push_str(" IN (");
    let mut first = true;
    for val in values {
        if !first {
            sql.push_str(", ");
        }
        first = false;
        sql.push('?');
        params.push(val);
    }
    sql.push(')');
}

fn filter_cannot_match(filter: &Filter) -> bool {
    if let Some(ids) = &filter.ids {
        if ids.is_empty() {
            return true;
        }
    }
    if let Some(authors) = &filter.authors {
        if authors.is_empty() {
            return true;
        }
    }
    if let Some(kinds) = &filter.kinds {
        if kinds.is_empty() {
            return true;
        }
    }
    if let (Some(since), Some(until)) = (filter.since, filter.until) {
        if since > until {
            return true;
        }
    }
    for (_tag_name, wanted_values) in filter.tag_filters() {
        if wanted_values.is_empty() {
            return true;
        }
    }
    false
}

fn passes_gift_wrap_invariant(event: &Event, gift_wrap_recipient_only: Option<&str>) -> bool {
    if event.kind != KIND_GIFT_WRAP {
        return true;
    }
    match gift_wrap_recipient_only {
        None => false,
        Some(recipient_pk) => event.p_tags().contains(&recipient_pk),
    }
}

fn query_single_filter(
    conn: &Connection,
    filter: &Filter,
    max_limit: usize,
    gift_wrap_recipient_only: Option<&str>,
) -> Result<Vec<Event>, StoreError> {
    let eff_limit = filter.limit.map_or(max_limit, |l| l.min(max_limit));
    if eff_limit == 0 || filter_cannot_match(filter) {
        return Ok(Vec::new());
    }

    let mut sql = String::from("SELECT e.raw_json FROM events e WHERE 1 = 1");
    let mut query_params: Vec<Value> = Vec::new();

    // CRITICAL SECURITY INVARIANT enforced at SQL level:
    // - None => NEVER return kind 1059 events.
    // - Some(pk) => any kind 1059 event MUST have a `p` tag equal to `pk`.
    match gift_wrap_recipient_only {
        None => {
            sql.push_str(" AND e.kind != ?");
            query_params.push(Value::Integer(i64::from(KIND_GIFT_WRAP)));
        }
        Some(recipient_pk) => {
            sql.push_str(
                " AND (e.kind != ? OR EXISTS (\
                 SELECT 1 FROM event_tags gw_t \
                 WHERE gw_t.event_id = e.id AND gw_t.tag_name = 'p' AND gw_t.tag_value = ?\
                 ))",
            );
            query_params.push(Value::Integer(i64::from(KIND_GIFT_WRAP)));
            query_params.push(Value::Text(recipient_pk.to_string()));
        }
    }

    if let Some(ids) = &filter.ids {
        sql.push_str(" AND ");
        append_in_clause(
            &mut sql,
            &mut query_params,
            "e.id",
            ids.iter().cloned().map(Value::Text),
        );
    }

    if let Some(authors) = &filter.authors {
        sql.push_str(" AND ");
        append_in_clause(
            &mut sql,
            &mut query_params,
            "e.pubkey",
            authors.iter().cloned().map(Value::Text),
        );
    }

    if let Some(kinds) = &filter.kinds {
        sql.push_str(" AND ");
        append_in_clause(
            &mut sql,
            &mut query_params,
            "e.kind",
            kinds.iter().map(|&k| Value::Integer(i64::from(k))),
        );
    }

    if let Some(since) = filter.since {
        sql.push_str(" AND e.created_at >= ?");
        query_params.push(Value::Integer(since));
    }

    if let Some(until) = filter.until {
        sql.push_str(" AND e.created_at <= ?");
        query_params.push(Value::Integer(until));
    }

    for (idx, (tag_name, wanted_values)) in filter.tag_filters().enumerate() {
        let alias = format!("t_{idx}");
        sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM event_tags {alias} WHERE {alias}.event_id = e.id AND {alias}.tag_name = ? AND "
        ));
        query_params.push(Value::Text(tag_name.to_string()));
        append_in_clause(
            &mut sql,
            &mut query_params,
            &format!("{alias}.tag_value"),
            wanted_values.iter().cloned().map(Value::Text),
        );
        sql.push(')');
    }

    sql.push_str(" ORDER BY e.created_at DESC, e.id ASC LIMIT ?");
    let limit_i64 = i64::try_from(eff_limit).unwrap_or(i64::MAX);
    query_params.push(Value::Integer(limit_i64));

    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(query_params))?;

    let mut events = Vec::new();
    while let Some(row) = rows.next()? {
        let raw_json: String = row.get(0)?;
        let event: Event = serde_json::from_str(&raw_json)?;

        // Defense-in-depth verification in Rust in addition to SQL filtering.
        if !passes_gift_wrap_invariant(&event, gift_wrap_recipient_only) {
            continue;
        }
        if !filter.matches(&event) {
            continue;
        }
        events.push(event);
    }

    Ok(events)
}

fn query_events_sync(
    conn: &mut Connection,
    filters: &[Filter],
    max_limit: usize,
    gift_wrap_recipient_only: Option<&str>,
) -> Result<Vec<Event>, StoreError> {
    if filters.is_empty() || max_limit == 0 {
        return Ok(Vec::new());
    }

    let tx = conn.transaction()?;
    let mut dedup: HashMap<String, Event> = HashMap::new();

    for filter in filters {
        let matched = query_single_filter(&tx, filter, max_limit, gift_wrap_recipient_only)?;
        for event in matched {
            dedup.entry(event.id.clone()).or_insert(event);
        }
    }

    let mut results: Vec<Event> = dedup.into_values().collect();
    results.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(results)
}

fn load_wot_cache_sync(conn: &mut Connection) -> Result<Option<WotCacheSnapshot>, StoreError> {
    let tx = conn.transaction()?;

    let refreshed_str: Option<String> = tx
        .query_row(
            "SELECT value FROM wot_meta WHERE key = ?1",
            params![WOT_META_REFRESHED_AT_KEY],
            |row| row.get(0),
        )
        .optional()?;

    let Some(refreshed_str) = refreshed_str else {
        return Ok(None);
    };

    let refreshed_at_unix = refreshed_str.parse::<i64>().map_err(|e| {
        StoreError::InvalidData(format!("invalid refreshed_at_unix in wot_meta: {e}"))
    })?;

    let mut pubkeys_by_hop = HashMap::new();
    {
        let mut stmt = tx.prepare_cached("SELECT pubkey, hop FROM wot_cache")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let pubkey: String = row.get(0)?;
            let hop_raw: i64 = row.get(1)?;
            let hop = u8::try_from(hop_raw)
                .map_err(|e| StoreError::InvalidData(format!("invalid wot hop {hop_raw}: {e}")))?;
            pubkeys_by_hop.insert(pubkey, hop);
        }
    }

    Ok(Some(WotCacheSnapshot {
        pubkeys_by_hop,
        refreshed_at_unix,
    }))
}

fn save_wot_cache_sync(
    conn: &mut Connection,
    snapshot: &WotCacheSnapshot,
) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    tx.execute("DELETE FROM wot_cache", [])?;
    {
        let mut stmt =
            tx.prepare_cached("INSERT INTO wot_cache (pubkey, hop) VALUES (?1, ?2)")?;
        for (pubkey, &hop) in &snapshot.pubkeys_by_hop {
            stmt.execute(params![pubkey, i64::from(hop)])?;
        }
    }

    tx.execute(
        "INSERT INTO wot_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![
            WOT_META_REFRESHED_AT_KEY,
            snapshot.refreshed_at_unix.to_string()
        ],
    )?;

    tx.commit()?;
    Ok(())
}

#[async_trait]
impl EventStore for SqliteStore {
    async fn save_event(&self, event: &Event) -> Result<SaveOutcome, StoreError> {
        let event_owned = event.clone();
        self.run_blocking(move |conn| save_event_sync(conn, &event_owned))
            .await
    }

    async fn query_events(
        &self,
        filters: &[Filter],
        max_limit: usize,
        gift_wrap_recipient_only: Option<&str>,
    ) -> Result<Vec<Event>, StoreError> {
        let filters_owned = filters.to_vec();
        let recipient_owned = gift_wrap_recipient_only.map(ToOwned::to_owned);
        self.run_blocking(move |conn| {
            query_events_sync(conn, &filters_owned, max_limit, recipient_owned.as_deref())
        })
        .await
    }

    async fn load_wot_cache(&self) -> Result<Option<WotCacheSnapshot>, StoreError> {
        self.run_blocking(load_wot_cache_sync).await
    }

    async fn save_wot_cache(&self, snapshot: &WotCacheSnapshot) -> Result<(), StoreError> {
        let snapshot_owned = snapshot.clone();
        self.run_blocking(move |conn| save_wot_cache_sync(conn, &snapshot_owned))
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;

    use super::*;
    use crate::nostr::{generate_keypair, sign_event};

    #[tokio::test]
    async fn save_and_duplicate_regular_event() {
        let store = SqliteStore::open_in_memory().unwrap();
        let (ephemeral_sk, _) = generate_keypair();
        let (_, alice_pk) = generate_keypair();

        let gw = sign_event(
            &ephemeral_sk,
            1_700_000_000,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), alice_pk.clone()]],
            "ciphertext",
        )
        .unwrap();

        assert_eq!(store.save_event(&gw).await.unwrap(), SaveOutcome::Saved);
        assert_eq!(store.save_event(&gw).await.unwrap(), SaveOutcome::Duplicate);

        let rows = store
            .query_events(&[Filter::default()], 100, Some(&alice_pk))
            .await
            .unwrap();
        assert_eq!(rows, vec![gw]);
    }

    #[tokio::test]
    async fn dm_relay_list_replaceable_semantics() {
        let store = SqliteStore::open_in_memory().unwrap();
        let (alice_sk, alice_pk) = generate_keypair();
        let (bob_sk, bob_pk) = generate_keypair();

        let ev_t100 = sign_event(
            &alice_sk,
            100,
            KIND_DM_RELAY_LIST,
            vec![
                vec!["relay".into(), "wss://old.example.com".into()],
                vec!["t".into(), "v1-tag".into()],
            ],
            "v1",
        )
        .unwrap();
        let ev_t200 = sign_event(
            &alice_sk,
            200,
            KIND_DM_RELAY_LIST,
            vec![
                vec!["relay".into(), "wss://new.example.com".into()],
                vec!["t".into(), "v2-tag".into()],
            ],
            "v2",
        )
        .unwrap();
        let ev_t150 = sign_event(
            &alice_sk,
            150,
            KIND_DM_RELAY_LIST,
            vec![vec!["relay".into(), "wss://stale.example.com".into()]],
            "stale",
        )
        .unwrap();
        let bob_ev = sign_event(
            &bob_sk,
            100,
            KIND_DM_RELAY_LIST,
            vec![vec!["relay".into(), "wss://bob.example.com".into()]],
            "bob",
        )
        .unwrap();

        // Initial save
        assert_eq!(
            store.save_event(&ev_t100).await.unwrap(),
            SaveOutcome::Saved
        );
        // Exact duplicate
        assert_eq!(
            store.save_event(&ev_t100).await.unwrap(),
            SaveOutcome::Duplicate
        );
        // Newer replaces older
        assert_eq!(
            store.save_event(&ev_t200).await.unwrap(),
            SaveOutcome::Replaced
        );
        // Older is ignored
        assert_eq!(
            store.save_event(&ev_t150).await.unwrap(),
            SaveOutcome::Duplicate
        );
        // Another pubkey's kind 10050 is independent
        assert_eq!(store.save_event(&bob_ev).await.unwrap(), SaveOutcome::Saved);

        // Verify ON DELETE CASCADE removed old event_tags from replaced event
        let old_tag_count: i64 = store
            .run_blocking({
                let old_id = ev_t100.id.clone();
                move |conn| {
                    let count: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM event_tags WHERE event_id = ?1",
                        params![old_id],
                        |row| row.get(0),
                    )?;
                    Ok(count)
                }
            })
            .await
            .unwrap();
        assert_eq!(old_tag_count, 0);

        let alice_rows = store
            .query_events(
                &[Filter {
                    authors: Some(vec![alice_pk.clone()]),
                    kinds: Some(vec![KIND_DM_RELAY_LIST]),
                    ..Default::default()
                }],
                100,
                None,
            )
            .await
            .unwrap();
        assert_eq!(alice_rows, vec![ev_t200.clone()]);

        // Same-timestamp tie-break: lowest lexicographical id wins.
        let mut tie_a = sign_event(&alice_sk, 300, KIND_DM_RELAY_LIST, vec![], "tie-1").unwrap();
        let mut tie_b = sign_event(&alice_sk, 300, KIND_DM_RELAY_LIST, vec![], "tie-2").unwrap();
        if tie_a.id > tie_b.id {
            std::mem::swap(&mut tie_a, &mut tie_b);
        }
        assert!(tie_a.id < tie_b.id);

        // Save higher id first (replaces t200)
        assert_eq!(
            store.save_event(&tie_b).await.unwrap(),
            SaveOutcome::Replaced
        );
        // Lower id with same timestamp MUST replace higher id
        assert_eq!(
            store.save_event(&tie_a).await.unwrap(),
            SaveOutcome::Replaced
        );
        // Re-submitting higher id with same timestamp MUST be ignored
        assert_eq!(
            store.save_event(&tie_b).await.unwrap(),
            SaveOutcome::Duplicate
        );

        let alice_rows = store
            .query_events(
                &[Filter {
                    authors: Some(vec![alice_pk]),
                    kinds: Some(vec![KIND_DM_RELAY_LIST]),
                    ..Default::default()
                }],
                100,
                None,
            )
            .await
            .unwrap();
        assert_eq!(alice_rows, vec![tie_a]);

        // Bob's event is still untouched
        let bob_rows = store
            .query_events(
                &[Filter {
                    authors: Some(vec![bob_pk]),
                    kinds: Some(vec![KIND_DM_RELAY_LIST]),
                    ..Default::default()
                }],
                100,
                None,
            )
            .await
            .unwrap();
        assert_eq!(bob_rows, vec![bob_ev]);
    }

    #[tokio::test]
    async fn gift_wrap_recipient_isolation_invariant() {
        let store = SqliteStore::open_in_memory().unwrap();
        let (alice_sk, alice_pk) = generate_keypair();
        let (_bob_sk, bob_pk) = generate_keypair();
        let (_carol_sk, carol_pk) = generate_keypair();
        let (ephemeral1, _) = generate_keypair();
        let (ephemeral2, _) = generate_keypair();
        let (ephemeral3, _) = generate_keypair();

        let gw_alice = sign_event(
            &ephemeral1,
            1000,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), alice_pk.clone()]],
            "for-alice",
        )
        .unwrap();
        let gw_bob = sign_event(
            &ephemeral2,
            1001,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), bob_pk.clone()]],
            "for-bob",
        )
        .unwrap();
        let gw_both = sign_event(
            &ephemeral3,
            1002,
            KIND_GIFT_WRAP,
            vec![
                vec!["p".into(), alice_pk.clone()],
                vec!["p".into(), bob_pk.clone()],
            ],
            "for-both",
        )
        .unwrap();
        let dm_list = sign_event(
            &alice_sk,
            1003,
            KIND_DM_RELAY_LIST,
            vec![vec!["relay".into(), "wss://dm.example.com".into()]],
            "",
        )
        .unwrap();

        for ev in [&gw_alice, &gw_bob, &gw_both, &dm_list] {
            assert_eq!(store.save_event(ev).await.unwrap(), SaveOutcome::Saved);
        }

        // 1. gift_wrap_recipient_only = None -> NEVER return kind 1059
        let unauth_wildcard = store
            .query_events(&[Filter::default()], 100, None)
            .await
            .unwrap();
        assert_eq!(unauth_wildcard, vec![dm_list.clone()]);

        let unauth_gw_only = store
            .query_events(
                &[Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
                100,
                None,
            )
            .await
            .unwrap();
        assert!(unauth_gw_only.is_empty());

        // 2. gift_wrap_recipient_only = Some(alice) -> only Alice's gift wraps + non-1059
        let alice_gw = store
            .query_events(
                &[Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
                100,
                Some(&alice_pk),
            )
            .await
            .unwrap();
        assert_eq!(alice_gw, vec![gw_both.clone(), gw_alice.clone()]);

        // 3. Alice explicitly querying Bob's gift wrap by ID -> MUST return empty
        let alice_steal_by_id = store
            .query_events(
                &[Filter {
                    ids: Some(vec![gw_bob.id.clone()]),
                    ..Default::default()
                }],
                100,
                Some(&alice_pk),
            )
            .await
            .unwrap();
        assert!(alice_steal_by_id.is_empty());

        // 4. Alice explicitly querying #p = [bob] -> only gw_both (which also tags Alice), never gw_bob
        let mut tags = BTreeMap::new();
        tags.insert("#p".into(), vec![bob_pk.clone()]);
        let alice_query_bob_tag = store
            .query_events(
                &[Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    tags,
                    ..Default::default()
                }],
                100,
                Some(&alice_pk),
            )
            .await
            .unwrap();
        assert_eq!(alice_query_bob_tag, vec![gw_both.clone()]);

        // 5. Carol has no gift wraps -> returns 0 gift wraps
        let carol_gw = store
            .query_events(
                &[Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
                100,
                Some(&carol_pk),
            )
            .await
            .unwrap();
        assert!(carol_gw.is_empty());

        // 6. Bob gets gw_both and gw_bob (never gw_alice)
        let bob_gw = store
            .query_events(
                &[Filter {
                    kinds: Some(vec![KIND_GIFT_WRAP]),
                    ..Default::default()
                }],
                100,
                Some(&bob_pk),
            )
            .await
            .unwrap();
        assert_eq!(bob_gw, vec![gw_both, gw_bob]);
    }

    #[tokio::test]
    async fn multi_filter_dedup_tags_time_bounds_and_limits() {
        let store = SqliteStore::open_in_memory().unwrap();
        let (sk1, pk1) = generate_keypair();
        let (sk2, pk2) = generate_keypair();
        let (_, recipient) = generate_keypair();

        let e1 = sign_event(
            &sk1,
            100,
            KIND_GIFT_WRAP,
            vec![
                vec!["p".into(), recipient.clone()],
                vec!["t".into(), "alpha".into()],
            ],
            "e1",
        )
        .unwrap();
        let e2 = sign_event(
            &sk1,
            200,
            KIND_GIFT_WRAP,
            vec![
                vec!["p".into(), recipient.clone()],
                vec!["t".into(), "beta".into()],
            ],
            "e2",
        )
        .unwrap();
        let e3 = sign_event(
            &sk2,
            200,
            KIND_GIFT_WRAP,
            vec![
                vec!["p".into(), recipient.clone()],
                vec!["t".into(), "alpha".into()],
                vec!["t".into(), "beta".into()],
            ],
            "e3",
        )
        .unwrap();
        let e4 = sign_event(
            &sk2,
            300,
            KIND_GIFT_WRAP,
            vec![
                vec!["p".into(), recipient.clone()],
                vec!["t".into(), "gamma".into()],
            ],
            "e4",
        )
        .unwrap();

        for ev in [&e1, &e2, &e3, &e4] {
            store.save_event(ev).await.unwrap();
        }

        // Tag filter + since/until inclusive bounds
        let mut alpha_tags = BTreeMap::new();
        alpha_tags.insert("#t".into(), vec!["alpha".into()]);
        let bounded = store
            .query_events(
                &[Filter {
                    since: Some(100),
                    until: Some(200),
                    tags: alpha_tags,
                    ..Default::default()
                }],
                100,
                Some(&recipient),
            )
            .await
            .unwrap();
        assert_eq!(bounded, vec![e3.clone(), e1.clone()]);

        // Multi-filter deduplication and ordering (created_at DESC, id ASC)
        let f_author1 = Filter {
            authors: Some(vec![pk1.clone()]),
            ..Default::default()
        };
        let mut beta_tags = BTreeMap::new();
        beta_tags.insert("#t".into(), vec!["beta".into()]);
        let f_beta = Filter {
            tags: beta_tags,
            ..Default::default()
        };
        // e2 matches BOTH f_author1 and f_beta; must appear only once!
        let combined = store
            .query_events(&[f_author1, f_beta], 100, Some(&recipient))
            .await
            .unwrap();
        let mut expected_200 = [e2.clone(), e3.clone()];
        expected_200.sort_by(|a, b| a.id.cmp(&b.id));
        let expected = vec![expected_200[0].clone(), expected_200[1].clone(), e1.clone()];
        assert_eq!(combined, expected);

        // Per-filter limit honored and capped at max_limit
        let limited_by_filter = store
            .query_events(
                &[Filter {
                    limit: Some(2),
                    ..Default::default()
                }],
                100,
                Some(&recipient),
            )
            .await
            .unwrap();
        assert_eq!(limited_by_filter.len(), 2);
        assert_eq!(limited_by_filter[0], e4);

        let capped_by_max = store
            .query_events(
                &[Filter {
                    limit: Some(50),
                    ..Default::default()
                }],
                1,
                Some(&recipient),
            )
            .await
            .unwrap();
        assert_eq!(capped_by_max, vec![e4.clone()]);

        // Empty list in filter matches nothing
        let empty_authors = store
            .query_events(
                &[Filter {
                    authors: Some(vec![]),
                    ..Default::default()
                }],
                100,
                Some(&recipient),
            )
            .await
            .unwrap();
        assert!(empty_authors.is_empty());

        // limit: Some(0) matches nothing
        let zero_limit = store
            .query_events(
                &[Filter {
                    limit: Some(0),
                    ..Default::default()
                }],
                100,
                Some(&recipient),
            )
            .await
            .unwrap();
        assert!(zero_limit.is_empty());

        // Query by author2 only
        let author2_only = store
            .query_events(
                &[Filter {
                    authors: Some(vec![pk2]),
                    ..Default::default()
                }],
                100,
                Some(&recipient),
            )
            .await
            .unwrap();
        assert_eq!(author2_only, vec![e4, e3]);
    }

    #[tokio::test]
    async fn wot_cache_save_load_and_atomic_replace() {
        let store = SqliteStore::open_in_memory().unwrap();

        // Initially empty
        assert_eq!(store.load_wot_cache().await.unwrap(), None);

        let (_, op_pk) = generate_keypair();
        let (_, f1_pk) = generate_keypair();
        let (_, f2_pk) = generate_keypair();

        let snap1 = WotCacheSnapshot {
            pubkeys_by_hop: HashMap::from([
                (op_pk.clone(), 0),
                (f1_pk.clone(), 1),
                (f2_pk.clone(), 2),
            ]),
            refreshed_at_unix: 1_700_000_100,
        };
        store.save_wot_cache(&snap1).await.unwrap();
        assert_eq!(store.load_wot_cache().await.unwrap(), Some(snap1));

        // Replacing removes old entries and updates refreshed_at_unix
        let snap2 = WotCacheSnapshot {
            pubkeys_by_hop: HashMap::from([(op_pk.clone(), 0), (f2_pk.clone(), 1)]),
            refreshed_at_unix: 1_700_003_700,
        };
        store.save_wot_cache(&snap2).await.unwrap();
        assert_eq!(store.load_wot_cache().await.unwrap(), Some(snap2));
    }

    #[tokio::test]
    async fn file_backed_store_enables_wal_and_persists_across_reopen() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("nested").join("relay.db");

        let (sk, pk) = generate_keypair();
        let ev = sign_event(
            &sk,
            1_700_000_500,
            KIND_DM_RELAY_LIST,
            vec![vec!["relay".into(), "wss://dm.example.com".into()]],
            "",
        )
        .unwrap();
        let wot = WotCacheSnapshot {
            pubkeys_by_hop: HashMap::from([(pk.clone(), 0)]),
            refreshed_at_unix: 1_700_000_500,
        };

        {
            let store = SqliteStore::open(&db_path).unwrap();
            let (journal_mode, foreign_keys): (String, i64) = store
                .run_blocking(|conn| {
                    let jm: String =
                        conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
                    let fk: i64 =
                        conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
                    Ok((jm, fk))
                })
                .await
                .unwrap();
            assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
            assert_eq!(foreign_keys, 1);

            assert_eq!(store.save_event(&ev).await.unwrap(), SaveOutcome::Saved);
            store.save_wot_cache(&wot).await.unwrap();
        }

        let reopened = SqliteStore::open(&db_path).unwrap();
        let events = reopened
            .query_events(&[Filter::default()], 100, None)
            .await
            .unwrap();
        assert_eq!(events, vec![ev]);
        assert_eq!(reopened.load_wot_cache().await.unwrap(), Some(wot));
    }
}
