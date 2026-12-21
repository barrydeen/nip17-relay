use std::collections::HashMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::PolicyConfig;
use crate::nostr::{Event, Filter, KIND_DM_RELAY_LIST, KIND_GIFT_WRAP};

/// Summary metrics for the current Web of Trust graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotStats {
    pub total_pubkeys: usize,
    pub hop0_count: usize,
    pub hop1_count: usize,
    pub hop2_count: usize,
    pub last_refreshed_unix: Option<i64>,
}

/// Serializable snapshot of the WoT membership table persisted in storage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotCacheSnapshot {
    pub pubkeys_by_hop: HashMap<String, u8>,
    pub refreshed_at_unix: i64,
}

/// Read-only interface for checking Web of Trust membership and stats.
pub trait WotChecker: Send + Sync {
    fn is_allowed(&self, pubkey_hex: &str) -> bool;
    fn stats(&self) -> WotStats;
}

/// Outcome of persisting a Nostr event in storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved,
    Duplicate,
    Replaced,
}

/// Errors returned by `EventStore` implementations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Database(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("internal storage error: {0}")]
    Internal(String),
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Database(err.to_string())
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

/// Storage backend trait for Nostr events and cached WoT snapshots.
#[async_trait]
pub trait EventStore: Send + Sync {
    /// Save an event. For replaceable events (e.g., kind 10050), newer events
    /// replace older ones from the same pubkey and return `SaveOutcome::Replaced`.
    async fn save_event(&self, event: &Event) -> Result<SaveOutcome, StoreError>;

    /// Query stored events matching any filter in `filters`, capped at `max_limit`.
    ///
    /// Security invariant:
    /// - If `gift_wrap_recipient_only` is `Some(pk)`, kind 1059 events MUST only be
    ///   returned when they contain a `p` tag matching `pk`.
    /// - If `gift_wrap_recipient_only` is `None`, kind 1059 events MUST NEVER be
    ///   returned at all.
    async fn query_events(
        &self,
        filters: &[Filter],
        max_limit: usize,
        gift_wrap_recipient_only: Option<&str>,
    ) -> Result<Vec<Event>, StoreError>;

    /// Load the most recently persisted WoT cache snapshot, if any.
    async fn load_wot_cache(&self) -> Result<Option<WotCacheSnapshot>, StoreError>;

    /// Atomically replace the persisted WoT cache snapshot.
    async fn save_wot_cache(&self, snapshot: &WotCacheSnapshot) -> Result<(), StoreError>;
}

/// Machine-readable NIP-01 / NIP-42 policy rejection reason.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyReject {
    #[error("auth-required: {0}")]
    AuthRequired(String),
    #[error("restricted: {0}")]
    Restricted(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

impl PolicyReject {
    /// Format as a NIP-01/NIP-42 message string (with machine-readable prefix).
    pub fn to_relay_message(&self) -> String {
        self.to_string()
    }
}

/// Scoping constraints derived when authorizing a client `REQ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReqScope {
    /// When `Some(pk)`, kind 1059 gift wraps may only be returned if `p`-tagged to `pk`.
    /// When `None`, kind 1059 gift wraps must never be returned.
    pub gift_wrap_recipient_only: Option<String>,
}

/// NIP-17 + NIP-42 + Web of Trust relay access policy engine.
#[derive(Debug, Clone)]
pub struct RelayPolicy {
    config: PolicyConfig,
}

impl RelayPolicy {
    pub fn new(config: PolicyConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Authorize an incoming client `EVENT` publish request.
    pub fn authorize_publish(
        &self,
        event: &Event,
        authed_pubkey: Option<&str>,
        wot: &dyn WotChecker,
    ) -> Result<(), PolicyReject> {
        event
            .verify()
            .map_err(|e| PolicyReject::Invalid(e.to_string()))?;

        if event.kind != KIND_GIFT_WRAP && event.kind != KIND_DM_RELAY_LIST {
            return Err(PolicyReject::Invalid(format!(
                "unsupported event kind {}; only kinds {} and {} are accepted",
                event.kind, KIND_GIFT_WRAP, KIND_DM_RELAY_LIST
            )));
        }

        let authed = authed_pubkey.ok_or_else(|| {
            PolicyReject::AuthRequired("NIP-42 authentication required to publish events".into())
        })?;

        if !wot.is_allowed(authed) {
            return Err(PolicyReject::Restricted(
                "authenticated pubkey is not in relay Web of Trust".into(),
            ));
        }

        match event.kind {
            KIND_GIFT_WRAP => {
                // Gift wraps use ephemeral signing keys, so event.pubkey != authed is expected.
                let recipients = event.p_tags();
                if recipients.is_empty() {
                    return Err(PolicyReject::Invalid(
                        "kind 1059 gift wrap must include at least one valid p tag".into(),
                    ));
                }
                if self.config.require_recipient_in_wot {
                    for recipient in recipients {
                        if !wot.is_allowed(recipient) {
                            return Err(PolicyReject::Restricted(
                                "gift wrap recipient is not in relay Web of Trust".into(),
                            ));
                        }
                    }
                }
            }
            KIND_DM_RELAY_LIST => {
                if event.pubkey != authed {
                    return Err(PolicyReject::Restricted(
                        "kind 10050 event pubkey must match authenticated pubkey".into(),
                    ));
                }
            }
            _ => unreachable!("event kind already validated"),
        }

        Ok(())
    }

    /// Authorize an incoming client `REQ` subscription and compute its `ReqScope`.
    pub fn authorize_req(
        &self,
        filters: &[Filter],
        authed_pubkey: Option<&str>,
        wot: &dyn WotChecker,
    ) -> Result<ReqScope, PolicyReject> {
        if filters.is_empty() {
            return Err(PolicyReject::Invalid(
                "REQ must contain at least one filter".into(),
            ));
        }
        if filters.len() > self.config.max_filters_per_req {
            return Err(PolicyReject::Invalid(format!(
                "too many filters: {} exceeds maximum {}",
                filters.len(),
                self.config.max_filters_per_req
            )));
        }

        let may_match_gift_wrap = filters.iter().any(|f| f.may_match_kind(KIND_GIFT_WRAP));

        if may_match_gift_wrap {
            let authed = authed_pubkey.ok_or_else(|| {
                PolicyReject::AuthRequired(
                    "NIP-42 authentication required to query kind 1059 gift wraps".into(),
                )
            })?;
            if !wot.is_allowed(authed) {
                return Err(PolicyReject::Restricted(
                    "authenticated pubkey is not in relay Web of Trust".into(),
                ));
            }
            return Ok(ReqScope {
                gift_wrap_recipient_only: Some(authed.to_string()),
            });
        }

        // No filter can match kind 1059.
        let only_targets_dm_relay_list = filters.iter().all(|f| {
            matches!(
                &f.kinds,
                Some(kinds) if !kinds.is_empty() && kinds.iter().all(|&k| k == KIND_DM_RELAY_LIST)
            )
        });

        if self.config.public_read_dm_relay_list && only_targets_dm_relay_list {
            return Ok(ReqScope {
                gift_wrap_recipient_only: None,
            });
        }

        let authed = authed_pubkey.ok_or_else(|| {
            PolicyReject::AuthRequired("NIP-42 authentication required to query events".into())
        })?;
        if !wot.is_allowed(authed) {
            return Err(PolicyReject::Restricted(
                "authenticated pubkey is not in relay Web of Trust".into(),
            ));
        }

        Ok(ReqScope {
            gift_wrap_recipient_only: None,
        })
    }

    /// Determine whether a newly published event may be delivered live to a
    /// subscriber with the given authentication state.
    pub fn can_deliver_live(
        &self,
        event: &Event,
        authed_pubkey: Option<&str>,
        wot: &dyn WotChecker,
    ) -> bool {
        match event.kind {
            KIND_GIFT_WRAP => match authed_pubkey {
                Some(pk) => wot.is_allowed(pk) && event.p_tags().contains(&pk),
                None => false,
            },
            KIND_DM_RELAY_LIST => {
                if self.config.public_read_dm_relay_list {
                    true
                } else {
                    matches!(authed_pubkey, Some(pk) if wot.is_allowed(pk))
                }
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::nostr::{generate_keypair, sign_event};

    struct MockWot {
        allowed: HashSet<String>,
    }

    impl MockWot {
        fn new(pubkeys: impl IntoIterator<Item = String>) -> Self {
            Self {
                allowed: pubkeys.into_iter().collect(),
            }
        }
    }

    impl WotChecker for MockWot {
        fn is_allowed(&self, pubkey_hex: &str) -> bool {
            self.allowed.contains(pubkey_hex)
        }

        fn stats(&self) -> WotStats {
            WotStats {
                total_pubkeys: self.allowed.len(),
                ..Default::default()
            }
        }
    }

    #[test]
    fn publish_gift_wrap_ephemeral_key_rules() {
        let (_alice_sk, alice_pk) = generate_keypair();
        let (_bob_sk, bob_pk) = generate_keypair();
        let (_outsider_sk, outsider_pk) = generate_keypair();
        let (ephemeral_sk, _ephemeral_pk) = generate_keypair();

        let wot = MockWot::new([alice_pk.clone(), bob_pk.clone()]);
        let policy = RelayPolicy::new(PolicyConfig::default());

        // Valid gift wrap signed by ephemeral key (not in WoT, != alice) to bob (in WoT)
        let gift_wrap = sign_event(
            &ephemeral_sk,
            1_700_000_000,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), bob_pk.clone()]],
            "nip44-ciphertext",
        )
        .unwrap();

        // Unauthenticated -> auth-required
        let err = policy
            .authorize_publish(&gift_wrap, None, &wot)
            .unwrap_err();
        assert!(matches!(err, PolicyReject::AuthRequired(_)));
        assert!(err.to_relay_message().starts_with("auth-required:"));

        // Authenticated as outsider -> restricted
        let err = policy
            .authorize_publish(&gift_wrap, Some(&outsider_pk), &wot)
            .unwrap_err();
        assert!(matches!(err, PolicyReject::Restricted(_)));
        assert!(err.to_relay_message().starts_with("restricted:"));

        // Authenticated as alice -> allowed even though ephemeral_sk signed the event
        assert!(policy
            .authorize_publish(&gift_wrap, Some(&alice_pk), &wot)
            .is_ok());

        // Gift wrap without p tag -> invalid
        let no_p = sign_event(&ephemeral_sk, 1_700_000_000, KIND_GIFT_WRAP, vec![], "x").unwrap();
        let err = policy
            .authorize_publish(&no_p, Some(&alice_pk), &wot)
            .unwrap_err();
        assert!(matches!(err, PolicyReject::Invalid(_)));
        assert!(err.to_relay_message().starts_with("invalid:"));

        // Gift wrap to outsider when require_recipient_in_wot = true -> restricted
        let to_outsider = sign_event(
            &ephemeral_sk,
            1_700_000_000,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), outsider_pk.clone()]],
            "x",
        )
        .unwrap();
        let err = policy
            .authorize_publish(&to_outsider, Some(&alice_pk), &wot)
            .unwrap_err();
        assert!(matches!(err, PolicyReject::Restricted(_)));

        // When require_recipient_in_wot = false -> allowed
        let permissive_policy = RelayPolicy::new(PolicyConfig {
            require_recipient_in_wot: false,
            ..Default::default()
        });
        assert!(permissive_policy
            .authorize_publish(&to_outsider, Some(&alice_pk), &wot)
            .is_ok());
    }

    #[test]
    fn publish_dm_relay_list_and_unsupported_kinds() {
        let (alice_sk, alice_pk) = generate_keypair();
        let (_bob_sk, bob_pk) = generate_keypair();
        let wot = MockWot::new([alice_pk.clone(), bob_pk.clone()]);
        let policy = RelayPolicy::new(PolicyConfig::default());

        let dm_list = sign_event(
            &alice_sk,
            1_700_000_000,
            KIND_DM_RELAY_LIST,
            vec![vec!["relay".into(), "wss://dm.example.com".into()]],
            "",
        )
        .unwrap();

        // Alice publishing her own kind 10050 -> OK
        assert!(policy
            .authorize_publish(&dm_list, Some(&alice_pk), &wot)
            .is_ok());

        // Bob trying to publish Alice's kind 10050 -> restricted
        let err = policy
            .authorize_publish(&dm_list, Some(&bob_pk), &wot)
            .unwrap_err();
        assert!(matches!(err, PolicyReject::Restricted(_)));

        // Unsupported kind (kind 1 text note) -> invalid
        let note = sign_event(&alice_sk, 1_700_000_000, 1, vec![], "hello").unwrap();
        let err = policy
            .authorize_publish(&note, Some(&alice_pk), &wot)
            .unwrap_err();
        assert!(matches!(err, PolicyReject::Invalid(_)));

        // Tampered signature -> invalid
        let mut tampered = dm_list.clone();
        tampered.content = "tampered".into();
        let err = policy
            .authorize_publish(&tampered, Some(&alice_pk), &wot)
            .unwrap_err();
        assert!(matches!(err, PolicyReject::Invalid(_)));
    }

    #[test]
    fn authorize_req_scoping_and_access_control() {
        let (_alice_sk, alice_pk) = generate_keypair();
        let (_outsider_sk, outsider_pk) = generate_keypair();
        let wot = MockWot::new([alice_pk.clone()]);
        let policy = RelayPolicy::new(PolicyConfig::default());

        let gw_filter = Filter {
            kinds: Some(vec![KIND_GIFT_WRAP]),
            ..Default::default()
        };
        let dm_list_filter = Filter {
            kinds: Some(vec![KIND_DM_RELAY_LIST]),
            ..Default::default()
        };
        let wildcard_filter = Filter::default();

        // Public read of kind 10050 allowed without auth when public_read_dm_relay_list = true
        let scope = policy
            .authorize_req(std::slice::from_ref(&dm_list_filter), None, &wot)
            .unwrap();
        assert_eq!(
            scope,
            ReqScope {
                gift_wrap_recipient_only: None
            }
        );

        // Kind 1059 or wildcard filter requires auth
        assert!(matches!(
            policy.authorize_req(std::slice::from_ref(&gw_filter), None, &wot),
            Err(PolicyReject::AuthRequired(_))
        ));
        assert!(matches!(
            policy.authorize_req(std::slice::from_ref(&wildcard_filter), None, &wot),
            Err(PolicyReject::AuthRequired(_))
        ));

        // Mixed [10050, 1059] requires auth and scopes gift wraps to authed pubkey
        let mixed_filter = Filter {
            kinds: Some(vec![KIND_DM_RELAY_LIST, KIND_GIFT_WRAP]),
            ..Default::default()
        };
        assert!(matches!(
            policy.authorize_req(std::slice::from_ref(&mixed_filter), None, &wot),
            Err(PolicyReject::AuthRequired(_))
        ));
        assert_eq!(
            policy
                .authorize_req(std::slice::from_ref(&mixed_filter), Some(&alice_pk), &wot)
                .unwrap(),
            ReqScope {
                gift_wrap_recipient_only: Some(alice_pk.clone())
            }
        );

        // Non-10050, non-1059 filter (e.g. kind 1) requires auth even when public_read_dm_relay_list = true
        let other_kind_filter = Filter {
            kinds: Some(vec![1]),
            ..Default::default()
        };
        assert!(matches!(
            policy.authorize_req(std::slice::from_ref(&other_kind_filter), None, &wot),
            Err(PolicyReject::AuthRequired(_))
        ));
        assert_eq!(
            policy
                .authorize_req(
                    std::slice::from_ref(&other_kind_filter),
                    Some(&alice_pk),
                    &wot
                )
                .unwrap(),
            ReqScope {
                gift_wrap_recipient_only: None
            }
        );

        // Outsider authenticated -> restricted
        assert!(matches!(
            policy.authorize_req(std::slice::from_ref(&gw_filter), Some(&outsider_pk), &wot),
            Err(PolicyReject::Restricted(_))
        ));

        // Alice authenticated -> scoped to Alice as gift wrap recipient
        let scope = policy
            .authorize_req(std::slice::from_ref(&gw_filter), Some(&alice_pk), &wot)
            .unwrap();
        assert_eq!(
            scope,
            ReqScope {
                gift_wrap_recipient_only: Some(alice_pk.clone())
            }
        );

        // When public_read_dm_relay_list = false, kind 10050 requires auth & WoT
        let private_policy = RelayPolicy::new(PolicyConfig {
            public_read_dm_relay_list: false,
            ..Default::default()
        });
        assert!(matches!(
            private_policy.authorize_req(std::slice::from_ref(&dm_list_filter), None, &wot),
            Err(PolicyReject::AuthRequired(_))
        ));
        assert!(matches!(
            private_policy.authorize_req(
                std::slice::from_ref(&dm_list_filter),
                Some(&outsider_pk),
                &wot
            ),
            Err(PolicyReject::Restricted(_))
        ));
        let scope = private_policy
            .authorize_req(std::slice::from_ref(&dm_list_filter), Some(&alice_pk), &wot)
            .unwrap();
        assert_eq!(
            scope,
            ReqScope {
                gift_wrap_recipient_only: None
            }
        );

        // Empty filters -> invalid
        assert!(matches!(
            policy.authorize_req(&[], Some(&alice_pk), &wot),
            Err(PolicyReject::Invalid(_))
        ));

        // Too many filters -> invalid
        let too_many = vec![gw_filter; policy.config().max_filters_per_req + 1];
        assert!(matches!(
            policy.authorize_req(&too_many, Some(&alice_pk), &wot),
            Err(PolicyReject::Invalid(_))
        ));
    }

    #[test]
    fn can_deliver_live_enforces_recipient_and_policy() {
        let (alice_sk, alice_pk) = generate_keypair();
        let (_bob_sk, bob_pk) = generate_keypair();
        let (_outsider_sk, outsider_pk) = generate_keypair();
        let (ephemeral_sk, _) = generate_keypair();
        let wot = MockWot::new([alice_pk.clone(), bob_pk.clone()]);

        let gift_wrap_to_bob = sign_event(
            &ephemeral_sk,
            1_700_000_000,
            KIND_GIFT_WRAP,
            vec![vec!["p".into(), bob_pk.clone()]],
            "cipher",
        )
        .unwrap();
        let dm_list = sign_event(&alice_sk, 1_700_000_000, KIND_DM_RELAY_LIST, vec![], "").unwrap();
        let note = sign_event(&alice_sk, 1_700_000_000, 1, vec![], "hi").unwrap();

        let policy = RelayPolicy::new(PolicyConfig::default());

        // Gift wrap only delivered to Bob (authed, in WoT, and p-tagged)
        assert!(policy.can_deliver_live(&gift_wrap_to_bob, Some(&bob_pk), &wot));
        assert!(!policy.can_deliver_live(&gift_wrap_to_bob, Some(&alice_pk), &wot));
        assert!(!policy.can_deliver_live(&gift_wrap_to_bob, Some(&outsider_pk), &wot));
        assert!(!policy.can_deliver_live(&gift_wrap_to_bob, None, &wot));

        // DM relay list delivered publicly when public_read_dm_relay_list = true
        assert!(policy.can_deliver_live(&dm_list, None, &wot));
        assert!(policy.can_deliver_live(&dm_list, Some(&outsider_pk), &wot));

        // DM relay list restricted when public_read_dm_relay_list = false
        let private_policy = RelayPolicy::new(PolicyConfig {
            public_read_dm_relay_list: false,
            ..Default::default()
        });
        assert!(!private_policy.can_deliver_live(&dm_list, None, &wot));
        assert!(!private_policy.can_deliver_live(&dm_list, Some(&outsider_pk), &wot));
        assert!(private_policy.can_deliver_live(&dm_list, Some(&alice_pk), &wot));

        // Other kinds are never delivered live
        assert!(!policy.can_deliver_live(&note, Some(&alice_pk), &wot));
    }
}
