use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::nostr::{normalize_relay_url, parse_pubkey_hex};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

fn default_listen_addr() -> String {
    "0.0.0.0:8080".to_string()
}

fn default_relay_url() -> String {
    "ws://127.0.0.1:8080".to_string()
}

fn default_database_path() -> String {
    "nip17-relay.db".to_string()
}

fn default_bootstrap_relays() -> Vec<String> {
    vec![
        "wss://purplepag.es".to_string(),
        "wss://relay.damus.io".to_string(),
        "wss://nos.lol".to_string(),
        "wss://relay.primal.net".to_string(),
    ]
}

fn default_max_hops() -> u8 {
    2
}

fn default_refresh_interval_secs() -> u64 {
    3600
}

fn default_relay_timeout_secs() -> u64 {
    15
}

fn default_batch_size() -> usize {
    150
}

fn default_max_wot_size() -> usize {
    500_000
}

fn default_true() -> bool {
    true
}

fn default_auth_time_tolerance_secs() -> i64 {
    600
}

fn default_max_event_bytes() -> usize {
    65_536
}

fn default_max_subscriptions_per_conn() -> usize {
    20
}

fn default_max_filters_per_req() -> usize {
    10
}

fn default_max_limit() -> usize {
    500
}

fn default_relay_name() -> String {
    "NIP-17 WoT Relay".to_string()
}

fn default_relay_description() -> String {
    "Private NIP-17 direct message relay with Web of Trust access control".to_string()
}

/// Top-level relay configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_relay_url")]
    pub relay_url: String,
    /// Operator public key (64-char hex or `npub1...`; normalized to lowercase 64-char hex).
    #[serde(default)]
    pub operator_pubkey: String,
    #[serde(default = "default_database_path")]
    pub database_path: String,
    #[serde(default)]
    pub wot: WotConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub info: RelayInfoConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            relay_url: default_relay_url(),
            operator_pubkey: String::new(),
            database_path: default_database_path(),
            wot: WotConfig::default(),
            policy: PolicyConfig::default(),
            info: RelayInfoConfig::default(),
        }
    }
}

/// Web of Trust crawler & membership configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotConfig {
    #[serde(default = "default_bootstrap_relays")]
    pub bootstrap_relays: Vec<String>,
    /// 0 = operator only, 1 = operator + follows, 2 = operator + follows + follows-of-follows.
    #[serde(default = "default_max_hops")]
    pub max_hops: u8,
    #[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u64,
    #[serde(default = "default_relay_timeout_secs")]
    pub relay_timeout_secs: u64,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_max_wot_size")]
    pub max_wot_size: usize,
    #[serde(default)]
    pub extra_allowed_pubkeys: Vec<String>,
    #[serde(default)]
    pub blocked_pubkeys: Vec<String>,
}

impl Default for WotConfig {
    fn default() -> Self {
        Self {
            bootstrap_relays: default_bootstrap_relays(),
            max_hops: default_max_hops(),
            refresh_interval_secs: default_refresh_interval_secs(),
            relay_timeout_secs: default_relay_timeout_secs(),
            batch_size: default_batch_size(),
            max_wot_size: default_max_wot_size(),
            extra_allowed_pubkeys: Vec::new(),
            blocked_pubkeys: Vec::new(),
        }
    }
}

/// Relay access & protocol policy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_true")]
    pub require_recipient_in_wot: bool,
    #[serde(default = "default_true")]
    pub public_read_dm_relay_list: bool,
    #[serde(default = "default_auth_time_tolerance_secs")]
    pub auth_time_tolerance_secs: i64,
    #[serde(default = "default_max_event_bytes")]
    pub max_event_bytes: usize,
    #[serde(default = "default_max_subscriptions_per_conn")]
    pub max_subscriptions_per_conn: usize,
    #[serde(default = "default_max_filters_per_req")]
    pub max_filters_per_req: usize,
    #[serde(default = "default_max_limit")]
    pub max_limit: usize,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            require_recipient_in_wot: default_true(),
            public_read_dm_relay_list: default_true(),
            auth_time_tolerance_secs: default_auth_time_tolerance_secs(),
            max_event_bytes: default_max_event_bytes(),
            max_subscriptions_per_conn: default_max_subscriptions_per_conn(),
            max_filters_per_req: default_max_filters_per_req(),
            max_limit: default_max_limit(),
        }
    }
}

/// NIP-11 relay information document metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfoConfig {
    #[serde(default = "default_relay_name")]
    pub name: String,
    #[serde(default = "default_relay_description")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

impl Default for RelayInfoConfig {
    fn default() -> Self {
        Self {
            name: default_relay_name(),
            description: default_relay_description(),
            contact: None,
            icon: None,
            banner: None,
        }
    }
}

/// CLI arguments and environment variable overrides.
#[derive(Debug, Clone, Parser)]
#[command(name = "nip17-relay", version, about = "NIP-17 Web of Trust Nostr Relay")]
pub struct CliArgs {
    /// Path to TOML configuration file.
    #[arg(short, long, env = "NIP17_CONFIG")]
    pub config: Option<PathBuf>,

    /// Socket address to bind to (e.g. 0.0.0.0:8080).
    #[arg(long, env = "NIP17_LISTEN_ADDR")]
    pub listen_addr: Option<String>,

    /// Public WebSocket URL of this relay (e.g. wss://dm.example.com).
    #[arg(long, env = "NIP17_RELAY_URL")]
    pub relay_url: Option<String>,

    /// Operator public key (64-char hex or npub1...).
    #[arg(long, env = "NIP17_OPERATOR_PUBKEY")]
    pub operator_pubkey: Option<String>,

    /// Path to SQLite database file.
    #[arg(long, env = "NIP17_DATABASE_PATH")]
    pub database_path: Option<String>,

    /// Maximum WoT hop distance from operator_pubkey.
    #[arg(long, env = "NIP17_MAX_HOPS")]
    pub max_hops: Option<u8>,

    /// WoT refresh interval in seconds.
    #[arg(long, env = "NIP17_REFRESH_INTERVAL_SECS")]
    pub refresh_interval_secs: Option<u64>,

    /// Override bootstrap relays (comma-separated or repeatable).
    #[arg(long = "bootstrap-relay", env = "NIP17_BOOTSTRAP_RELAYS", value_delimiter = ',')]
    pub bootstrap_relays: Option<Vec<String>>,

    /// Require kind 1059 gift wrap recipients to be in WoT.
    #[arg(long, env = "NIP17_REQUIRE_RECIPIENT_IN_WOT")]
    pub require_recipient_in_wot: Option<bool>,

    /// Allow public unauthenticated reads of kind 10050 DM relay lists.
    #[arg(long, env = "NIP17_PUBLIC_READ_DM_RELAY_LIST")]
    pub public_read_dm_relay_list: Option<bool>,
}

impl Config {
    /// Parse a `Config` from a TOML string, then validate and normalize all fields.
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        let mut cfg: Config = toml::from_str(s)?;
        cfg.validate_and_normalize()?;
        Ok(cfg)
    }

    /// Load a `Config` from a TOML file on disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        let contents = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&contents)
    }

    /// Load configuration from `CliArgs` (optional TOML file + CLI/env overrides),
    /// then validate and normalize.
    pub fn load_from_cli(args: &CliArgs) -> Result<Self, ConfigError> {
        let mut cfg = if let Some(path) = &args.config {
            let contents = fs::read_to_string(path).map_err(|source| ConfigError::Io {
                path: path.clone(),
                source,
            })?;
            toml::from_str::<Config>(&contents)?
        } else {
            Config::default()
        };

        if let Some(listen_addr) = &args.listen_addr {
            cfg.listen_addr = listen_addr.clone();
        }
        if let Some(relay_url) = &args.relay_url {
            cfg.relay_url = relay_url.clone();
        }
        if let Some(operator_pubkey) = &args.operator_pubkey {
            cfg.operator_pubkey = operator_pubkey.clone();
        }
        if let Some(database_path) = &args.database_path {
            cfg.database_path = database_path.clone();
        }
        if let Some(max_hops) = args.max_hops {
            cfg.wot.max_hops = max_hops;
        }
        if let Some(refresh_interval_secs) = args.refresh_interval_secs {
            cfg.wot.refresh_interval_secs = refresh_interval_secs;
        }
        if let Some(bootstrap_relays) = &args.bootstrap_relays {
            cfg.wot.bootstrap_relays = bootstrap_relays.clone();
        }
        if let Some(require_recipient) = args.require_recipient_in_wot {
            cfg.policy.require_recipient_in_wot = require_recipient;
        }
        if let Some(public_read) = args.public_read_dm_relay_list {
            cfg.policy.public_read_dm_relay_list = public_read;
        }

        cfg.validate_and_normalize()?;
        Ok(cfg)
    }

    /// Parse CLI arguments and environment variables and load the configuration.
    pub fn load() -> Result<Self, ConfigError> {
        let args = CliArgs::parse();
        Self::load_from_cli(&args)
    }

    /// Validate and normalize all fields (pubkeys, relay URLs, numeric bounds).
    pub fn validate_and_normalize(&mut self) -> Result<(), ConfigError> {
        if self.operator_pubkey.trim().is_empty() {
            return Err(ConfigError::Validation(
                "operator_pubkey is required (set in config file, --operator-pubkey, or NIP17_OPERATOR_PUBKEY)".into(),
            ));
        }
        self.operator_pubkey = parse_pubkey_hex(&self.operator_pubkey)
            .map_err(|e| ConfigError::Validation(format!("invalid operator_pubkey: {e}")))?;

        self.relay_url = normalize_relay_url(&self.relay_url)
            .map_err(|e| ConfigError::Validation(format!("invalid relay_url: {e}")))?;

        if self.listen_addr.trim().is_empty() {
            return Err(ConfigError::Validation(
                "listen_addr cannot be empty".into(),
            ));
        }
        if self.database_path.trim().is_empty() {
            return Err(ConfigError::Validation(
                "database_path cannot be empty".into(),
            ));
        }

        for relay in &mut self.wot.bootstrap_relays {
            *relay = normalize_relay_url(relay).map_err(|e| {
                ConfigError::Validation(format!("invalid bootstrap relay '{relay}': {e}"))
            })?;
        }

        for pk in &mut self.wot.extra_allowed_pubkeys {
            *pk = parse_pubkey_hex(pk).map_err(|e| {
                ConfigError::Validation(format!("invalid extra_allowed_pubkeys entry '{pk}': {e}"))
            })?;
        }
        for pk in &mut self.wot.blocked_pubkeys {
            *pk = parse_pubkey_hex(pk).map_err(|e| {
                ConfigError::Validation(format!("invalid blocked_pubkeys entry '{pk}': {e}"))
            })?;
        }

        if self.wot.batch_size == 0 {
            return Err(ConfigError::Validation("wot.batch_size must be > 0".into()));
        }
        if self.wot.max_wot_size == 0 {
            return Err(ConfigError::Validation(
                "wot.max_wot_size must be > 0".into(),
            ));
        }
        if self.policy.auth_time_tolerance_secs < 0 {
            return Err(ConfigError::Validation(
                "policy.auth_time_tolerance_secs must be >= 0".into(),
            ));
        }
        if self.policy.max_event_bytes == 0 {
            return Err(ConfigError::Validation(
                "policy.max_event_bytes must be > 0".into(),
            ));
        }
        if self.policy.max_subscriptions_per_conn == 0 {
            return Err(ConfigError::Validation(
                "policy.max_subscriptions_per_conn must be > 0".into(),
            ));
        }
        if self.policy.max_filters_per_req == 0 {
            return Err(ConfigError::Validation(
                "policy.max_filters_per_req must be > 0".into(),
            ));
        }
        if self.policy.max_limit == 0 {
            return Err(ConfigError::Validation(
                "policy.max_limit must be > 0".into(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    const SAMPLE_HEX: &str = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
    const SAMPLE_NPUB: &str = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6";

    #[test]
    fn minimal_toml_applies_defaults_and_normalizes_npub() {
        let toml_str = format!(r#"operator_pubkey = "{SAMPLE_NPUB}""#);
        let cfg = Config::from_toml_str(&toml_str).unwrap();

        assert_eq!(cfg.operator_pubkey, SAMPLE_HEX);
        assert_eq!(cfg.listen_addr, "0.0.0.0:8080");
        assert_eq!(cfg.relay_url, "ws://127.0.0.1:8080");
        assert_eq!(cfg.database_path, "nip17-relay.db");
        assert_eq!(cfg.wot.max_hops, 2);
        assert_eq!(cfg.wot.refresh_interval_secs, 3600);
        assert_eq!(cfg.wot.relay_timeout_secs, 15);
        assert_eq!(cfg.wot.batch_size, 150);
        assert_eq!(cfg.wot.max_wot_size, 500_000);
        assert!(!cfg.wot.bootstrap_relays.is_empty());
        assert!(cfg.policy.require_recipient_in_wot);
        assert!(cfg.policy.public_read_dm_relay_list);
        assert_eq!(cfg.policy.auth_time_tolerance_secs, 600);
        assert_eq!(cfg.policy.max_event_bytes, 65_536);
        assert_eq!(cfg.policy.max_subscriptions_per_conn, 20);
        assert_eq!(cfg.policy.max_filters_per_req, 10);
        assert_eq!(cfg.policy.max_limit, 500);
    }

    #[test]
    fn normalizes_extra_allowed_and_blocked_pubkeys() {
        let upper_hex = SAMPLE_HEX.to_ascii_uppercase();
        let toml_str = format!(
            r#"
            operator_pubkey = "{upper_hex}"
            relay_url = "WSS://DM.Example.COM:443/"

            [wot]
            extra_allowed_pubkeys = ["{SAMPLE_NPUB}"]
            blocked_pubkeys = ["{upper_hex}"]
            "#
        );
        let cfg = Config::from_toml_str(&toml_str).unwrap();
        assert_eq!(cfg.operator_pubkey, SAMPLE_HEX);
        assert_eq!(cfg.relay_url, "wss://dm.example.com");
        assert_eq!(cfg.wot.extra_allowed_pubkeys, vec![SAMPLE_HEX]);
        assert_eq!(cfg.wot.blocked_pubkeys, vec![SAMPLE_HEX]);
    }

    #[test]
    fn cli_overrides_toml_file() {
        let mut tmp = NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut tmp,
            br#"
            listen_addr = "127.0.0.1:9000"
            relay_url = "ws://127.0.0.1:9000"
            [wot]
            max_hops = 1
            "#,
        )
        .unwrap();

        let args = CliArgs::try_parse_from([
            "nip17-relay",
            "--config",
            tmp.path().to_str().unwrap(),
            "--operator-pubkey",
            SAMPLE_NPUB,
            "--listen-addr",
            "0.0.0.0:7777",
            "--max-hops",
            "2",
            "--require-recipient-in-wot",
            "false",
        ])
        .unwrap();

        let cfg = Config::load_from_cli(&args).unwrap();
        assert_eq!(cfg.operator_pubkey, SAMPLE_HEX);
        assert_eq!(cfg.listen_addr, "0.0.0.0:7777");
        assert_eq!(cfg.relay_url, "ws://127.0.0.1:9000");
        assert_eq!(cfg.wot.max_hops, 2);
        assert!(!cfg.policy.require_recipient_in_wot);
    }

    #[test]
    fn rejects_missing_or_invalid_fields() {
        assert!(Config::from_toml_str("").is_err());
        assert!(Config::from_toml_str(r#"operator_pubkey = "not-valid""#).is_err());
        assert!(Config::from_toml_str(&format!(
            r#"
            operator_pubkey = "{SAMPLE_HEX}"
            relay_url = "https://not-ws.example.com"
            "#
        ))
        .is_err());
        assert!(Config::from_toml_str(&format!(
            r#"
            operator_pubkey = "{SAMPLE_HEX}"
            [wot]
            batch_size = 0
            "#
        ))
        .is_err());
    }

    #[test]
    fn example_config_parses_with_valid_pubkey() {
        let example = include_str!("../config.example.toml");
        let patched = example.replace("npub1...", SAMPLE_NPUB);
        let cfg = Config::from_toml_str(&patched).unwrap();
        assert_eq!(cfg.operator_pubkey, SAMPLE_HEX);
        assert_eq!(cfg.relay_url, "wss://dm.example.com");
    }
}
