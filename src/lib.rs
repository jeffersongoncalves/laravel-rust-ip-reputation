//! IP reputation for Laravel for Rust: ask VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX,
//! Shodan InternetDB, IPQualityScore or CrowdSec CTI what they know about a public IP, keep the
//! verdict in the cache, and never spend more than each provider's free tier allows.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use laravel::cache::{self, Repository};
use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::{Inject, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::client::{self, PendingRequest, Response};
use laravel::time::{Timestamp, civil, tz::TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// Providers, windows, config
// ---------------------------------------------------------------------------------------------

/// A bundled provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    VirusTotal,
    AbuseIpDb,
    GreyNoise,
    Otx,
    Shodan,
    IpQualityScore,
    CrowdSec,
}

impl Provider {
    pub const ALL: [Self; 7] = [
        Self::VirusTotal,
        Self::AbuseIpDb,
        Self::GreyNoise,
        Self::Otx,
        Self::Shodan,
        Self::IpQualityScore,
        Self::CrowdSec,
    ];

    /// Config name: `virustotal`, `abuseipdb`, `greynoise`, `otx`, `shodan`, `ipqualityscore`,
    /// `crowdsec`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::VirusTotal => "virustotal",
            Self::AbuseIpDb => "abuseipdb",
            Self::GreyNoise => "greynoise",
            Self::Otx => "otx",
            Self::Shodan => "shodan",
            Self::IpQualityScore => "ipqualityscore",
            Self::CrowdSec => "crowdsec",
        }
    }

    /// Env var holding the API key (Shodan InternetDB needs none).
    #[must_use]
    pub fn key_env(self) -> Option<&'static str> {
        match self {
            Self::VirusTotal => Some("VIRUSTOTAL_API_KEY"),
            Self::AbuseIpDb => Some("ABUSEIPDB_API_KEY"),
            Self::GreyNoise => Some("GREYNOISE_API_KEY"),
            Self::Otx => Some("OTX_API_KEY"),
            Self::Shodan => None,
            Self::IpQualityScore => Some("IPQUALITYSCORE_API_KEY"),
            Self::CrowdSec => Some("CROWDSEC_CTI_API_KEY"),
        }
    }

    fn env_prefix(self) -> &'static str {
        match self {
            Self::VirusTotal => "VIRUSTOTAL",
            Self::AbuseIpDb => "ABUSEIPDB",
            Self::GreyNoise => "GREYNOISE",
            Self::Otx => "OTX",
            Self::Shodan => "SHODAN",
            Self::IpQualityScore => "IPQUALITYSCORE",
            Self::CrowdSec => "CROWDSEC",
        }
    }

    /// The window a 429 most likely means for this provider.
    #[must_use]
    pub fn rate_limit_window(self) -> Window {
        match self {
            Self::AbuseIpDb => Window::PerDay,
            Self::IpQualityScore => Window::PerMonth,
            _ => Window::PerMinute,
        }
    }

    fn default_base_url(self) -> &'static str {
        match self {
            Self::VirusTotal => "https://www.virustotal.com/api/v3",
            Self::AbuseIpDb => "https://api.abuseipdb.com/api/v2",
            Self::GreyNoise => "https://api.greynoise.io",
            Self::Otx => "https://otx.alienvault.com/api/v1",
            Self::Shodan => "https://internetdb.shodan.io",
            Self::IpQualityScore => "https://ipqualityscore.com/api/json/ip",
            Self::CrowdSec => "https://cti.api.crowdsec.net/v2",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Provider {
    type Err = IpReputationError;

    fn from_str(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|provider| provider.name() == value.to_ascii_lowercase())
            .ok_or_else(|| IpReputationError::UnknownProvider(value.to_owned()))
    }
}

/// A calendar quota window, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    PerMinute,
    PerDay,
    PerMonth,
}

impl Window {
    pub const ALL: [Self; 3] = [Self::PerMinute, Self::PerDay, Self::PerMonth];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::PerMinute => "per_minute",
            Self::PerDay => "per_day",
            Self::PerMonth => "per_month",
        }
    }
}

/// Requests allowed per window; `None` = no limit of ours (a 429 still stops the calls until
/// its `Retry-After`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub per_minute: Option<u64>,
    pub per_day: Option<u64>,
    pub per_month: Option<u64>,
}

impl Limits {
    #[must_use]
    pub fn get(&self, window: Window) -> Option<u64> {
        match window {
            Window::PerMinute => self.per_minute,
            Window::PerDay => self.per_day,
            Window::PerMonth => self.per_month,
        }
    }
}

/// One provider's settings. Fields a provider doesn't use are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverConfig {
    /// `<PROVIDER>_API_KEY` (`CROWDSEC_CTI_API_KEY` for CrowdSec).
    pub api_key: String,
    /// `VIRUSTOTAL_BASE_URL` for VirusTotal; the provider's API otherwise.
    pub base_url: String,
    /// `<PROVIDER>_TIMEOUT`, seconds, default 10.
    pub timeout: u64,
    /// Lookups allowed. Defaults = the free plan where the provider publishes it.
    pub limits: Limits,
    /// AbuseIPDB: reports allowed (`report()`), 1000/day.
    pub report_limits: Limits,
    /// AbuseIPDB: reports considered, 1-365 days (90).
    pub max_age_days: u32,
    /// AbuseIPDB `abuseConfidenceScore` (75) / IPQualityScore `fraud_score` (90) from which the
    /// IP is malicious.
    pub threshold: i64,
    /// IPQualityScore `fraud_score` from which the IP is suspicious (75).
    pub suspicious_threshold: i64,
    /// IPQualityScore strictness 0-3 (0).
    pub strictness: u8,
    /// Shodan tags that make an IP malicious.
    pub malicious_tags: Vec<String>,
}

impl DriverConfig {
    /// The defaults of `provider` (no API key).
    #[must_use]
    pub fn defaults(provider: Provider) -> Self {
        let limits = match provider {
            Provider::VirusTotal => Limits {
                per_minute: Some(4),
                per_day: Some(500),
                per_month: Some(15_500),
            },
            Provider::AbuseIpDb => Limits {
                per_day: Some(1000),
                ..Limits::default()
            },
            Provider::IpQualityScore => Limits {
                per_month: Some(1000),
                ..Limits::default()
            },
            _ => Limits::default(),
        };
        Self {
            api_key: String::new(),
            base_url: provider.default_base_url().to_owned(),
            timeout: 10,
            limits,
            report_limits: Limits {
                per_day: Some(1000),
                ..Limits::default()
            },
            max_age_days: 90,
            threshold: if provider == Provider::IpQualityScore {
                90
            } else {
                75
            },
            suspicious_threshold: 75,
            strictness: 0,
            malicious_tags: ["compromised", "malware", "c2"].map(String::from).to_vec(),
        }
    }
}

/// RIPEstat settings for [`IpReputation::network`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    /// `IP_REPUTATION_RIPESTAT_URL`, default `https://stat.ripe.net/data`.
    pub base_url: String,
    /// `IP_REPUTATION_RIPESTAT_SOURCEAPP`: names your app to RIPE.
    pub sourceapp: Option<String>,
    /// `IP_REPUTATION_RIPESTAT_TIMEOUT`, seconds (10).
    pub timeout: u64,
    /// `IP_REPUTATION_NETWORK_CACHE_TTL`, seconds (one week).
    pub cache_ttl: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            base_url: "https://stat.ripe.net/data".into(),
            sourceapp: None,
            timeout: 10,
            cache_ttl: 604_800,
        }
    }
}

/// Package config, read from env vars by [`IpReputationServiceProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpReputationConfig {
    /// `IP_REPUTATION_DRIVER`, default `virustotal`.
    pub driver: Provider,
    /// `IP_REPUTATION_CACHE_TTL`: seconds a verdict is reused (one day).
    pub cache_ttl: u64,
    /// `IP_REPUTATION_CACHE_STORE`: cache store for verdicts and quota counters; `None` = the
    /// default store. Use a shared store (redis, database) when several servers share one key.
    pub cache_store: Option<String>,
    pub network: NetworkConfig,
    pub drivers: BTreeMap<Provider, DriverConfig>,
}

impl Default for IpReputationConfig {
    fn default() -> Self {
        Self {
            driver: Provider::VirusTotal,
            cache_ttl: 86_400,
            cache_store: None,
            network: NetworkConfig::default(),
            drivers: Provider::ALL
                .into_iter()
                .map(|provider| (provider, DriverConfig::defaults(provider)))
                .collect(),
        }
    }
}

impl IpReputationConfig {
    /// Settings of `provider` (its defaults when missing).
    #[must_use]
    pub fn driver(&self, provider: Provider) -> DriverConfig {
        self.drivers
            .get(&provider)
            .cloned()
            .unwrap_or_else(|| DriverConfig::defaults(provider))
    }
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// A failed check.
#[derive(Debug)]
pub enum IpReputationError {
    /// Anything but a public IPv4/IPv6 address; nothing was sent.
    NotPublic(String),
    UnknownProvider(String),
    /// The provider needs an API key and none is set.
    MissingKey(Provider),
    /// No requests left in `window` (ours or the provider's 429). Retry in `retry_after` seconds.
    QuotaExceeded {
        provider: String,
        window: String,
        retry_after: u64,
    },
    /// The provider refused the call.
    Api {
        provider: String,
        status: u16,
        message: String,
    },
    Http(client::Error),
    /// The cache store failed.
    Cache(laravel::Error),
}

impl fmt::Display for IpReputationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPublic(ip) => write!(f, "[{ip}] is not a public IP address."),
            Self::UnknownProvider(name) => write!(f, "Unknown IP reputation driver [{name}]."),
            Self::MissingKey(provider) => write!(
                f,
                "{provider} API key missing: set {}.",
                provider.key_env().unwrap_or("its API key")
            ),
            Self::QuotaExceeded {
                provider,
                window,
                retry_after,
            } => write!(
                f,
                "{provider} {window} quota exceeded, retry in {retry_after}s."
            ),
            Self::Api {
                provider, message, ..
            } => write!(f, "{provider}: {message}"),
            Self::Http(error) => write!(f, "IP reputation request failed: {error}"),
            Self::Cache(error) => write!(f, "IP reputation cache failed: {error}"),
        }
    }
}

impl std::error::Error for IpReputationError {}

pub type Result<T> = std::result::Result<T, IpReputationError>;

fn cache_error(error: laravel::Error) -> IpReputationError {
    IpReputationError::Cache(error)
}

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

pub const VERDICT_MALICIOUS: &str = "malicious";
pub const VERDICT_SUSPICIOUS: &str = "suspicious";
pub const VERDICT_CLEAN: &str = "clean";

/// What one provider knows about one IP. Counts are the provider's (antivirus engines, pulses,
/// CVEs...) or 0/1 flags; details are `None` when the provider doesn't say.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reputation {
    pub ip: String,
    pub provider: Provider,
    pub malicious: i64,
    pub suspicious: i64,
    pub harmless: i64,
    pub undetected: i64,
    pub score: Option<i64>,
    pub country: Option<String>,
    pub asn: Option<i64>,
    pub as_owner: Option<String>,
    pub network: Option<String>,
    pub analyzed_at: Option<Timestamp>,
    pub checked_at: Timestamp,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl Reputation {
    /// An empty (clean) result of `provider` checked now.
    #[must_use]
    pub fn new(ip: &str, provider: Provider) -> Self {
        Self {
            ip: ip.to_owned(),
            provider,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            score: None,
            country: None,
            asn: None,
            as_owner: None,
            network: None,
            analyzed_at: None,
            checked_at: Timestamp::now(),
            tags: Vec::new(),
        }
    }

    #[must_use]
    pub fn is_malicious(&self, threshold: i64) -> bool {
        self.malicious >= threshold.max(1)
    }

    #[must_use]
    pub fn is_suspicious(&self) -> bool {
        self.malicious == 0 && self.suspicious > 0
    }

    /// `malicious`, `suspicious` or `clean`.
    #[must_use]
    pub fn verdict(&self) -> &'static str {
        if self.is_malicious(1) {
            VERDICT_MALICIOUS
        } else if self.is_suspicious() {
            VERDICT_SUSPICIOUS
        } else {
            VERDICT_CLEAN
        }
    }
}

/// BGP prefix, origin AS and registry country of one IP (RIPEstat).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub ip: String,
    pub announced: bool,
    pub prefix: Option<String>,
    pub asn: Option<i64>,
    pub as_name: Option<String>,
    pub registry_country: Option<String>,
    pub registry_block: Option<String>,
    pub checked_at: Timestamp,
}

// ---------------------------------------------------------------------------------------------
// Quota
// ---------------------------------------------------------------------------------------------

/// Seconds until `window` resets (at least 1).
#[must_use]
pub fn resets_in(window: Window) -> u64 {
    let now = Timestamp::now().as_second();
    let left = match window {
        Window::PerMinute => 60 - now.rem_euclid(60),
        Window::PerDay => 86_400 - now.rem_euclid(86_400),
        Window::PerMonth => month_end(now) - now,
    };
    u64::try_from(left.max(1)).unwrap_or(1)
}

fn month_end(now: i64) -> i64 {
    let date = Timestamp::from_second(now)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(TimeZone::UTC)
        .date();
    let (year, month) = if date.month() == 12 {
        (date.year() + 1, 1)
    } else {
        (date.year(), date.month() + 1)
    };
    civil::date(year, month, 1)
        .to_zoned_datetime(TimeZone::UTC)
        .map_or(now + 1, |zoned| zoned.timestamp().as_second())
}

fn window_bucket(window: Window) -> String {
    let now = Timestamp::now();
    match window {
        Window::PerMinute => (now.as_second().div_euclid(60)).to_string(),
        Window::PerDay => (now.as_second().div_euclid(86_400)).to_string(),
        Window::PerMonth => {
            let date = now.to_zoned_datetime(TimeZone::UTC).date();
            format!("{}-{:02}", date.year(), date.month())
        }
    }
}

/// Calendar-window request counters in the cache: per minute, per UTC day and per UTC month.
///
/// ponytail: counters live in the cache, so a cache flush forgets what was spent. Move them to a
/// table if that ever matters more than one extra day.
#[derive(Debug, Clone)]
pub struct Quota {
    store: Option<String>,
    name: String,
    limits: Limits,
}

impl Quota {
    #[must_use]
    pub fn new(store: Option<String>, name: &str, limits: Limits) -> Self {
        Self {
            store,
            name: name.to_owned(),
            limits,
        }
    }

    fn repository(&self) -> Result<Repository> {
        repository(self.store.as_deref())
    }

    fn key(&self, window: Window) -> String {
        format!(
            "ip-reputation:quota:{}:{}:{}",
            self.name,
            window.name(),
            window_bucket(window)
        )
    }

    fn limited(&self) -> impl Iterator<Item = (Window, u64)> + '_ {
        Window::ALL
            .into_iter()
            .filter_map(|window| self.limits.get(window).map(|limit| (window, limit)))
    }

    /// Take one request out of every window, or none at all.
    ///
    /// # Errors
    ///
    /// [`IpReputationError::QuotaExceeded`] when a window is full; the cache's error otherwise.
    pub async fn consume(&self) -> Result<()> {
        let repository = self.repository()?;
        let mut taken = Vec::new();
        for (window, limit) in self.limited() {
            let key = self.key(window);
            let ttl = Duration::from_secs(resets_in(window) + 60);
            let used = repository
                .increment_or_add(&key, 1, ttl)
                .await
                .map_err(cache_error)?;
            taken.push(key);
            if u64::try_from(used).unwrap_or(0) > limit {
                for undo in &taken {
                    repository.decrement(undo, 1).await.map_err(cache_error)?;
                }
                return Err(IpReputationError::QuotaExceeded {
                    provider: self.name.clone(),
                    window: window.name().into(),
                    retry_after: resets_in(window),
                });
            }
        }
        Ok(())
    }

    /// The provider said a window is full (HTTP 429): stop asking until it resets.
    ///
    /// # Errors
    ///
    /// When the cache fails.
    pub async fn exhaust(&self, window: Window) -> Result<()> {
        if let Some(limit) = self.limits.get(window) {
            let ttl = Duration::from_secs(resets_in(window) + 60);
            self.repository()?
                .put(&self.key(window), limit, ttl)
                .await
                .map_err(cache_error)?;
        }
        Ok(())
    }

    /// Requests left per window, `None` = unlimited.
    ///
    /// # Errors
    ///
    /// When the cache fails.
    pub async fn remaining(&self) -> Result<Vec<(Window, Option<u64>)>> {
        let repository = self.repository()?;
        let mut remaining = Vec::new();
        for window in Window::ALL {
            let left = match self.limits.get(window) {
                None => None,
                Some(limit) => {
                    let used: u64 = repository
                        .get(&self.key(window))
                        .await
                        .map_err(cache_error)?
                        .unwrap_or(0);
                    Some(limit.saturating_sub(used))
                }
            };
            remaining.push((window, left));
        }
        Ok(remaining)
    }

    /// Whether one more request fits in every window.
    ///
    /// # Errors
    ///
    /// When the cache fails.
    pub async fn available(&self) -> Result<bool> {
        Ok(!self
            .remaining()
            .await?
            .iter()
            .any(|(_, left)| *left == Some(0)))
    }
}

fn repository(store: Option<&str>) -> Result<Repository> {
    match store {
        Some(name) => cache::store(name),
        None => cache::manager().default_store(),
    }
    .map_err(cache_error)
}

// ---------------------------------------------------------------------------------------------
// The manager
// ---------------------------------------------------------------------------------------------

/// AbuseIPDB report categories (<https://www.abuseipdb.com/categories>) a scanner guard deals with.
pub mod categories {
    pub const PORT_SCAN: u8 = 14;
    pub const HACKING: u8 = 15;
    pub const BRUTE_FORCE: u8 = 18;
    pub const BAD_WEB_BOT: u8 = 19;
    pub const WEB_APP_ATTACK: u8 = 21;
    pub const SSH: u8 = 22;
}

/// Checks IPs. Inject with `Inject<IpReputation>`.
#[derive(Debug, Clone, Default)]
pub struct IpReputation {
    config: IpReputationConfig,
}

#[allow(clippy::missing_errors_doc)]
impl IpReputation {
    #[must_use]
    pub fn new(config: IpReputationConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &IpReputationConfig {
        &self.config
    }

    /// Whether `ip` is a public IPv4/IPv6 address (no private, loopback, link-local, reserved
    /// or IPv4-mapped range).
    #[must_use]
    pub fn is_public(ip: &str) -> bool {
        match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                let first = v4.octets()[0];
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || first == 0
                    || first >= 240)
            }
            Ok(IpAddr::V6(v6)) => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.to_ipv4_mapped().is_some())
            }
            Err(_) => false,
        }
    }

    /// Quota counters of `provider` (default driver when `None`).
    #[must_use]
    pub fn quota(&self, provider: Option<Provider>) -> Quota {
        let provider = provider.unwrap_or(self.config.driver);
        Quota::new(
            self.config.cache_store.clone(),
            provider.name(),
            self.config.driver(provider).limits,
        )
    }

    /// Whether `provider` can take one more lookup right now.
    pub async fn available(&self, provider: Option<Provider>) -> Result<bool> {
        self.quota(provider).available().await
    }

    fn result_key(ip: &str, provider: Provider) -> String {
        format!("ip-reputation:result:{provider}:{ip}")
    }

    /// Reputation of one public IP, from the cache when it was checked within `cache_ttl`.
    /// `fresh` skips the cache (and spends quota).
    pub async fn check(
        &self,
        ip: &str,
        fresh: bool,
        provider: Option<Provider>,
    ) -> Result<Reputation> {
        if !Self::is_public(ip) {
            return Err(IpReputationError::NotPublic(ip.to_owned()));
        }
        let provider = provider.unwrap_or(self.config.driver);
        if !fresh && let Some(cached) = self.cached(ip, Some(provider)).await? {
            return Ok(cached);
        }
        let reputation = self.lookup(ip, Some(provider)).await?;
        repository(self.config.cache_store.as_deref())?
            .put(
                &Self::result_key(ip, provider),
                &reputation,
                Duration::from_secs(self.config.cache_ttl),
            )
            .await
            .map_err(cache_error)?;
        Ok(reputation)
    }

    /// The cached result, without ever calling the API.
    pub async fn cached(&self, ip: &str, provider: Option<Provider>) -> Result<Option<Reputation>> {
        let provider = provider.unwrap_or(self.config.driver);
        // A value that no longer reads as a Reputation (older shape) counts as a miss.
        Ok(repository(self.config.cache_store.as_deref())?
            .get::<Reputation>(&Self::result_key(ip, provider))
            .await
            .unwrap_or(None))
    }

    /// Uncached call: one quota slot, a 429 as [`IpReputationError::QuotaExceeded`], a 404 as
    /// a clean result ("the provider knows nothing bad about this IP").
    pub async fn lookup(&self, ip: &str, provider: Option<Provider>) -> Result<Reputation> {
        let provider = provider.unwrap_or(self.config.driver);
        let config = self.config.driver(provider);
        if provider.key_env().is_some() && config.api_key.trim().is_empty() {
            return Err(IpReputationError::MissingKey(provider));
        }
        let quota = self.quota(Some(provider));
        quota.consume().await?;

        let response = request(provider, &config, ip)
            .await
            .map_err(IpReputationError::Http)?;
        let status = response.status().as_u16();
        if status == 429 {
            let window = provider.rate_limit_window();
            quota.exhaust(window).await?;
            return Err(IpReputationError::QuotaExceeded {
                provider: provider.name().into(),
                window: window.name().into(),
                retry_after: retry_after(&response, window),
            });
        }
        if status == 404 {
            return map(provider, &config, &quota, ip, &json!({})).await;
        }
        let body: Value = response.json().unwrap_or(Value::Null);
        if response.failed() {
            return Err(api_error(provider.name(), status, &body, &response));
        }
        map(provider, &config, &quota, ip, &body).await
    }

    /// BGP prefix, origin AS and registry country of one public IP, from RIPEstat (no key).
    /// Cached for `network.cache_ttl`; `fresh` skips the cache.
    pub async fn network(&self, ip: &str, fresh: bool) -> Result<Network> {
        if !Self::is_public(ip) {
            return Err(IpReputationError::NotPublic(ip.to_owned()));
        }
        let key = format!("ip-reputation:network:{ip}");
        let repository = repository(self.config.cache_store.as_deref())?;
        if !fresh && let Ok(Some(cached)) = repository.get::<Network>(&key).await {
            return Ok(cached);
        }

        let config = &self.config.network;
        let mut query = vec![("resource", ip.to_owned())];
        if let Some(app) = config.sourceapp.as_ref().filter(|app| !app.is_empty()) {
            query.push(("sourceapp", app.clone()));
        }
        let fetch = async |path: &str| -> Result<Value> {
            let response = PendingRequest::new()
                .base_url(config.base_url.trim_end_matches('/'))
                .accept_json()
                .timeout(Duration::from_secs(config.timeout))
                .get(path)
                .query(query.clone())
                .send()
                .await
                .map_err(IpReputationError::Http)?;
            let body: Value = response.json().unwrap_or(Value::Null);
            if response.failed() {
                return Err(api_error(
                    "ripestat",
                    response.status().as_u16(),
                    &body,
                    &response,
                ));
            }
            Ok(body)
        };
        let prefix = fetch("/prefix-overview/data.json").await?["data"].clone();
        let geo = fetch("/rir-geo/data.json").await?["data"]["located_resources"][0].clone();
        let announced = prefix["announced"].as_bool().unwrap_or(false);
        let network = Network {
            ip: ip.to_owned(),
            announced,
            prefix: string(&prefix, "resource").filter(|_| announced),
            asn: prefix["asns"][0]["asn"].as_i64(),
            as_name: string(&prefix["asns"][0], "holder"),
            registry_country: string(&geo, "location"),
            registry_block: string(&geo, "resource"),
            checked_at: Timestamp::now(),
        };
        repository
            .put(&key, &network, Duration::from_secs(config.cache_ttl))
            .await
            .map_err(cache_error)?;
        Ok(network)
    }

    /// Quota counters of AbuseIPDB reports.
    #[must_use]
    pub fn report_quota(&self) -> Quota {
        Quota::new(
            self.config.cache_store.clone(),
            "abuseipdb-report",
            self.config.driver(Provider::AbuseIpDb).report_limits,
        )
    }

    /// Report an abusive IP to AbuseIPDB (`POST /report`); spends the `report_limits` quota.
    /// AbuseIPDB takes the same IP once per 15 minutes: a refusal (429) is a `QuotaExceeded` in
    /// window `report`. `comment` is shown publicly: never put personal data in it. Returns the
    /// IP's abuse confidence score after the report.
    pub async fn report(
        &self,
        ip: &str,
        categories: &[u8],
        comment: Option<&str>,
        at: Option<Timestamp>,
    ) -> Result<i64> {
        let config = self.config.driver(Provider::AbuseIpDb);
        if config.api_key.trim().is_empty() {
            return Err(IpReputationError::MissingKey(Provider::AbuseIpDb));
        }
        self.report_quota().consume().await?;

        let mut form = vec![
            ("ip", ip.to_owned()),
            (
                "categories",
                categories
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        ];
        if let Some(comment) = comment {
            form.push(("comment", comment.to_owned()));
        }
        if let Some(at) = at {
            form.push(("timestamp", at.to_string()));
        }
        let response = client(&config)
            .header("Key", &config.api_key)
            .post("/report")
            .form(form)
            .send()
            .await
            .map_err(IpReputationError::Http)?;
        let status = response.status().as_u16();
        if status == 429 {
            return Err(IpReputationError::QuotaExceeded {
                provider: "abuseipdb".into(),
                window: "report".into(),
                retry_after: retry_after(&response, Window::PerMinute),
            });
        }
        let body: Value = response.json().unwrap_or(Value::Null);
        if response.failed() {
            return Err(api_error("abuseipdb", status, &body, &response));
        }
        Ok(body["data"]["abuseConfidenceScore"].as_i64().unwrap_or(0))
    }
}

// ---------------------------------------------------------------------------------------------
// Drivers
// ---------------------------------------------------------------------------------------------

fn client(config: &DriverConfig) -> PendingRequest {
    PendingRequest::new()
        .base_url(config.base_url.trim_end_matches('/'))
        .accept_json()
        .timeout(Duration::from_secs(config.timeout))
}

fn encode(value: &str) -> String {
    // IPs and API keys only: escape what isn't unreserved in a path segment.
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

async fn request(
    provider: Provider,
    config: &DriverConfig,
    ip: &str,
) -> std::result::Result<Response, client::Error> {
    let key = config.api_key.as_str();
    let ip_path = encode(ip);
    let request = match provider {
        Provider::VirusTotal => client(config)
            .header("x-apikey", key)
            .get(format!("/ip_addresses/{ip_path}")),
        Provider::AbuseIpDb => client(config).header("Key", key).get("/check").query(vec![
            ("ipAddress", ip.to_owned()),
            ("maxAgeInDays", config.max_age_days.to_string()),
        ]),
        Provider::GreyNoise => client(config)
            .header("key", key)
            .get(format!("/v3/ip/{ip_path}")),
        Provider::Otx => {
            let kind = if ip.contains(':') { "IPv6" } else { "IPv4" };
            client(config)
                .header("X-OTX-API-KEY", key)
                .get(format!("/indicators/{kind}/{ip_path}/general"))
        }
        Provider::Shodan => client(config).get(format!("/{ip_path}")),
        // ponytail: the key goes in the path (IPQS has no header auth); keep client logging off for this host.
        Provider::IpQualityScore => client(config)
            .get(format!("/{}/{ip_path}", encode(key)))
            .query(vec![("strictness", config.strictness.to_string())]),
        Provider::CrowdSec => client(config)
            .header("x-api-key", key)
            .get(format!("/smoke/{ip_path}")),
    };
    request.send().await
}

async fn map(
    provider: Provider,
    config: &DriverConfig,
    quota: &Quota,
    ip: &str,
    json: &Value,
) -> Result<Reputation> {
    let mut r = Reputation::new(ip, provider);
    match provider {
        Provider::VirusTotal => {
            let a = &json["data"]["attributes"];
            let stats = &a["last_analysis_stats"];
            r.malicious = int(&stats["malicious"]).unwrap_or(0);
            r.suspicious = int(&stats["suspicious"]).unwrap_or(0);
            r.harmless = int(&stats["harmless"]).unwrap_or(0);
            r.undetected = int(&stats["undetected"]).unwrap_or(0);
            r.score = int(&a["reputation"]);
            r.country = string(a, "country");
            r.asn = int(&a["asn"]);
            r.as_owner = string(a, "as_owner");
            r.network = string(a, "network");
            r.analyzed_at = date(&a["last_analysis_date"]);
            r.tags = strings(&a["tags"]);
        }
        Provider::AbuseIpDb => {
            let d = &json["data"];
            let score = int(&d["abuseConfidenceScore"]).unwrap_or(0);
            r.malicious = i64::from(score >= config.threshold);
            r.suspicious = i64::from(score > 0 && score < config.threshold);
            r.harmless = i64::from(d["isWhitelisted"] == Value::Bool(true));
            r.score = d.is_object().then_some(score);
            r.country = string(d, "countryCode");
            r.as_owner = string(d, "isp");
            r.analyzed_at = date(&d["lastReportedAt"]);
            r.tags = [
                string(d, "usageType"),
                (d["isTor"] == Value::Bool(true)).then(|| "tor".to_owned()),
                int(&d["totalReports"]).map(|n| format!("reports:{n}")),
            ]
            .into_iter()
            .flatten()
            .collect();
        }
        Provider::GreyNoise => {
            let scanner = &json["internet_scanner_intelligence"];
            let business = &json["business_service_intelligence"];
            let found = scanner["found"] == Value::Bool(true);
            let business_found = business["found"] == Value::Bool(true);
            let class = if found {
                scanner["classification"].as_str()
            } else {
                None
            };
            let actor = string(scanner, "actor");
            r.malicious = i64::from(class == Some("malicious"));
            r.suspicious = i64::from(class == Some("suspicious"));
            r.harmless = i64::from(class == Some("benign") || business_found);
            r.country = string(&scanner["metadata"], "source_country_code");
            r.asn = asn(&scanner["metadata"]["asn"]);
            r.as_owner =
                string(&scanner["metadata"], "organization").or_else(|| string(business, "name"));
            r.analyzed_at = date(&scanner["last_seen_timestamp"]);
            let mut tags: Vec<String> = scanner["tags"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|tag| {
                    tag.as_str()
                        .map(str::to_owned)
                        .or_else(|| string(tag, "name"))
                        .unwrap_or_default()
                })
                .collect();
            tags.extend(
                [
                    actor
                        .filter(|actor| actor != "unknown")
                        .map(|actor| format!("actor:{actor}")),
                    (scanner["tor"] == Value::Bool(true)).then(|| "tor".into()),
                    (scanner["vpn"] == Value::Bool(true)).then(|| "vpn".into()),
                    (scanner["bot"] == Value::Bool(true)).then(|| "bot".into()),
                    business_found.then(|| {
                        format!(
                            "business:{}",
                            string(business, "name").unwrap_or_else(|| "unknown".into())
                        )
                    }),
                ]
                .into_iter()
                .flatten(),
            );
            tags.retain(|tag| !tag.is_empty());
            r.tags = tags;
        }
        Provider::Otx => {
            let allowlisted = json["validation"]
                .as_array()
                .is_some_and(|items| !items.is_empty());
            let pulses = int(&json["pulse_info"]["count"]).unwrap_or(0);
            let asn_text = string(json, "asn");
            r.malicious = if allowlisted { 0 } else { pulses };
            r.harmless = i64::from(allowlisted);
            r.score = int(&json["reputation"]);
            r.country = string(json, "country_code");
            r.asn = asn_text.as_deref().and_then(|text| asn(&Value::from(text)));
            // "AS15169 Google LLC" → "Google LLC"
            r.as_owner = asn_text.and_then(|text| {
                let owner = match text.get(..2) {
                    Some(prefix) if prefix.eq_ignore_ascii_case("AS") => {
                        let rest = text[2..].trim_start_matches(|c: char| c.is_ascii_digit());
                        if rest.len() < text.len() - 2 {
                            rest
                        } else {
                            text.as_str()
                        }
                    }
                    _ => text.as_str(),
                };
                let owner = owner.trim();
                (!owner.is_empty()).then(|| owner.to_owned())
            });
            if allowlisted {
                r.tags = vec!["allowlisted".into()];
            }
        }
        Provider::Shodan => {
            let tags = strings(&json["tags"]);
            let vulns = strings(&json["vulns"]);
            // ponytail: Shodan doesn't publish its tag list; these are the ones seen on hostile hosts. Configurable.
            r.malicious = i64::from(tags.iter().any(|tag| config.malicious_tags.contains(tag)));
            r.suspicious = i64::try_from(vulns.len()).unwrap_or(i64::MAX);
            let ports = json["ports"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|port| format!("port:{}", scalar(port).unwrap_or_default()));
            r.tags = tags.iter().cloned().chain(ports).chain(vulns).collect();
        }
        Provider::IpQualityScore => {
            if json["success"] == Value::Bool(false) {
                let message = string(json, "message")
                    .unwrap_or_else(|| "IPQualityScore request failed.".into());
                if message.to_lowercase().contains("credits") {
                    let window = provider.rate_limit_window();
                    quota.exhaust(window).await?;
                    return Err(IpReputationError::QuotaExceeded {
                        provider: provider.name().into(),
                        window: window.name().into(),
                        retry_after: resets_in(window),
                    });
                }
                return Err(IpReputationError::Api {
                    provider: provider.name().into(),
                    status: 200,
                    message,
                });
            }
            let score = int(&json["fraud_score"]);
            r.malicious = i64::from(score.is_some_and(|s| s >= config.threshold));
            r.suspicious = i64::from(
                score.is_some_and(|s| s >= config.suspicious_threshold && s < config.threshold),
            );
            r.score = score;
            r.country = string(json, "country_code");
            r.asn = int(&json["ASN"]);
            r.as_owner = string(json, "ISP").filter(|isp| isp != "N/A");
            const FLAGS: [(&str, &str); 11] = [
                ("proxy", "proxy"),
                ("vpn", "vpn"),
                ("tor", "tor"),
                ("active_vpn", "active_vpn"),
                ("active_tor", "active_tor"),
                ("recent_abuse", "recent_abuse"),
                ("frequent_abuser", "frequent_abuser"),
                ("high_risk_attacks", "high_risk_attacks"),
                ("bot_status", "bot"),
                ("is_crawler", "crawler"),
                ("security_scanner", "scanner"),
            ];
            r.tags = FLAGS
                .iter()
                .filter(|(field, _)| json[*field] == Value::Bool(true))
                .map(|(_, tag)| (*tag).to_owned())
                .collect();
        }
        Provider::CrowdSec => {
            let reputation = string(json, "reputation");
            let names = |items: &Value| -> Vec<String> {
                items
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|item| string(item, "name"))
                    .collect()
            };
            r.malicious = i64::from(reputation.as_deref() == Some("malicious"));
            r.suspicious = i64::from(reputation.as_deref() == Some("suspicious"));
            r.harmless = i64::from(
                reputation
                    .as_deref()
                    .is_some_and(|rep| !["malicious", "suspicious", "unknown"].contains(&rep)),
            );
            r.score = int(&json["scores"]["overall"]["total"]);
            r.country = string(&json["location"], "country");
            r.asn = int(&json["as_num"]);
            r.as_owner = string(json, "as_name");
            r.network = string(json, "ip_range");
            r.analyzed_at = date(&json["history"]["last_seen"]);
            r.tags = names(&json["behaviors"]);
            r.tags
                .extend(names(&json["classifications"]["classifications"]));
        }
    }
    Ok(r)
}

fn api_error(provider: &str, status: u16, body: &Value, response: &Response) -> IpReputationError {
    let message = ["message", "error", "detail"]
        .iter()
        .find_map(|key| string(body, key))
        .or_else(|| body["errors"][0]["detail"].as_str().map(str::to_owned))
        .or_else(|| {
            let text = response.text().trim().to_owned();
            (!text.is_empty() && text.len() <= 300).then_some(text)
        })
        .unwrap_or_else(|| format!("HTTP {status}"));
    IpReputationError::Api {
        provider: provider.into(),
        status,
        message,
    }
}

fn retry_after(response: &Response, window: Window) -> u64 {
    response
        .header("Retry-After")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or_else(|| resets_in(window))
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn string(value: &Value, key: &str) -> Option<String> {
    scalar(&value[key])
}

fn int(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64)),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(scalar)
        .collect()
}

/// "AS15169", "AS15169 Google LLC" or 15169 → 15169.
fn asn(value: &Value) -> Option<i64> {
    let text = scalar(value)?;
    let digits: String = text
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// A provider date (ISO 8601, "Y-m-d H:i:s" in UTC or a unix timestamp).
fn date(value: &Value) -> Option<Timestamp> {
    match value {
        Value::Number(number) => Timestamp::from_second(number.as_i64()?).ok(),
        Value::String(text) if !text.is_empty() => text.parse::<Timestamp>().ok().or_else(|| {
            text.replace(' ', "T")
                .parse::<civil::DateTime>()
                .ok()?
                .to_zoned_datetime(TimeZone::UTC)
                .ok()
                .map(|zoned| zoned.timestamp())
        }),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Command + provider
// ---------------------------------------------------------------------------------------------

/// `ip-reputation:check <ip> [--fresh] [--driver=]`.
#[derive(clap::Parser)]
#[command(
    name = "ip-reputation:check",
    about = "Check the reputation of a public IP"
)]
pub struct CheckCommand {
    /// The IP address.
    ip: String,
    /// Skip the cache (spends quota).
    #[arg(long)]
    fresh: bool,
    /// Provider; the configured default when missing.
    #[arg(long)]
    driver: Option<String>,
}

#[laravel::console::command]
impl CheckCommand {
    async fn handle(
        self,
        console: &mut laravel::console::Console,
        reputations: Inject<IpReputation>,
    ) -> laravel::Result<u8> {
        let provider = match self.driver.as_deref().filter(|d| !d.is_empty()) {
            Some(name) => match name.parse::<Provider>() {
                Ok(provider) => Some(provider),
                Err(error) => {
                    console.error(error.to_string());
                    return Ok(1);
                }
            },
            None => None,
        };
        let reputation = match reputations.check(&self.ip, self.fresh, provider).await {
            Ok(reputation) => reputation,
            Err(error) => {
                console.error(error.to_string());
                return Ok(1);
            }
        };
        console.line(format!(
            "{}  {}",
            reputation.ip,
            reputation.verdict().to_uppercase()
        ));
        let mut fields = serde_json::to_value(&reputation).unwrap_or_default();
        if let Some(object) = fields.as_object_mut() {
            object.remove("ip");
            for (field, value) in object.iter() {
                let shown = match value {
                    Value::Null => "-".to_owned(),
                    Value::String(text) => text.clone(),
                    Value::Array(items) if items.is_empty() => "-".to_owned(),
                    Value::Array(items) => items
                        .iter()
                        .filter_map(scalar)
                        .collect::<Vec<_>>()
                        .join(", "),
                    other => other.to_string(),
                };
                console.line(format!("  {field}: {shown}"));
            }
        }
        Ok(0)
    }
}

/// Registers [`IpReputation`] (from env vars) and `ip-reputation:check`.
pub struct IpReputationServiceProvider;

impl ServiceProvider for IpReputationServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let filled = |key: &str| env.get::<String>(key).filter(|v| !v.trim().is_empty());
        let defaults = IpReputationConfig::default();
        let drivers = Provider::ALL
            .into_iter()
            .map(|provider| {
                let mut driver = DriverConfig::defaults(provider);
                if let Some(key) = provider.key_env().and_then(filled) {
                    driver.api_key = key;
                }
                if provider == Provider::VirusTotal
                    && let Some(url) = filled("VIRUSTOTAL_BASE_URL")
                {
                    driver.base_url = url;
                }
                if let Some(timeout) = env.get::<u64>(&format!("{}_TIMEOUT", provider.env_prefix()))
                {
                    driver.timeout = timeout;
                }
                (provider, driver)
            })
            .collect();
        config.set(IpReputationConfig {
            driver: filled("IP_REPUTATION_DRIVER")
                .and_then(|name| name.parse().ok())
                .unwrap_or(defaults.driver),
            cache_ttl: env
                .get::<u64>("IP_REPUTATION_CACHE_TTL")
                .unwrap_or(defaults.cache_ttl),
            cache_store: filled("IP_REPUTATION_CACHE_STORE"),
            network: NetworkConfig {
                base_url: filled("IP_REPUTATION_RIPESTAT_URL").unwrap_or(defaults.network.base_url),
                sourceapp: filled("IP_REPUTATION_RIPESTAT_SOURCEAPP"),
                timeout: env
                    .get::<u64>("IP_REPUTATION_RIPESTAT_TIMEOUT")
                    .unwrap_or(defaults.network.timeout),
                cache_ttl: env
                    .get::<u64>("IP_REPUTATION_NETWORK_CACHE_TTL")
                    .unwrap_or(defaults.network.cache_ttl),
            },
            drivers,
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<IpReputationConfig>().clone();
        app.instance(IpReputation::new(config));
        app.commands().add::<CheckCommand>();
    }
}
