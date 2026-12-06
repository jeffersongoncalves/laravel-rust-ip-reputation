![Laravel Rust IP Reputation](banners/laravel-rust-ip-reputation.png)

# Laravel Rust IP Reputation

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-ip-reputation?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-ip-reputation/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-ip-reputation/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-ip-reputation/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-ip-reputation?style=flat-square)](LICENSE.md)

IP reputation for [Laravel for Rust](https://laravel.com/rust). Ask a provider what it knows about a public IP, keep the verdict in the cache, and stay inside each provider's free tier:

- VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX, Shodan InternetDB (no key), IPQualityScore and CrowdSec CTI;
- one `Reputation` shape for all of them, with a `malicious` / `suspicious` / `clean` verdict;
- quota counters per minute, UTC day and UTC month, kept in the cache (a 429 stops the calls until its `Retry-After`);
- AbuseIPDB reports;
- BGP prefix, origin AS and registry country from RIPEstat (no key);
- the `ip-reputation:check` command.

Built on the framework's HTTP client and cache: `laravel::http::client::fake()` works in your tests.

Rust port of [jeffersongoncalves/laravel-ip-reputation](https://github.com/jeffersongoncalves/laravel-ip-reputation).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-ip-reputation = { git = "https://github.com/jeffersongoncalves/laravel-rust-ip-reputation" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_ip_reputation::IpReputationServiceProvider);
    })
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `IP_REPUTATION_DRIVER` | `virustotal` | `virustotal`, `abuseipdb`, `greynoise`, `otx`, `shodan`, `ipqualityscore` or `crowdsec` |
| `IP_REPUTATION_CACHE_TTL` | `86400` | Seconds a verdict is reused |
| `IP_REPUTATION_CACHE_STORE` | default store | Store for verdicts and quota counters. Use a shared one (redis, database) when several servers share a key |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `OTX_API_KEY`, `IPQUALITYSCORE_API_KEY`, `CROWDSEC_CTI_API_KEY` | — | API keys |
| `<PROVIDER>_TIMEOUT` | `10` | Seconds, e.g. `ABUSEIPDB_TIMEOUT` |
| `VIRUSTOTAL_BASE_URL` | `https://www.virustotal.com/api/v3` | VirusTotal API |
| `IP_REPUTATION_RIPESTAT_URL` | `https://stat.ripe.net/data` | RIPEstat API |
| `IP_REPUTATION_RIPESTAT_SOURCEAPP` | — | Names your app to RIPE |
| `IP_REPUTATION_RIPESTAT_TIMEOUT` | `10` | Seconds |
| `IP_REPUTATION_NETWORK_CACHE_TTL` | `604800` | Seconds a network lookup is reused |

Default limits follow each free plan where the provider publishes it: VirusTotal 4/min, 500/day, 15.5K/month; AbuseIPDB 1000 checks and 1000 reports a day; IPQualityScore 1000/month. The others have none of ours. Thresholds and limits live in `DriverConfig`; to change them, register your own instance:

```rust
use laravel_rust_ip_reputation::{IpReputation, IpReputationConfig, Provider};

let mut config = IpReputationConfig::default();
if let Some(vt) = config.drivers.get_mut(&Provider::VirusTotal) {
    vt.api_key = "...".into();
    vt.limits.per_day = Some(20_000); // paid key
}
services.instance(IpReputation::new(config));
```

## Usage

```rust
use laravel::container::Inject;
use laravel_rust_ip_reputation::{IpReputation, IpReputationError, Provider, categories};

async fn example(ip: Inject<IpReputation>) -> Result<(), IpReputationError> {
    let reputation = ip.check("203.0.113.9", false, None).await?; // cached for IP_REPUTATION_CACHE_TTL
    if reputation.is_malicious(1) {
        // reputation.provider, score, country, asn, as_owner, network, tags...
    }

    ip.check("203.0.113.9", true, Some(Provider::AbuseIpDb)).await?; // fresh, another provider
    ip.cached("203.0.113.9", None).await?;                            // never calls the API
    ip.available(None).await?;                                         // quota left?

    ip.report("203.0.113.9", &[categories::WEB_APP_ATTACK], Some("GET /.env"), None).await?;
    let network = ip.network("203.0.113.9", false).await?;             // prefix, AS, registry country
    Ok(())
}
```

```bash
cargo run -- ip-reputation:check 203.0.113.9 --driver=greynoise --fresh
```

What each provider's counts mean:

| Provider | malicious | suspicious | harmless | score |
|---|---|---|---|---|
| VirusTotal | engines | engines | engines | community reputation (negative = bad) |
| AbuseIPDB | 1 from `threshold` (75) | 1 below it, above 0 | whitelisted | abuseConfidenceScore |
| GreyNoise | classification malicious | suspicious | benign or business service | — |
| OTX | pulses (0 when allowlisted) | — | allowlisted | OTX reputation |
| Shodan | a `malicious_tags` tag | CVE count | — | — |
| IPQualityScore | 1 from `threshold` (90) | 1 from `suspicious_threshold` (75) | — | fraud_score |
| CrowdSec | reputation malicious | suspicious | any other known reputation | overall total (0-5) |

A 404 from a provider means it knows nothing bad: a clean result, not an error.

Errors (the PHP package throws the same cases as exceptions):

- `NotPublic`: a private, loopback, link-local, reserved or IPv4-mapped address. Nothing is sent.
- `MissingKey`: the provider needs a key. Nothing is sent.
- `QuotaExceeded { provider, window, retry_after }`: our counters are full or the provider answered 429 (IPQualityScore: out of credits). AbuseIPDB refusing a report (same IP within 15 minutes) uses window `report`.
- `Api { provider, status, message }`: the provider refused the call.
- `Http`, `Cache`: the request or the cache store failed.

Custom drivers (`IpReputation::extend` in PHP) aren't supported: the providers are a closed enum.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
