use laravel::Application;
use laravel::config::Env;
use laravel::http::client;
use laravel_rust_ip_reputation::{
    IpReputation, IpReputationConfig, IpReputationError, IpReputationServiceProvider, Provider,
    categories,
};
use serde_json::json;

fn reputations() -> IpReputation {
    let mut config = IpReputationConfig::default();
    for driver in config.drivers.values_mut() {
        driver.api_key = "key".into();
    }
    IpReputation::new(config)
}

async fn run(test: impl AsyncFnOnce()) {
    Application::configure()
        .replace_env(Env::default())
        .create()
        .scope(test)
        .await;
}

#[test]
fn public_ips_only() {
    for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
        assert!(IpReputation::is_public(ip), "{ip}");
    }
    for ip in [
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "240.0.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:8.8.8.8",
        "nope",
    ] {
        assert!(!IpReputation::is_public(ip), "{ip}");
    }
}

#[tokio::test]
async fn virustotal_check_maps_and_caches() {
    run(async || {
        let http = client::fake().with(
            "*",
            json!({ "data": { "attributes": {
                "last_analysis_stats": { "malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 20 },
                "reputation": -12, "country": "NL", "asn": 1234, "as_owner": "Bad Host",
                "network": "203.0.113.0/24", "last_analysis_date": 1_700_000_000, "tags": ["scanner"]
            } } }),
        );
        let ip = reputations();
        let first = ip.check("203.0.113.9", false, None).await.unwrap();
        assert_eq!(first.provider, Provider::VirusTotal);
        assert_eq!((first.malicious, first.suspicious, first.harmless, first.undetected), (3, 1, 60, 20));
        assert_eq!(first.score, Some(-12));
        assert_eq!(first.asn, Some(1234));
        assert_eq!(first.as_owner.as_deref(), Some("Bad Host"));
        assert_eq!(first.analyzed_at.unwrap().as_second(), 1_700_000_000);
        assert_eq!(first.tags, ["scanner"]);
        assert_eq!(first.verdict(), "malicious");

        let again = ip.check("203.0.113.9", false, None).await.unwrap();
        assert_eq!(again, first);
        http.assert_sent_count(1);
        let sent = &http.sent()[0];
        assert_eq!(sent.url(), "https://www.virustotal.com/api/v3/ip_addresses/203.0.113.9");
        assert_eq!(sent.header("x-apikey"), Some("key"));

        assert_eq!(ip.cached("203.0.113.9", None).await.unwrap(), Some(first));
        ip.check("203.0.113.9", true, None).await.unwrap();
        http.assert_sent_count(2);
    })
    .await;
}

#[tokio::test]
async fn refuses_private_ips_and_missing_keys() {
    run(async || {
        let http = client::fake().with("*", json!({}));
        let ip = IpReputation::new(IpReputationConfig::default());
        assert!(matches!(
            ip.check("10.0.0.1", false, None).await,
            Err(IpReputationError::NotPublic(_))
        ));
        assert!(matches!(
            ip.check("8.8.8.8", false, None).await,
            Err(IpReputationError::MissingKey(Provider::VirusTotal))
        ));
        http.assert_nothing_sent();
        // Shodan InternetDB needs no key.
        ip.check("8.8.8.8", false, Some(Provider::Shodan))
            .await
            .unwrap();
        http.assert_sent_count(1);
    })
    .await;
}

#[tokio::test]
async fn quota_stops_the_lookup_past_the_limit() {
    run(async || {
        let http = client::fake().with("*", json!({}));
        let mut config = reputations().config().clone();
        // ponytail: a daily window, so the test can't straddle a minute boundary.
        let vt = config.drivers.get_mut(&Provider::VirusTotal).unwrap();
        vt.limits.per_minute = None;
        vt.limits.per_day = Some(4);
        let ip = IpReputation::new(config);
        for _ in 0..4 {
            ip.check("8.8.8.8", true, None).await.unwrap();
        }
        assert!(!ip.available(None).await.unwrap());
        let error = ip.check("8.8.8.8", true, None).await.unwrap_err();
        match error {
            IpReputationError::QuotaExceeded {
                provider,
                window,
                retry_after,
            } => {
                assert_eq!(provider, "virustotal");
                assert_eq!(window, "per_day");
                assert!((1..=86_400).contains(&retry_after));
            }
            other => panic!("{other:?}"),
        }
        http.assert_sent_count(4);
        let remaining = ip.quota(None).remaining().await.unwrap();
        assert_eq!(remaining[0].1, None);
        assert_eq!(remaining[1].1, Some(0));
        assert_eq!(remaining[2].1, Some(15_496));
    })
    .await;
}

#[tokio::test]
async fn a_429_exhausts_the_window_and_a_404_is_clean() {
    run(async || {
        let ip = reputations();
        let _http = client::fake().with(
            "*",
            client::response()
                .status(429)
                .header("Retry-After", "30")
                .json(json!({})),
        );
        match ip.check("8.8.8.8", true, None).await.unwrap_err() {
            IpReputationError::QuotaExceeded { retry_after, .. } => assert_eq!(retry_after, 30),
            other => panic!("{other:?}"),
        }
        assert!(!ip.available(None).await.unwrap());

        let _http = client::fake().with("*", client::response().status(404).json(json!({})));
        let clean = ip
            .check("1.1.1.1", true, Some(Provider::GreyNoise))
            .await
            .unwrap();
        assert_eq!(clean.verdict(), "clean");

        let _http = client::fake().with(
            "*",
            client::response()
                .status(401)
                .json(json!({ "error": "bad key" })),
        );
        match ip
            .check("1.1.1.1", true, Some(Provider::CrowdSec))
            .await
            .unwrap_err()
        {
            IpReputationError::Api {
                status, message, ..
            } => {
                assert_eq!(status, 401);
                assert_eq!(message, "bad key");
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
}

#[tokio::test]
async fn abuseipdb_check_and_report() {
    run(async || {
        let http = client::fake().with(
            "*",
            json!({ "data": {
                "abuseConfidenceScore": 80, "countryCode": "CN", "isp": "Some ISP",
                "usageType": "Data Center/Web Hosting/Transit", "isTor": true, "totalReports": 12,
                "lastReportedAt": "2026-11-01T10:00:00+00:00", "isWhitelisted": false
            } }),
        );
        let ip = reputations();
        let r = ip
            .check("8.8.4.4", false, Some(Provider::AbuseIpDb))
            .await
            .unwrap();
        assert_eq!((r.malicious, r.suspicious, r.score), (1, 0, Some(80)));
        assert_eq!(
            r.tags,
            ["Data Center/Web Hosting/Transit", "tor", "reports:12"]
        );
        assert!(r.analyzed_at.is_some());
        let sent = &http.sent()[0];
        assert!(
            sent.url()
                .starts_with("https://api.abuseipdb.com/api/v2/check?")
        );
        assert!(sent.url().contains("maxAgeInDays=90"));
        assert_eq!(sent.header("Key"), Some("key"));

        let score = ip
            .report(
                "8.8.4.4",
                &[categories::WEB_APP_ATTACK, categories::BAD_WEB_BOT],
                Some("probe /wp-login.php"),
                None,
            )
            .await
            .unwrap();
        assert_eq!(score, 80);
        let report = &http.sent()[1];
        assert_eq!(report.url(), "https://api.abuseipdb.com/api/v2/report");
        let data = report.data();
        assert_eq!(data["categories"], "21,19");
        assert_eq!(data["comment"], "probe /wp-login.php");
        assert_eq!(data["ip"], "8.8.4.4");
    })
    .await;
}

#[tokio::test]
async fn other_providers_map() {
    run(async || {
        let ip = reputations();

        let _http = client::fake().with(
            "*",
            json!({
                "internet_scanner_intelligence": {
                    "found": true, "classification": "malicious", "actor": "unknown",
                    "tags": [{ "name": "Mirai" }], "tor": false, "vpn": true,
                    "metadata": { "source_country_code": "US", "asn": "AS15169", "organization": "Org" },
                    "last_seen_timestamp": "2026-11-30 12:00:00"
                },
                "business_service_intelligence": { "found": false }
            }),
        );
        let g = ip.lookup("8.8.8.8", Some(Provider::GreyNoise)).await.unwrap();
        assert_eq!((g.malicious, g.asn), (1, Some(15169)));
        assert_eq!(g.tags, ["Mirai", "vpn"]);
        assert!(g.analyzed_at.is_some());

        let http = client::fake().with(
            "*",
            json!({ "validation": [], "pulse_info": { "count": 5 }, "reputation": 0,
                    "country_code": "RU", "asn": "AS15169 Google LLC" }),
        );
        let o = ip.lookup("2606:4700:4700::1111", Some(Provider::Otx)).await.unwrap();
        assert_eq!((o.malicious, o.asn), (5, Some(15169)));
        assert_eq!(o.as_owner.as_deref(), Some("Google LLC"));
        assert!(http.sent()[0].url().contains("/indicators/IPv6/"));

        let _http = client::fake().with(
            "*",
            json!({ "tags": ["compromised"], "vulns": ["CVE-1", "CVE-2"], "ports": [22, 80] }),
        );
        let s = ip.lookup("8.8.8.8", Some(Provider::Shodan)).await.unwrap();
        assert_eq!((s.malicious, s.suspicious), (1, 2));
        assert_eq!(s.tags, ["compromised", "port:22", "port:80", "CVE-1", "CVE-2"]);

        let http = client::fake().with(
            "*",
            json!({ "success": true, "fraud_score": 80, "country_code": "BR", "ASN": 28573,
                    "ISP": "N/A", "vpn": true, "bot_status": true }),
        );
        let q = ip.lookup("8.8.8.8", Some(Provider::IpQualityScore)).await.unwrap();
        assert_eq!((q.malicious, q.suspicious, q.as_owner), (0, 1, None));
        assert_eq!(q.tags, ["vpn", "bot"]);
        assert!(http.sent()[0].url().contains("/api/json/ip/key/8.8.8.8?strictness=0"));

        let _http = client::fake().with(
            "*",
            json!({ "reputation": "suspicious", "scores": { "overall": { "total": 3 } },
                    "location": { "country": "DE" }, "as_num": 3320, "as_name": "DTAG",
                    "ip_range": "8.8.8.0/24", "history": { "last_seen": "2026-12-01T00:00:00+00:00" },
                    "behaviors": [{ "name": "http:scan" }],
                    "classifications": { "classifications": [{ "name": "proxy:tor" }] } }),
        );
        let c = ip.lookup("8.8.8.8", Some(Provider::CrowdSec)).await.unwrap();
        assert_eq!((c.suspicious, c.score, c.asn), (1, Some(3), Some(3320)));
        assert_eq!(c.tags, ["http:scan", "proxy:tor"]);
        assert_eq!(c.verdict(), "suspicious");
    })
    .await;
}

#[tokio::test]
async fn ipqualityscore_out_of_credits_is_a_quota_error() {
    run(async || {
        let _http = client::fake().with(
            "*",
            json!({ "success": false, "message": "You have insufficient credits." }),
        );
        let ip = reputations();
        assert!(matches!(
            ip.lookup("8.8.8.8", Some(Provider::IpQualityScore)).await,
            Err(IpReputationError::QuotaExceeded { .. })
        ));
        assert!(!ip.available(Some(Provider::IpQualityScore)).await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn network_from_ripestat() {
    run(async || {
        let http = client::fake()
            .with(
                "*prefix-overview*",
                json!({ "data": { "announced": true, "resource": "8.8.8.0/24",
                                  "asns": [{ "asn": 15169, "holder": "GOOGLE" }] } }),
            )
            .with(
                "*rir-geo*",
                json!({ "data": { "located_resources": [{ "location": "US", "resource": "8.0.0.0/9" }] } }),
            );
        let ip = reputations();
        let network = ip.network("8.8.8.8", false).await.unwrap();
        assert!(network.announced);
        assert_eq!(network.prefix.as_deref(), Some("8.8.8.0/24"));
        assert_eq!(network.asn, Some(15169));
        assert_eq!(network.as_name.as_deref(), Some("GOOGLE"));
        assert_eq!(network.registry_country.as_deref(), Some("US"));
        assert_eq!(network.registry_block.as_deref(), Some("8.0.0.0/9"));
        ip.network("8.8.8.8", false).await.unwrap();
        http.assert_sent_count(2);
    })
    .await;
}

#[tokio::test]
async fn provider_reads_env() {
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("IP_REPUTATION_DRIVER", "abuseipdb"),
            ("ABUSEIPDB_API_KEY", "abuse-key"),
            ("IP_REPUTATION_CACHE_TTL", "60"),
            ("OTX_TIMEOUT", "3"),
        ]))
        .with_providers(|providers| {
            providers.add(IpReputationServiceProvider);
        })
        .create();
    let ip = app.resolve::<IpReputation>().await;
    let config = ip.config();
    assert_eq!(config.driver, Provider::AbuseIpDb);
    assert_eq!(config.cache_ttl, 60);
    assert_eq!(config.driver(Provider::AbuseIpDb).api_key, "abuse-key");
    assert_eq!(config.driver(Provider::Otx).timeout, 3);
    assert_eq!(
        config.driver(Provider::VirusTotal).limits.per_minute,
        Some(4)
    );
}
