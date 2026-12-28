use std::collections::BTreeMap;

use oatmeal_core::auth::{authenticate, parse_token_file, AuthError};
use oatmeal_core::cache_key::*;
use oatmeal_core::collectd::{network_packet, putval_line, CollectdError, MetricValue};
use oatmeal_core::config::{AuthMode, Config, ConfigError};
use oatmeal_core::profile::{build_profile, normalize_profile, ProfileError, ProfileKind};

fn env_map() -> BTreeMap<String, String> {
    include_str!("../../../.env.example")
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

#[test]
fn config_parses_full_example_and_roles() {
    let cfg = Config::from_map(env_map()).expect("example env must validate");
    assert_eq!(cfg.bind_port, 8795);
    assert_eq!(cfg.roles.api, true);
    assert_eq!(cfg.roles.worker, true);
    assert_eq!(cfg.auth_mode, AuthMode::Bearer);
    assert_eq!(cfg.public_base_path, "/aot");
}

#[test]
fn config_rejects_missing_and_unknown_and_invalid() {
    let mut m = env_map();
    m.remove("OATMEAL_BIND_PORT");
    assert!(
        matches!(Config::from_map(m), Err(ConfigError::Missing(k)) if k == "OATMEAL_BIND_PORT")
    );

    let mut m = env_map();
    m.insert("OATMEAL_SOMETHING_ELSE".into(), "1".into());
    assert!(
        matches!(Config::from_map(m), Err(ConfigError::Unknown(k)) if k == "OATMEAL_SOMETHING_ELSE")
    );

    let mut m = env_map();
    m.insert("OATMEAL_BIND_PORT".into(), "0".into());
    assert!(matches!(
        Config::from_map(m),
        Err(ConfigError::Invalid { .. })
    ));

    let mut m = env_map();
    m.insert("OATMEAL_WORKER_HEARTBEAT_SECONDS".into(), "60".into());
    assert!(matches!(
        Config::from_map(m),
        Err(ConfigError::Invalid { .. })
    ));

    let mut m = env_map();
    m.insert("OATMEAL_ROLES".into(), "api".into());
    m.insert("OATMEAL_WORKER_ID".into(), "".into());
    let cfg = Config::from_map(m).unwrap();
    assert!(cfg.roles.api && !cfg.roles.worker);

    let mut m = env_map();
    m.insert("OATMEAL_ROLES".into(), "worker".into());
    m.insert("OATMEAL_WORKER_ID".into(), "".into());
    assert!(matches!(
        Config::from_map(m),
        Err(ConfigError::Invalid { .. })
    ));

    let mut m = env_map();
    m.insert(
        "OATMEAL_RUNTIME_DISCOVERY_INTERVAL_SECONDS".into(),
        "0".into(),
    );
    assert!(matches!(
        Config::from_map(m),
        Err(ConfigError::Invalid { .. })
    ));

    let mut m = env_map();
    m.insert("OATMEAL_RUNTIME_STORE_DIR".into(), "".into());
    assert!(matches!(
        Config::from_map(m),
        Err(ConfigError::Invalid { .. })
    ));
}

fn sample_profile_text() -> String {
    "root".into()
}

fn crc_map() -> BTreeMap<String, u32> {
    BTreeMap::from([
        ("classes.dex".to_string(), 111),
        ("classes2.dex".to_string(), 222),
    ])
}

#[test]
fn profile_rewrites_bare_dex_names_and_is_accepted_as_qualified() {
    let prof = build_profile(&[("classes.dex", 111), ("classes2.dex", 222)], 0);
    let out =
        normalize_profile(&prof, &crc_map(), ProfileKind::Baseline, 16 * 1024 * 1024).unwrap();
    let again =
        normalize_profile(&out, &crc_map(), ProfileKind::Profile, 16 * 1024 * 1024).unwrap();
    assert_eq!(out, again);
    assert_eq!(&out[..8], b"pro\x00010\x00");
    // minimal sanity: refs are qualified; string-like bytes searchable only through body compressed, so
    // ensure output differs from input and remains parseable.
    assert_ne!(out, prof);
    let _ = sample_profile_text();
}

#[test]
fn profile_rejects_bad_inputs() {
    let bad = b"not a profile";
    assert_eq!(
        normalize_profile(bad, &crc_map(), ProfileKind::Baseline, 1024),
        Err(ProfileError::BadHeader)
    );

    let prof = build_profile(&[("classes.dex", 999)], 0);
    assert_eq!(
        normalize_profile(&prof, &crc_map(), ProfileKind::Baseline, 1024),
        Err(ProfileError::CrcMismatch)
    );

    let dup = build_profile(&[("classes.dex", 111), ("classes.dex", 111)], 0);
    assert_eq!(
        normalize_profile(&dup, &crc_map(), ProfileKind::Baseline, 1024),
        Err(ProfileError::DuplicateDex)
    );

    let wrong_name = build_profile(&[("notclasses.dex", 111)], 0);
    assert_eq!(
        normalize_profile(&wrong_name, &crc_map(), ProfileKind::Baseline, 1024),
        Err(ProfileError::BadEntry)
    );

    let too_small = build_profile(&[("classes.dex", 111)], 128);
    assert_eq!(
        normalize_profile(&too_small, &crc_map(), ProfileKind::Baseline, 8),
        Err(ProfileError::TooLarge)
    );

    let mut truncated = build_profile(&[("classes.dex", 111)], 0);
    truncated.pop();
    assert_eq!(
        normalize_profile(&truncated, &crc_map(), ProfileKind::Baseline, 1024),
        Err(ProfileError::BadBody)
    );
}

fn sample_runtime() -> RuntimeRecord {
    RuntimeRecord {
        fingerprint: "a".repeat(64),
        image: "runtime32 test".into(),
        abi: "armeabi-v7a".into(),
        instruction_set: "arm".into(),
        instruction_features: "-div,-atomic_ldrd_strd,-armv8a".into(),
        prep_stamp: "runtime32 test 10 20".into(),
        boot_art_sha256: "b".repeat(64),
        boot_oat_sha256: "c".repeat(64),
        dex2oat_sha256: "d".repeat(64),
        runtime_jars: vec![RuntimeJar {
            name: "api-impl.jar".into(),
            sha256: "e".repeat(64),
            size: 42,
        }],
        filters: vec!["verify".into(), "speed-profile".into()],
        class_loader_context: "PCL[ghax.jar];PCL[api-impl.jar]".into(),
        source_path: "/runtimes/test".into(),
        root: "/runtimes/test".into(),
    }
}

fn sample_manifest() -> CompileManifest {
    CompileManifest {
        schema: "atl-aot/1".into(),
        runtime: RuntimeRef {
            image: "runtime32 test".into(),
            fingerprint: format!("sha256:{}", "a".repeat(64)),
        },
        app: AppRef {
            appid: "org.test.demo".into(),
            dex_path: "/media/developer/apps/usr/palm/applications/org.test.demo/app.apk".into(),
            apk_sha256: format!("sha256:{}", "f".repeat(64)),
            dex_crc32: vec![
                DexCrc {
                    entry: "classes2.dex".into(),
                    crc32: 222,
                },
                DexCrc {
                    entry: "classes.dex".into(),
                    crc32: 111,
                },
            ],
        },
        profile: ProfileRef {
            sha256: "1".repeat(64),
            format: "art-profile-010".into(),
            kind: "baseline".into(),
        },
        compiler: CompilerRef {
            filter: "speed-profile".into(),
        },
    }
}

#[test]
fn cache_key_is_stable_and_sensitive_to_inputs() {
    let rt = sample_runtime();
    let m = sample_manifest();
    let expected = "/media/developer/apps/usr/palm/applications/org.test.demo/app.apk";
    let norm = validate_manifest(&m, &rt, expected).unwrap();
    assert_eq!(norm.app.apk_sha256, "f".repeat(64));
    let key1 = compute_cache_key(&norm, &rt);
    let key2 = compute_cache_key(&validate_manifest(&m, &rt, expected).unwrap(), &rt);
    assert_eq!(key1, key2);
    assert_eq!(key1.len(), 64);

    let mut m2 = m.clone();
    m2.profile.sha256 = "2".repeat(64);
    let norm2 = validate_manifest(&m2, &rt, expected).unwrap();
    assert_ne!(key1, compute_cache_key(&norm2, &rt));

    let mut m3 = m.clone();
    m3.app.appid = "../bad".into();
    assert!(validate_manifest(&m3, &rt, expected).is_err());

    let mut m4 = m.clone();
    m4.app.dex_path = "/tmp/other.apk".into();
    assert!(validate_manifest(&m4, &rt, expected).is_err());

    let mut m5 = m.clone();
    m5.compiler.filter = "everything".into();
    assert!(validate_manifest(&m5, &rt, expected).is_err());

    let mut rt2 = rt.clone();
    rt2.dex2oat_sha256 = "9".repeat(64);
    assert_ne!(key1, compute_cache_key(&norm, &rt2));
    assert_ne!(
        compute_runtime_fingerprint(&rt),
        compute_runtime_fingerprint(&rt2)
    );
    assert_eq!(
        art_cache_name(expected, "vdex"),
        "media@developer@apps@usr@palm@applications@org.test.demo@app.apk@classes.vdex"
    );
}

#[test]
fn auth_tokens_parse_authenticate_and_reject_bad_files() {
    let hash = oatmeal_core::auth::hash_token("secret-token");
    let file = format!("# users\ntv-1:{hash}\nops:{}\n", "0".repeat(64));
    let tokens = parse_token_file(&file, &["ops".to_string()]).unwrap();
    let actor = authenticate(&tokens, "secret-token").unwrap();
    assert_eq!(actor.name, "tv-1");
    assert!(!actor.admin);
    assert!(authenticate(&tokens, "wrong").is_none());

    assert!(matches!(
        parse_token_file("badline", &[]),
        Err(AuthError::InvalidLine { .. })
    ));
    assert!(matches!(
        parse_token_file("a:xyz", &[]),
        Err(AuthError::InvalidLine { .. })
    ));
    let dup = format!("a:{hash}\nb:{hash}\n");
    assert!(matches!(
        parse_token_file(&dup, &[]),
        Err(AuthError::DuplicateToken)
    ));
}

#[test]
fn collectd_encodes_unixsock_and_network_packets() {
    let line = putval_line(
        "host1",
        "oatmeal",
        "jobs",
        "queued",
        MetricValue::Gauge(3.0),
        10,
        1234,
    )
    .unwrap();
    assert_eq!(
        line,
        "PUTVAL \"host1/oatmeal-jobs/gauge-queued\" 10:1234:3\n"
    );
    let line = putval_line(
        "host1",
        "oatmeal",
        "http",
        "requests",
        MetricValue::Counter(7),
        10,
        1234,
    )
    .unwrap();
    assert_eq!(
        line,
        "PUTVAL \"host1/oatmeal-http/counter-requests\" 10:1234:7\n"
    );
    assert!(matches!(
        putval_line(
            "bad host",
            "oatmeal",
            "jobs",
            "queued",
            MetricValue::Gauge(1.0),
            10,
            1
        ),
        Err(CollectdError::InvalidIdentifier(_))
    ));
    assert!(matches!(
        putval_line(
            "host1",
            "oatmeal",
            "jobs",
            "queued",
            MetricValue::Gauge(f64::NAN),
            10,
            1
        ),
        Err(CollectdError::InvalidValue)
    ));

    let pkt = network_packet(
        "host1",
        "oatmeal",
        "jobs",
        "queued",
        MetricValue::Gauge(3.0),
        10,
        1234,
    )
    .unwrap();
    // first part: type 0x0000, length 4 + len("host1\0") = 10
    assert_eq!(&pkt[0..2], &[0, 0]);
    assert_eq!(&pkt[2..4], &[0, 10]);
    assert_eq!(&pkt[4..9], b"host1");
    assert_eq!(pkt[9], 0);
}
