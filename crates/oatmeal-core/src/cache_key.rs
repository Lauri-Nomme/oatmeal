use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManifestError {
    #[error("unsupported schema: {0}")]
    Schema(String),
    #[error("invalid field {field}: {reason}")]
    Field { field: String, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompileManifest {
    pub schema: String,
    pub runtime: RuntimeRef,
    pub app: AppRef,
    pub profile: ProfileRef,
    pub compiler: CompilerRef,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRef {
    pub image: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppRef {
    pub appid: String,
    pub dex_path: String,
    pub apk_sha256: String,
    pub dex_crc32: Vec<DexCrc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DexCrc {
    pub entry: String,
    pub crc32: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    pub sha256: String,
    pub format: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompilerRef {
    pub filter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeJar {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeRecord {
    pub fingerprint: String,
    pub image: String,
    pub abi: String,
    pub instruction_set: String,
    pub instruction_features: String,
    pub prep_stamp: String,
    pub boot_art_sha256: String,
    pub boot_oat_sha256: String,
    pub dex2oat_sha256: String,
    pub runtime_jars: Vec<RuntimeJar>,
    pub filters: Vec<String>,
    pub class_loader_context: String,
    #[serde(default)]
    pub source_path: String,
    #[serde(default)]
    pub root: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn normalize_digest(value: &str) -> Option<String> {
    let v = value
        .strip_prefix("sha256:")
        .unwrap_or(value)
        .to_ascii_lowercase();
    if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(v)
    } else {
        None
    }
}

pub fn normalize_fingerprint(value: &str) -> Option<String> {
    normalize_digest(value)
}

pub fn is_valid_appid(appid: &str) -> bool {
    !appid.is_empty()
        && appid.len() <= 200
        && appid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        && appid != "."
        && appid != ".."
}

pub fn is_valid_dex_entry(entry: &str) -> bool {
    if entry == "classes.dex" {
        return true;
    }
    if let Some(rest) = entry.strip_prefix("classes") {
        if let Some(num) = rest.strip_suffix(".dex") {
            return !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && !num.starts_with('0')
                && num != "1";
        }
    }
    false
}

pub fn logical_dex_path(app_logical_root: &str, appid: &str) -> String {
    format!(
        "{}/{}/app.apk",
        app_logical_root.trim_end_matches('/'),
        appid
    )
}

/// Validates a compile manifest against the server-side runtime and app path rules.
/// Returns a normalized manifest (digests lower-case without `sha256:` prefix, dex entries sorted).
pub fn validate_manifest(
    manifest: &CompileManifest,
    runtime: &RuntimeRecord,
    expected_dex_path: &str,
) -> Result<CompileManifest, ManifestError> {
    if manifest.schema != "atl-aot/1" {
        return Err(ManifestError::Schema(manifest.schema.clone()));
    }
    if manifest.runtime.image != runtime.image {
        return Err(ManifestError::Field {
            field: "runtime.image".into(),
            reason: "does not match runtime fingerprint record".into(),
        });
    }
    let fp = normalize_fingerprint(&manifest.runtime.fingerprint).ok_or_else(|| {
        ManifestError::Field {
            field: "runtime.fingerprint".into(),
            reason: "expected 64 hex chars".into(),
        }
    })?;
    if fp != runtime.fingerprint {
        return Err(ManifestError::Field {
            field: "runtime.fingerprint".into(),
            reason: "does not match runtime record".into(),
        });
    }
    if !is_valid_appid(&manifest.app.appid) {
        return Err(ManifestError::Field {
            field: "app.appid".into(),
            reason: "must match [A-Za-z0-9._-]+ and be safe".into(),
        });
    }
    if manifest.app.dex_path != expected_dex_path {
        return Err(ManifestError::Field {
            field: "app.dex_path".into(),
            reason: format!("must be {expected_dex_path}"),
        });
    }
    let apk_sha =
        normalize_digest(&manifest.app.apk_sha256).ok_or_else(|| ManifestError::Field {
            field: "app.apk_sha256".into(),
            reason: "expected sha256 hex".into(),
        })?;
    if manifest.app.dex_crc32.is_empty() {
        return Err(ManifestError::Field {
            field: "app.dex_crc32".into(),
            reason: "at least one dex entry required".into(),
        });
    }
    let mut entries = BTreeMap::new();
    for d in &manifest.app.dex_crc32 {
        if !is_valid_dex_entry(&d.entry) {
            return Err(ManifestError::Field {
                field: "app.dex_crc32".into(),
                reason: format!("invalid dex entry {:?}", d.entry),
            });
        }
        if entries.insert(d.entry.clone(), d.crc32).is_some() {
            return Err(ManifestError::Field {
                field: "app.dex_crc32".into(),
                reason: format!("duplicate dex entry {:?}", d.entry),
            });
        }
    }
    let dex_crc32 = entries
        .into_iter()
        .map(|(entry, crc32)| DexCrc { entry, crc32 })
        .collect();
    let prof_sha =
        normalize_digest(&manifest.profile.sha256).ok_or_else(|| ManifestError::Field {
            field: "profile.sha256".into(),
            reason: "expected sha256 hex".into(),
        })?;
    if manifest.profile.format != "art-profile-010" {
        return Err(ManifestError::Field {
            field: "profile.format".into(),
            reason: "expected art-profile-010".into(),
        });
    }
    if !matches!(manifest.profile.kind.as_str(), "baseline" | "profile") {
        return Err(ManifestError::Field {
            field: "profile.kind".into(),
            reason: "expected baseline|profile".into(),
        });
    }
    if !runtime
        .filters
        .iter()
        .any(|f| f == &manifest.compiler.filter)
    {
        return Err(ManifestError::Field {
            field: "compiler.filter".into(),
            reason: format!(
                "filter {:?} not allowed by runtime",
                manifest.compiler.filter
            ),
        });
    }
    Ok(CompileManifest {
        schema: "atl-aot/1".into(),
        runtime: RuntimeRef {
            image: runtime.image.clone(),
            fingerprint: runtime.fingerprint.clone(),
        },
        app: AppRef {
            appid: manifest.app.appid.clone(),
            dex_path: expected_dex_path.to_string(),
            apk_sha256: apk_sha,
            dex_crc32,
        },
        profile: ProfileRef {
            sha256: prof_sha,
            format: "art-profile-010".into(),
            kind: manifest.profile.kind.clone(),
        },
        compiler: CompilerRef {
            filter: manifest.compiler.filter.clone(),
        },
    })
}

#[derive(Serialize)]
struct CanonicalRuntime<'a> {
    image: &'a str,
    fingerprint: &'a str,
    abi: &'a str,
    instruction_set: &'a str,
    instruction_features: &'a str,
    boot_art_sha256: &'a str,
    boot_oat_sha256: &'a str,
    dex2oat_sha256: &'a str,
    runtime_jars: Vec<CanonicalJar<'a>>,
}

#[derive(Serialize)]
struct CanonicalJar<'a> {
    name: &'a str,
    sha256: &'a str,
    size: u64,
}

#[derive(Serialize)]
struct CanonicalApp<'a> {
    appid: &'a str,
    dex_path: &'a str,
    apk_sha256: &'a str,
    dex_crc32: Vec<CanonicalDex<'a>>,
}

#[derive(Serialize)]
struct CanonicalDex<'a> {
    entry: &'a str,
    crc32: u32,
}

#[derive(Serialize)]
struct CanonicalProfile<'a> {
    sha256: &'a str,
    format: &'a str,
    kind: &'a str,
}

#[derive(Serialize)]
struct CanonicalCompiler<'a> {
    filter: &'a str,
    class_loader_context: &'a str,
    debug_info: bool,
}

#[derive(Serialize)]
struct CanonicalKeyInput<'a> {
    schema: &'a str,
    runtime: CanonicalRuntime<'a>,
    isa: &'a [(&'a str, &'a str); 2],
    app: CanonicalApp<'a>,
    profile: CanonicalProfile<'a>,
    compiler: CanonicalCompiler<'a>,
}

/// Computes the content cache key over a validated manifest + runtime record.
/// Field order and normalization are part of the wire protocol (golden-tested, shared with the
/// TV client).
pub fn compute_cache_key(manifest: &CompileManifest, runtime: &RuntimeRecord) -> String {
    let mut jars: Vec<CanonicalJar> = runtime
        .runtime_jars
        .iter()
        .map(|j| CanonicalJar {
            name: &j.name,
            sha256: &j.sha256,
            size: j.size,
        })
        .collect();
    jars.sort_by(|a, b| a.name.cmp(b.name));
    let mut crcs = manifest.app.dex_crc32.clone();
    crcs.sort_by(|a, b| a.entry.cmp(&b.entry));
    let dex_crcs = crcs
        .iter()
        .map(|d| CanonicalDex {
            entry: &d.entry,
            crc32: d.crc32,
        })
        .collect();
    let isa = [
        ("instruction_set", runtime.instruction_set.as_str()),
        (
            "instruction_features",
            runtime.instruction_features.as_str(),
        ),
    ];
    let input = CanonicalKeyInput {
        schema: "atl-aot/1",
        runtime: CanonicalRuntime {
            image: &runtime.image,
            fingerprint: &runtime.fingerprint,
            abi: &runtime.abi,
            instruction_set: &runtime.instruction_set,
            instruction_features: &runtime.instruction_features,
            boot_art_sha256: &runtime.boot_art_sha256,
            boot_oat_sha256: &runtime.boot_oat_sha256,
            dex2oat_sha256: &runtime.dex2oat_sha256,
            runtime_jars: jars,
        },
        isa: &isa,
        app: CanonicalApp {
            appid: &manifest.app.appid,
            dex_path: &manifest.app.dex_path,
            apk_sha256: &manifest.app.apk_sha256,
            dex_crc32: dex_crcs,
        },
        profile: CanonicalProfile {
            sha256: &manifest.profile.sha256,
            format: &manifest.profile.format,
            kind: &manifest.profile.kind,
        },
        compiler: CanonicalCompiler {
            filter: &manifest.compiler.filter,
            class_loader_context: &runtime.class_loader_context,
            debug_info: false,
        },
    };
    let bytes = serde_json::to_vec(&input).expect("canonical key serialization cannot fail");
    sha256_hex(&bytes)
}

/// Canonical JSON used for runtime fingerprinting (also shared with client/tests).
pub fn compute_runtime_fingerprint(runtime: &RuntimeRecord) -> String {
    #[derive(Serialize)]
    struct R<'a> {
        image: &'a str,
        abi: &'a str,
        instruction_set: &'a str,
        instruction_features: &'a str,
        prep_stamp: &'a str,
        boot_art_sha256: &'a str,
        boot_oat_sha256: &'a str,
        dex2oat_sha256: &'a str,
        runtime_jars: Vec<CanonicalJar<'a>>,
    }
    let mut jars: Vec<CanonicalJar> = runtime
        .runtime_jars
        .iter()
        .map(|j| CanonicalJar {
            name: &j.name,
            sha256: &j.sha256,
            size: j.size,
        })
        .collect();
    jars.sort_by(|a, b| a.name.cmp(b.name));
    let r = R {
        image: &runtime.image,
        abi: &runtime.abi,
        instruction_set: &runtime.instruction_set,
        instruction_features: &runtime.instruction_features,
        prep_stamp: &runtime.prep_stamp,
        boot_art_sha256: &runtime.boot_art_sha256,
        boot_oat_sha256: &runtime.boot_oat_sha256,
        dex2oat_sha256: &runtime.dex2oat_sha256,
        runtime_jars: jars,
    };
    sha256_hex(&serde_json::to_vec(&r).expect("serializable"))
}

/// Returns the ART cache file name for a dex location and extension, matching the ATL manager.
pub fn art_cache_name(dex_path: &str, ext: &str) -> String {
    format!(
        "{}@classes.{}",
        dex_path.trim_start_matches('/').replace('/', "@"),
        ext
    )
}
