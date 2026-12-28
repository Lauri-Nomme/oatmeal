use std::collections::BTreeMap;
use std::io::{Read, Write};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use thiserror::Error;

const MAGIC: &[u8; 8] = b"pro\x00010\x00";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("unsupported or malformed ART profile header")]
    BadHeader,
    #[error("profile size exceeds configured limit")]
    TooLarge,
    #[error("malformed compressed profile body")]
    BadBody,
    #[error("profile dex entry has invalid name or CRC")]
    BadEntry,
    #[error("profile dex crc does not match APK")]
    CrcMismatch,
    #[error("duplicate profile dex entry")]
    DuplicateDex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileKind {
    Baseline,
    Profile,
}

/// Returns the ATL-qualified dex name for a bare or already-qualified profile entry, or the
/// matching APK entry key.
fn entry_names(name: &str) -> Option<(String, String)> {
    // Returns (apk_entry, qualified_dex_key). Runtime profiles may carry the full dex
    // location path; only the basename app.apk / app.apk!classesN.dex is meaningful here.
    let base = name.rsplit('/').next().unwrap_or(name);
    if name == "classes.dex" {
        return Some(("classes.dex".to_string(), "app.apk".to_string()));
    }
    if let Some(rest) = name.strip_prefix("classes") {
        if let Some(num) = rest.strip_suffix(".dex") {
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) && !num.starts_with('0') {
                if num == "1" {
                    return None; // classes1.dex is not an Android dex name
                }
                return Some((name.to_string(), format!("app.apk!{name}")));
            }
        }
    }
    if base == "app.apk" {
        return Some(("classes.dex".to_string(), "app.apk".to_string()));
    }
    if let Some(rest) = base.strip_prefix("app.apk!") {
        if rest.starts_with("classes") && rest.ends_with(".dex") {
            let mid = &rest["classes".len()..rest.len() - 4];
            if !mid.is_empty()
                && mid.bytes().all(|b| b.is_ascii_digit())
                && !mid.starts_with('0')
                && mid != "1"
            {
                return Some((rest.to_string(), format!("app.apk!{rest}")));
            }
        }
    }
    None
}

/// Validates an ART v010 profile against the APK's dex CRC map and rewrites bare dex names
/// (`classes.dex`, `classes2.dex`) to the ATL APK location (`app.apk`, `app.apk!classes2.dex`).
///
/// `apk_dex_crcs` is keyed by the APK entry name (e.g. `classes.dex`) and holds its zip CRC32.
pub fn normalize_profile(
    data: &[u8],
    apk_dex_crcs: &BTreeMap<String, u32>,
    kind: ProfileKind,
    max_bytes: u64,
) -> Result<Vec<u8>, ProfileError> {
    if data.len() < 17 || &data[..8] != MAGIC {
        return Err(ProfileError::BadHeader);
    }
    let count = data[8] as usize;
    let size = u32::from_le_bytes(data[9..13].try_into().unwrap()) as usize;
    let compressed = u32::from_le_bytes(data[13..17].try_into().unwrap()) as usize;
    if compressed != data.len() - 17 {
        return Err(ProfileError::BadBody);
    }
    if size == 0 || size as u64 > max_bytes {
        return Err(ProfileError::TooLarge);
    }
    let mut decoder = ZlibDecoder::new(&data[17..]).take(size as u64 + 1);
    let mut body = Vec::with_capacity(size.min(1 << 20));
    decoder
        .read_to_end(&mut body)
        .map_err(|_| ProfileError::BadBody)?;
    if body.len() != size {
        return Err(ProfileError::BadBody);
    }
    let mut out = Vec::with_capacity(size);
    let mut pos = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..count {
        if pos + 16 > body.len() {
            return Err(ProfileError::BadBody);
        }
        let len = u16::from_le_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
        let end = pos + 16 + len;
        if end > body.len() {
            return Err(ProfileError::BadBody);
        }
        let crc = u32::from_le_bytes(body[pos + 8..pos + 12].try_into().unwrap());
        let name = std::str::from_utf8(&body[pos + 16..end]).map_err(|_| ProfileError::BadEntry)?;
        let (entry, qualified) = entry_names(name).ok_or(ProfileError::BadEntry)?;
        if !seen.insert(entry.clone()) {
            return Err(ProfileError::DuplicateDex);
        }
        let want_crc = apk_dex_crcs.get(&entry).ok_or(ProfileError::BadEntry)?;
        if *want_crc != crc {
            return Err(ProfileError::CrcMismatch);
        }
        match kind {
            ProfileKind::Baseline | ProfileKind::Profile => {
                if qualified.len() > u16::MAX as usize {
                    return Err(ProfileError::BadEntry);
                }
                out.extend_from_slice(&(qualified.len() as u16).to_le_bytes());
                out.extend_from_slice(&body[pos + 2..pos + 16]);
                out.extend_from_slice(qualified.as_bytes());
            }
        }
        pos = end;
    }
    out.extend_from_slice(&body[pos..]);
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&out).map_err(|_| ProfileError::BadBody)?;
    let packed = enc.finish().map_err(|_| ProfileError::BadBody)?;
    let mut result = Vec::with_capacity(17 + packed.len());
    result.extend_from_slice(&data[..9]);
    result.extend_from_slice(&(out.len() as u32).to_le_bytes());
    result.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    result.extend_from_slice(&packed);
    Ok(result)
}

/// Builds a minimal ART v010 profile for tests/tools with one method id per dex entry. Each
/// entry's `method_count` must be non-zero for ART's loader to accept the bitmap section.
pub fn build_profile(entries: &[(&str, u32)], pad_byte: u8) -> Vec<u8> {
    let counts: Vec<u32> = entries.iter().map(|_| 1).collect();
    build_profile_with_method_counts(entries, &counts, pad_byte)
}

/// Builds an ART v010 profile with per-dex `method_count` values (no hot methods or classes,
/// just zero method bitmaps of the required size).
pub fn build_profile_with_method_counts(
    entries: &[(&str, u32)],
    method_counts: &[u32],
    pad_byte: u8,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (idx, (name, crc)) in entries.iter().enumerate() {
        let method_count = method_counts.get(idx).copied().unwrap_or(1).max(1);
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&crc.to_le_bytes());
        body.extend_from_slice(&method_count.to_le_bytes());
        body.extend_from_slice(name.as_bytes());
    }
    if pad_byte != 0 {
        body.push(pad_byte);
    }
    for idx in 0..entries.len() {
        let method_count = method_counts.get(idx).copied().unwrap_or(1).max(1);
        let bitmap_bytes = ((method_count * 2 + 7) / 8) as usize;
        body.extend(std::iter::repeat(0u8).take(bitmap_bytes));
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&body).unwrap();
    let packed = enc.finish().unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(entries.len() as u8);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    out.extend_from_slice(&packed);
    out
}
