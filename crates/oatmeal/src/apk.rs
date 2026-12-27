use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek};

use anyhow::{anyhow, Context};
use oatmeal_core::cache_key::is_valid_dex_entry;

/// Maximum uncompressed bytes we are willing to inflate from a single dex entry while hashing/reading.
/// `dex2oat` reads the APK directly; here we only inspect zip metadata.
const MAX_ZIP_ENTRIES: usize = 4096;

/// Reads the dex entries (classes.dex, classes2.dex, ...) from an APK and returns their zip CRC32s
/// keyed by entry name. Rejects unsafe/duplicate entries and malformed archives.
pub fn dex_crc_map_reader<R: Read + Seek>(reader: R) -> anyhow::Result<BTreeMap<String, u32>> {
    let mut archive = zip::ZipArchive::new(reader).context("APK is not a valid zip archive")?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(anyhow!("APK has too many zip entries ({})", archive.len()));
    }
    let mut map = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..archive.len() {
        let file = archive.by_index(i).context("read APK zip entry")?;
        let name = file.name().to_string();
        if !seen.insert(name.clone()) {
            return Err(anyhow!("duplicate zip entry {name:?}"));
        }
        if name.starts_with('/') || name.split('/').any(|p| p == "..") {
            return Err(anyhow!("unsafe zip entry path {name:?}"));
        }
        if is_valid_dex_entry(&name) {
            if file.size() > 512 * 1024 * 1024 {
                return Err(anyhow!("dex entry {name} too large"));
            }
            map.insert(name, file.crc32());
        }
    }
    if map.is_empty() {
        return Err(anyhow!("APK contains no dex entries"));
    }
    Ok(map)
}

pub fn dex_crc_map(apk_bytes: &[u8]) -> anyhow::Result<BTreeMap<String, u32>> {
    dex_crc_map_reader(Cursor::new(apk_bytes))
}
