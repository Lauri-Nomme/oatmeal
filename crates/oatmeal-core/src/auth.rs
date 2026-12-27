use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid token file line {line}: {reason}")]
    InvalidLine { line: usize, reason: &'static str },
    #[error("duplicate token hash in token file")]
    DuplicateToken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub name: String,
    pub admin: bool,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn hash_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Parses `actor:sha256hex` lines. The raw bearer token is never stored.
pub fn parse_token_file(
    data: &str,
    admin_actors: &[String],
) -> Result<BTreeMap<String, Actor>, AuthError> {
    let mut out = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for (idx, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (actor, hash) = line.split_once(':').ok_or(AuthError::InvalidLine {
            line: idx + 1,
            reason: "expected actor:sha256hex",
        })?;
        let actor = actor.trim();
        let hash = hash.trim().to_ascii_lowercase();
        if actor.is_empty() || actor.chars().any(|c| c.is_whitespace() || c == ':') {
            return Err(AuthError::InvalidLine {
                line: idx + 1,
                reason: "invalid actor",
            });
        }
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AuthError::InvalidLine {
                line: idx + 1,
                reason: "token hash must be 64 hex chars",
            });
        }
        if !seen.insert(hash.clone()) {
            return Err(AuthError::DuplicateToken);
        }
        let admin = admin_actors.iter().any(|a| a == actor);
        out.insert(
            hash,
            Actor {
                name: actor.to_string(),
                admin,
            },
        );
    }
    Ok(out)
}

/// Resolves a presented bearer token. All comparisons are constant-time to avoid leaking
/// timing information about token hashes.
pub fn authenticate<'a>(tokens: &'a BTreeMap<String, Actor>, presented: &str) -> Option<&'a Actor> {
    let digest = hash_token(presented);
    let d = digest.as_bytes();
    let mut found: Option<&Actor> = None;
    for (hash, actor) in tokens {
        let same = hash.as_bytes().ct_eq(d).into();
        if same {
            found = Some(actor);
        }
    }
    found
}
