//! The newest release description this profile has seen.
//!
//! An old but correctly signed description is the one thing a hostile server or
//! mirror can still serve. Remembering the newest makes that visible.

use super::{Result, UpdateError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

pub(super) const STATE_FILE: &str = "update-state.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    format: u32,
    issued_at: i64,
    sha256: String,
}

/// Accept `body` (already verified) as the newest known description, or refuse it
/// as older. Two different descriptions with one date are refused as well.
pub(super) fn advance(directory: &Path, issued_at: i64, body: &[u8]) -> Result<()> {
    let next = State { format: 1, issued_at, sha256: hex::encode(Sha256::digest(body)) };
    if let Some(seen) = load(directory)? {
        if seen.issued_at == next.issued_at && seen.sha256 == next.sha256 {
            return Ok(());
        }
        if seen.issued_at >= next.issued_at {
            return Err(UpdateError::RolledBack);
        }
    }
    store(directory, &next)
}

fn load(directory: &Path) -> Result<Option<State>> {
    let file = match std::fs::File::open(directory.join(STATE_FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(UpdateError::io(error)),
    };
    let mut text = Vec::new();
    file.take(4096).read_to_end(&mut text).map_err(UpdateError::io)?;
    // Never silently start over: that is what an attacker would want.
    match serde_json::from_slice::<State>(&text) {
        Ok(state) if state.format == 1 && state.issued_at > 0 => Ok(Some(state)),
        _ => Err(UpdateError::StateDamaged),
    }
}

fn store(directory: &Path, state: &State) -> Result<()> {
    let text = serde_json::to_vec(state).map_err(|error| UpdateError::Io(error.to_string()))?;
    let temporary = directory.join(format!(".{STATE_FILE}-{}.tmp", hex::encode(rand::random::<[u8; 8]>())));
    let written = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(&text)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, directory.join(STATE_FILE))
    })();
    written.map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        UpdateError::io(error)
    })
}
