//! Invitations no wallet has taken yet, one file each in
//! `$DATA_DIR/invitations`, so that they outlive a restart. A file goes
//! when a wallet takes its invitation: the exchange then lives on the
//! wallet's WebSocket, and ends with it.
//!
//! One file each, and not a part of `state.json`: anyone can ask for a
//! public invitation, and object stores limit how often one object changes.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result};
use owt_agent::{Invitation, OwnDid};
use serde::{Deserialize, Serialize};

/// What it takes to go on waiting for a wallet.
#[derive(Clone, Serialize, Deserialize)]
pub struct OpenInvitation {
    pub invitation: Invitation,
    /// The invitation's DID, with its private keys.
    pub did: OwnDid,
    pub expires: i64,
    /// The web enrollment it is bound to; none for a public invitation.
    pub enrollment: Option<String>,
}

pub struct OpenInvitations {
    dir: PathBuf,
}

impl OpenInvitations {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("invitations"),
        }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn save(&self, open: &OpenInvitation) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let path = self.path(&open.invitation.id);
        let tmp = path.with_extension("json.tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&serde_json::to_vec(open)?)?;
        // Closed before the rename: on a mounted bucket that is the upload
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path).with_context(|| format!("save {}", path.display()))
    }

    /// Forgets an invitation. No file is fine: a wallet took it before.
    pub fn remove(&self, id: &str) {
        if let Err(e) = std::fs::remove_file(self.path(id)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(invitation = id, "could not delete a saved invitation: {e}");
            }
        }
    }

    /// The invitations still open at `now`. Deletes those that expired, and
    /// skips files it can't read: one bad file must not stop the CA.
    pub fn load(&self, now: i64) -> Result<Vec<OpenInvitation>> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e).with_context(|| format!("read {}", self.dir.display())),
        };
        let mut open = vec![];
        for entry in entries {
            let path = entry?.path();
            match path.extension().and_then(|e| e.to_str()) {
                Some("json") => {}
                // Left by a save that was cut short: nobody got that invitation
                Some("tmp") => {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                _ => continue,
            }
            let read = std::fs::read(&path)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| Ok(serde_json::from_slice::<OpenInvitation>(&bytes)?));
            match read {
                Ok(o) if o.expires > now => open.push(o),
                Ok(o) => self.remove(&o.invitation.id),
                Err(e) => {
                    tracing::warn!("skipping the saved invitation {}: {e:#}", path.display())
                }
            }
        }
        Ok(open)
    }
}
