//! Network side: the signed description and the package, over the same TLS client
//! as the WSS carrier. Redirects are errors, proxies are not consulted.

use super::install::open_verified;
use super::{
    assess, state, verify_release, Assessment, Installed, Offer, ReadyUpdate, ReleaseFile, Result,
    UpdateError, MANIFEST_NAME, MAX_MANIFEST_BYTES, RELEASE_PUBKEY, UPDATE_ORIGINS,
};
use crate::network::https_transport::{fetch_https_documents, tls_client_with_lab_trust};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest silence; the whole download is bounded separately.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(60 * 60);
/// Only for updates, inside the profile directory.
const DOWNLOADS: &str = "updates";

/// One per profile. The interface keeps it and the last [`Offer`].
pub struct Updater {
    directory: PathBuf,
    key: [u8; 32],
    origins: Vec<Server>,
    trust: Vec<Vec<u8>>,
}

#[derive(Clone)]
pub(super) struct Server {
    pub host: String,
    pub port: u16,
    pub directory: String,
}

impl Updater {
    /// `directory` is the profile directory.
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        let origins = UPDATE_ORIGINS.iter().map(|origin| Server {
            host: origin.host.to_owned(),
            port: 443,
            directory: origin.directory.to_owned(),
        });
        Self { directory: directory.into(), key: RELEASE_PUBKEY, origins: origins.collect(), trust: Vec::new() }
    }

    #[cfg(test)]
    pub(super) fn lab(directory: &Path, key: [u8; 32], origins: Vec<Server>, trust: Vec<Vec<u8>>) -> Self {
        Self { directory: directory.into(), key, origins, trust }
    }

    fn ensure_enabled(&self) -> Result<()> {
        if self.origins.is_empty() || !super::usable_key(&self.key) {
            return Err(UpdateError::Disabled);
        }
        Ok(())
    }

    /// Ask the origins in order; the first acceptable description decides.
    pub async fn check(&self, installed: &Installed) -> Result<Assessment> {
        self.ensure_enabled()?;
        let mut refusal: Option<UpdateError> = None;
        for origin in &self.origins {
            match self.check_origin(origin).await {
                Ok(manifest) => return assess(&manifest, installed),
                Err(error) => {
                    tracing::info!("Update server refused: {error}");
                    // A bad answer says more than an unreachable server.
                    if refusal.is_none() || matches!(refusal, Some(UpdateError::Network(_))) {
                        refusal = Some(error);
                    }
                }
            }
        }
        Err(refusal.unwrap_or(UpdateError::Disabled))
    }

    async fn check_origin(&self, origin: &Server) -> Result<super::ReleaseManifest> {
        let path = format!("{}/{MANIFEST_NAME}", origin.directory);
        let signature = format!("{path}.sig");
        let documents = [(path.as_str(), MAX_MANIFEST_BYTES), (signature.as_str(), 64)];
        let bodies = fetch_https_documents(&origin.host, origin.port, &documents, &self.trust)
            .await
            .map_err(network)?;
        let manifest = verify_release(&bodies[0], &bodies[1], &self.key, crate::network::bootstrap::unix_now())?;
        state::advance(&self.directory, manifest.issued_at, &bodies[0])?;
        Ok(manifest)
    }

    /// Download the offered file unless a good copy is already there. `progress`
    /// gets the bytes done so far and returns `false` to cancel.
    pub async fn download(&self, offer: &Offer, mut progress: impl FnMut(u64) -> bool + Send) -> Result<ReadyUpdate> {
        self.ensure_enabled()?;
        let folder = self.directory.join(DOWNLOADS);
        std::fs::create_dir_all(&folder).map_err(UpdateError::io)?;
        let target = folder.join(&offer.file.name);
        remove_leftovers(&folder, &target);
        if let Ok(ready) = ReadyUpdate::open(target.clone(), offer) {
            return Ok(ready);
        }
        let partial = folder.join(format!("{}.part", offer.file.name));
        let mut last = UpdateError::Disabled;
        for origin in &self.origins {
            let attempt = self.fetch_file(origin, &offer.file, &partial, &mut progress);
            let result = match tokio::time::timeout(DOWNLOAD_DEADLINE, attempt).await {
                Ok(result) => result,
                Err(_) => Err(UpdateError::Network("download took too long".into())),
            };
            match result {
                Ok(()) => {
                    std::fs::rename(&partial, &target).map_err(UpdateError::io)?;
                    return ReadyUpdate::open(target, offer);
                }
                Err(error) => {
                    let _ = std::fs::remove_file(&partial);
                    // Another server cannot help with these.
                    if matches!(error, UpdateError::Cancelled | UpdateError::DiskFull | UpdateError::Io(_)) {
                        return Err(error);
                    }
                    tracing::info!("Update download failed: {error}");
                    last = error;
                }
            }
        }
        Err(last)
    }

    async fn fetch_file(
        &self,
        origin: &Server,
        file: &ReleaseFile,
        partial: &Path,
        progress: &mut (impl FnMut(u64) -> bool + Send),
    ) -> Result<()> {
        use http_body_util::BodyExt;
        use hyper::header::{ACCEPT, CONNECTION, HOST, USER_AGENT};

        // Dropping the set aborts the connection, also on error or cancellation.
        let mut drivers = tokio::task::JoinSet::new();
        let connect = open(&origin.host, origin.port, &self.trust, &mut drivers);
        let mut connection = tokio::time::timeout(CONNECT_TIMEOUT, connect).await.map_err(network)??;
        let authority = match origin.port {
            443 => origin.host.clone(),
            port => format!("{}:{port}", origin.host),
        };
        let mut request = hyper::Request::get(format!("{}/{}", origin.directory, file.name))
            .header(HOST, authority)
            .header(CONNECTION, "close");
        if let Some(agent) = libp2p::websocket::tls::client_user_agent() {
            request = request.header(USER_AGENT, agent);
        }
        let request = request
            .header(ACCEPT, "*/*")
            .body(http_body_util::Empty::<hyper::body::Bytes>::new())
            .map_err(network)?;
        let response = tokio::time::timeout(IDLE_TIMEOUT, connection.send_request(request)).await;
        let mut response = response.map_err(network)?.map_err(network)?;
        if response.status() != hyper::StatusCode::OK {
            return Err(UpdateError::Network(format!("HTTP status {}", response.status())));
        }
        let mut output = tokio::fs::File::create(partial).await.map_err(UpdateError::io)?;
        let mut hash = Sha256::new();
        let mut done = 0_u64;
        while let Some(frame) = tokio::time::timeout(IDLE_TIMEOUT, response.frame()).await.map_err(network)? {
            let Ok(data) = frame.map_err(network)?.into_data() else { continue };
            // Never write more than the owner signed for, whatever the server sends.
            if data.len() as u64 > file.size - done {
                return Err(UpdateError::Damaged);
            }
            hash.update(&data);
            output.write_all(&data).await.map_err(UpdateError::io)?;
            done += data.len() as u64;
            if !progress(done) {
                return Err(UpdateError::Cancelled);
            }
        }
        output.sync_all().await.map_err(UpdateError::io)?;
        drop(output.into_std().await);
        if done != file.size || hex::encode(hash.finalize()) != file.sha256 {
            return Err(UpdateError::Damaged);
        }
        open_verified(partial, file).map(drop)
    }
}

/// Packages of earlier updates. Only our own kinds of files, only in our folder.
fn remove_leftovers(folder: &Path, keep: &Path) {
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        let ours = path.extension().is_some_and(|kind| kind == "exe" || kind == "apk" || kind == "part");
        if ours && path != keep {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn network(error: impl std::fmt::Display) -> UpdateError {
    UpdateError::Network(error.to_string())
}

type Sender = hyper::client::conn::http1::SendRequest<http_body_util::Empty<hyper::body::Bytes>>;

async fn open(host: &str, port: u16, trust: &[Vec<u8>], drivers: &mut tokio::task::JoinSet<()>) -> Result<Sender> {
    use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
    let stream = tokio::net::TcpStream::connect((host, port)).await.map_err(network)?;
    let tls = tls_client_with_lab_trust(trust).map_err(network)?;
    let stream = tls.connect(host, stream.compat()).await.map_err(network)?;
    let io = hyper_util::rt::TokioIo::new(stream.compat());
    let (sender, connection) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake(io)
        .await
        .map_err(network)?;
    drivers.spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}
