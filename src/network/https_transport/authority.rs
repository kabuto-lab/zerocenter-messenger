//! Authority for the outer HTTPS hop, independent of untrusted peer routing.
use crate::network::admission::{admit_dial, classify, AddrClass, AdmitOpts};
use crate::network::TransportPolicy;
use libp2p::{Multiaddr, PeerId};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

const MAX_ROUTES: usize = 16;
const MAX_HOP_PEERS: usize = 8;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Origin {
    host: String,
    port: u16,
    path: String,
    peer: PeerId,
}

#[derive(Clone, Default)]
struct Grants {
    explicit: HashSet<Origin>,
    signed: HashMap<Origin, SystemTime>,
}

/// Cloneable authority shared by the node and its final transport guard.
/// Only verified discovery and explicit operator actions may modify it.
#[derive(Clone)]
pub struct HttpsAuthority {
    grants: Arc<RwLock<Grants>>,
    changes: watch::Sender<u64>,
    opts: AdmitOpts,
}

pub(crate) struct Permit {
    pub(crate) expires_at: Option<SystemTime>,
}

fn denied(message: &'static str) -> io::Error {
    crate::network::transport_failure::failure_io(
        crate::network::TransportFailureKind::PolicyDenied,
        message,
    )
}

impl HttpsAuthority {
    pub fn new(opts: AdmitOpts) -> Self {
        let (changes, _) = watch::channel(0);
        Self {
            grants: Arc::new(RwLock::new(Grants::default())),
            changes,
            opts,
        }
    }

    fn origin(&self, address: &Multiaddr) -> io::Result<Origin> {
        if address.len() > 1024 || address.to_string().len() > 1024 {
            return Err(denied("HTTPS endpoint exceeds 1024 bytes"));
        }
        admit_dial(TransportPolicy::HttpsOnly, address, self.opts)
            .map_err(|_| denied("HTTPS route violates transport policy"))?;
        let class = match classify(address) {
            AddrClass::Circuit { relay, .. } => *relay,
            other => other,
        };
        match class {
            AddrClass::Wss {
                host,
                port,
                path,
                peer: Some(peer),
            } => Ok(Origin {
                host: host.to_ascii_lowercase(),
                port,
                path,
                peer,
            }),
            _ => Err(denied("HTTPS route requires the expected outer-hop PeerId")),
        }
    }

    fn check_bounds(grants: &Grants) -> io::Result<()> {
        let routes: HashSet<_> = grants.explicit.iter().chain(grants.signed.keys()).collect();
        if routes.len() > MAX_ROUTES
            || routes
                .iter()
                .map(|route| route.peer)
                .collect::<HashSet<_>>()
                .len()
                > MAX_HOP_PEERS
        {
            return Err(denied(
                "HTTPS authority exceeds 16 routes or 8 outer-hop peers",
            ));
        }
        Ok(())
    }

    /// Authorize a validated CLI/config/manual route. A circuit grants only its
    /// outer hop, never authority to connect directly to the circuit recipient.
    pub fn authorize_explicit(&self, address: &Multiaddr) -> io::Result<()> {
        let origin = self.origin(address)?;
        let mut grants = self
            .grants
            .write()
            .map_err(|_| denied("HTTPS authority unavailable"))?;
        let mut next = grants.clone();
        next.signed.retain(|_, expiry| *expiry > SystemTime::now());
        next.explicit.insert(origin);
        Self::check_bounds(&next)?;
        *grants = next;
        drop(grants);
        self.changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
        Ok(())
    }

    /// Drop a manual Connect grant after a failed dial (HC12-03). Signed
    /// discovery grants are untouched; successful sticky routes remain until
    /// process exit or an explicit operator replace.
    pub fn revoke_explicit(&self, address: &Multiaddr) -> io::Result<bool> {
        let origin = self.origin(address)?;
        let removed = {
            let mut grants = self
                .grants
                .write()
                .map_err(|_| denied("HTTPS authority unavailable"))?;
            grants.explicit.remove(&origin)
        };
        if removed {
            self.changes
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
        Ok(removed)
    }

    /// Install endpoints only after verification of the original signed bytes,
    /// bounds, expiry and roles. Replacement is atomic and preserves explicit grants.
    pub fn replace_signed(&self, addresses: &[Multiaddr], expires_at: i64) -> io::Result<()> {
        if addresses.len() > MAX_ROUTES || expires_at <= 0 {
            return Err(denied("invalid signed HTTPS authority bounds or expiry"));
        }
        let expiry = UNIX_EPOCH
            .checked_add(Duration::from_secs(expires_at as u64))
            .ok_or_else(|| denied("invalid signed HTTPS authority expiry"))?;
        if expiry <= SystemTime::now() {
            return Err(denied("signed HTTPS authority expired"));
        }
        let mut signed = HashMap::new();
        for address in addresses {
            if signed.insert(self.origin(address)?, expiry).is_some() {
                return Err(denied("duplicate signed HTTPS origin"));
            }
        }
        let mut grants = self
            .grants
            .write()
            .map_err(|_| denied("HTTPS authority unavailable"))?;
        let next = Grants {
            explicit: grants.explicit.clone(),
            signed,
        };
        Self::check_bounds(&next)?;
        *grants = next;
        drop(grants);
        self.changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
        Ok(())
    }

    pub(crate) fn permit(&self, address: &Multiaddr) -> io::Result<Permit> {
        let origin = self.origin(address)?;
        let grants = self
            .grants
            .read()
            .map_err(|_| denied("HTTPS authority unavailable"))?;
        if grants.explicit.contains(&origin) {
            return Ok(Permit { expires_at: None });
        }
        match grants.signed.get(&origin) {
            Some(expiry) if *expiry > SystemTime::now() => Ok(Permit {
                expires_at: Some(*expiry),
            }),
            Some(_) => Err(denied("signed HTTPS authority expired")),
            None => Err(denied(
                "HTTPS origin is not signed or explicitly authorized",
            )),
        }
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::multiaddr::Protocol;

    fn route(peer: PeerId, path: &str) -> Multiaddr {
        Multiaddr::empty()
            .with(Protocol::Dns4("relay.example.test".into()))
            .with(Protocol::Tcp(443))
            .with(Protocol::Wss(path.to_owned().into()))
            .with(Protocol::P2p(peer))
    }

    #[test]
    fn https_authority_revokes_failed_explicit_without_touching_signed() {
        let authority = HttpsAuthority::new(AdmitOpts::default());
        let peer = PeerId::random();
        let explicit = route(peer, "/me55/transport/v1");
        let signed = route(PeerId::random(), "/signed");
        authority.authorize_explicit(&explicit).unwrap();
        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 60;
        authority.replace_signed(&[signed.clone()], expiry).unwrap();
        assert!(authority.revoke_explicit(&explicit).unwrap());
        assert!(authority.permit(&explicit).is_err());
        assert!(authority.permit(&signed).is_ok());
        assert!(!authority.revoke_explicit(&explicit).unwrap());
    }

    #[test]
    fn https_authority_binds_exact_origin_and_outer_peer_for_circuits() {
        let authority = HttpsAuthority::new(AdmitOpts::default());
        let relay = PeerId::random();
        let target = PeerId::random();
        let address = route(relay, "/me55/transport/v1");
        assert!(authority.permit(&address).is_err());
        authority.authorize_explicit(&address).unwrap();
        assert!(authority.permit(&address).is_ok());
        let circuit = address
            .clone()
            .with(Protocol::P2pCircuit)
            .with(Protocol::P2p(target));
        assert!(authority.permit(&circuit).is_ok());
        assert!(authority
            .permit(&route(target, "/me55/transport/v1"))
            .is_err());
        assert!(authority.permit(&route(relay, "/other")).is_err());
        let mut no_peer = address.clone();
        no_peer.pop();
        assert!(authority.authorize_explicit(&no_peer).is_err());
        let wrong_host = Multiaddr::empty()
            .with(Protocol::Dns4("other.example.test".into()))
            .with(Protocol::Tcp(443))
            .with(Protocol::Wss("/me55/transport/v1".into()))
            .with(Protocol::P2p(relay));
        assert!(authority.permit(&wrong_host).is_err());
        for path in ["/a//b", "/a/./b", "/.", "/a/../b"] {
            assert!(authority.authorize_explicit(&route(relay, path)).is_err());
        }
    }

    #[test]
    fn https_authority_bounds_are_atomic_across_signed_and_explicit_grants() {
        let authority = HttpsAuthority::new(AdmitOpts::default());
        let peer = PeerId::random();
        for i in 0..16 {
            authority
                .authorize_explicit(&route(peer, &format!("/route/{i}")))
                .unwrap();
        }
        assert!(authority
            .authorize_explicit(&route(peer, "/overflow"))
            .is_err());
        assert!(authority.permit(&route(peer, "/route/0")).is_ok());
        let peers = HttpsAuthority::new(AdmitOpts::default());
        for _ in 0..8 {
            peers
                .authorize_explicit(&route(PeerId::random(), "/same"))
                .unwrap();
        }
        assert!(peers
            .authorize_explicit(&route(PeerId::random(), "/same"))
            .is_err());
        let future = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 60;
        assert!(authority
            .replace_signed(&[route(peer, "/overflow")], future)
            .is_err());
        assert!(authority.permit(&route(peer, "/overflow")).is_err());
    }

    #[tokio::test]
    async fn https_authority_expiry_and_replacement_do_not_promote_signed_grants() {
        let authority = HttpsAuthority::new(AdmitOpts::default());
        let signed = route(PeerId::random(), "/signed");
        let explicit = route(PeerId::random(), "/explicit");
        authority.authorize_explicit(&explicit).unwrap();
        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 1;
        authority
            .replace_signed(&[signed.clone(), explicit.clone()], expiry)
            .unwrap();
        assert!(authority.permit(&signed).is_ok());
        assert!(authority.permit(&explicit).unwrap().expires_at.is_none());
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(authority.permit(&signed).is_err());
        assert!(authority.permit(&explicit).is_ok());
        assert!(authority.replace_signed(&[signed.clone()], expiry).is_err());
        authority.replace_signed(&[], expiry + 60).unwrap();
        assert!(authority.permit(&signed).is_err());
        assert!(authority.permit(&explicit).is_ok());
    }
}
