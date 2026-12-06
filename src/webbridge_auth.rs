//! Per-process bearer authentication for the optional local IPC bridge.
use anyhow::{ensure, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};

pub(super) struct BridgeOrigin;

#[derive(Clone)]
pub(super) struct BridgeAuth {
    token: [u8; 32],
}

impl BridgeAuth {
    pub(super) fn from_environment() -> Result<Self> {
        let value = std::env::var("ME55_WEBBRIDGE_TOKEN").map_err(|_| {
            anyhow::anyhow!("ME55_WEBBRIDGE_TOKEN must contain a private 32-byte session token")
        })?;
        Self::from_hex(&value)
    }

    pub(super) fn from_hex(value: &str) -> Result<Self> {
        ensure!(
            value.len() == 64,
            "bridge token must be 64 hexadecimal characters"
        );
        let decoded =
            hex::decode(value).map_err(|_| anyhow::anyhow!("invalid bridge token encoding"))?;
        let mut token = [0; 32];
        token.copy_from_slice(&decoded);
        ensure!(token.iter().any(|b| *b != 0), "invalid zero bridge token");
        Ok(Self { token })
    }

    pub(super) fn accepts(&self, value: &str) -> bool {
        if value.len() != 64 {
            return false;
        }
        let Ok(candidate) = hex::decode(value) else {
            return false;
        };
        // Mac::verify_slice supplies constant-time comparison without adding
        // a dependency or comparing a secret string with ordinary equality.
        let mut expected = Hmac::<Sha256>::new_from_slice(&self.token).expect("fixed key length");
        expected.update(b"ME55-webbridge-auth-v1");
        let mut supplied = Hmac::<Sha256>::new_from_slice(&candidate).expect("fixed key length");
        supplied.update(b"ME55-webbridge-auth-v1");
        expected
            .verify_slice(&supplied.finalize().into_bytes())
            .is_ok()
    }
}

impl Callback for BridgeOrigin {
    fn on_request(self, request: &Request, response: Response) -> Result<Response, ErrorResponse> {
        // The supported bridge shell loads a private file:// document. The
        // random token is mandatory as opaque "null" origins are not unique.
        let origins = request.headers().get_all("origin");
        let allowed = origins.iter().count() == 1
            && origins.iter().next().and_then(|v| v.to_str().ok()) == Some("null")
            && request.uri().path() == "/"
            && request.uri().query().is_none();
        if allowed {
            return Ok(response);
        }
        let rejection = tokio_tungstenite::tungstenite::http::Response::builder()
            .status(403)
            .body(Some("bridge origin rejected".into()))
            .expect("static response");
        Err(rejection)
    }
}
