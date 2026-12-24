//! The relying party a ceremony runs for, and the challenge it draws.

use url::Url;

use super::error::{RelyingPartyProblem, WebauthnError, WebauthnResult};
use crate::pkce::{RandomSource, RandomUnavailable};

const CHALLENGE_LEN: usize = 32;

/// Checks a relying party id against the origin it is served from.
#[derive(Debug, Clone)]
pub struct WebauthnBuilder {
    rp_id: String,
    rp_origin: String,
    rp_name: String,
}

impl WebauthnBuilder {
    pub fn new(rp_id: &str, origin: &Url) -> WebauthnResult<Self> {
        let rp_id = rp_id.trim();
        if rp_id.is_empty() {
            return Err(WebauthnError::InvalidRelyingParty(
                RelyingPartyProblem::RpIdMissing,
            ));
        }

        let origin_host = origin.host_str().ok_or_else(|| {
            WebauthnError::InvalidRelyingParty(RelyingPartyProblem::OriginHostMissing)
        })?;
        let scheme = origin.scheme();
        let insecure_localhost =
            scheme == "http" && matches!(origin_host, "localhost" | "127.0.0.1" | "::1");
        if scheme != "https" && !insecure_localhost {
            return Err(WebauthnError::InvalidRelyingParty(
                RelyingPartyProblem::OriginNotHttps,
            ));
        }

        if origin_host != rp_id && !origin_host.ends_with(&format!(".{rp_id}")) {
            return Err(WebauthnError::InvalidRelyingParty(
                RelyingPartyProblem::OriginHostMismatch,
            ));
        }

        Ok(Self {
            rp_id: rp_id.to_string(),
            rp_origin: origin.origin().ascii_serialization(),
            rp_name: rp_id.to_string(),
        })
    }

    pub fn rp_name(mut self, rp_name: &str) -> Self {
        let rp_name = rp_name.trim();
        if !rp_name.is_empty() {
            self.rp_name = rp_name.to_string();
        }
        self
    }

    pub fn build(self) -> WebauthnResult<Webauthn> {
        Ok(Webauthn {
            rp_id: self.rp_id,
            rp_origin: self.rp_origin,
            rp_name: self.rp_name,
        })
    }
}

/// One relying party. Starts and finishes registrations and sign-ins.
#[derive(Debug, Clone)]
pub struct Webauthn {
    pub(super) rp_id: String,
    pub(super) rp_origin: String,
    pub(super) rp_name: String,
}

/// Draws a new challenge. No bytes, no challenge.
pub(super) fn draw_challenge(random: &dyn RandomSource) -> WebauthnResult<Vec<u8>> {
    let mut bytes = vec![0_u8; CHALLENGE_LEN];
    random
        .fill(&mut bytes)
        .map_err(|RandomUnavailable| WebauthnError::Random)?;
    Ok(bytes)
}
