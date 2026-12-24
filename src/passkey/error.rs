//! The conditions a passkey ceremony is refused for.

use std::fmt;

pub type WebauthnResult<T> = Result<T, WebauthnError>;

/// Why a ceremony was not started or its answer was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WebauthnError {
    #[error("invalid relying party configuration: {0}")]
    InvalidRelyingParty(RelyingPartyProblem),
    #[error("random challenge generation failed")]
    Random,
    #[error("invalid client data")]
    InvalidClientData,
    #[error("invalid credential payload")]
    InvalidCredential,
    #[error("invalid attestation object")]
    InvalidAttestationObject,
    #[error("unsupported attestation format {0}")]
    UnsupportedAttestationFormat(AttestationFormat),
    #[error("invalid authenticator data")]
    InvalidAuthenticatorData,
    #[error("relying party id hash mismatch")]
    RpIdHashMismatch,
    #[error("user presence is required")]
    UserPresenceRequired,
    #[error("user verification is required")]
    UserVerificationRequired,
    #[error("unsupported public key algorithm")]
    UnsupportedPublicKey,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("credential was not found")]
    CredentialNotFound,
    #[error("signature counter replay detected")]
    CounterReplay,
    #[error("missing discoverable user handle")]
    MissingUserHandle,
    #[error("credential backup eligibility changed")]
    CredentialBackupEligibilityInconsistent,
    #[error("credential backup state is not hardware-bound")]
    CredentialMayNotBeHardwareBound,
}

/// What is wrong with a relying party's id or origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelyingPartyProblem {
    RpIdMissing,
    OriginHostMissing,
    /// Plain `http` is accepted for localhost only.
    OriginNotHttps,
    OriginHostMismatch,
}

impl RelyingPartyProblem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RpIdMissing => "rp id is required",
            Self::OriginHostMissing => "origin host is required",
            Self::OriginNotHttps => "origin must use https unless it is localhost",
            Self::OriginHostMismatch => "origin host must match the rp id or a subdomain",
        }
    }
}

impl fmt::Display for RelyingPartyProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The registered attestation statement formats; anything else is
/// `AttestationFormat::Other`. Only `None` is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationFormat {
    None,
    Packed,
    Tpm,
    AndroidKey,
    AndroidSafetyNet,
    FidoU2f,
    Apple,
    /// A format this build does not know.
    Other,
}

impl AttestationFormat {
    pub fn from_protocol(value: &str) -> Self {
        match value {
            "none" => Self::None,
            "packed" => Self::Packed,
            "tpm" => Self::Tpm,
            "android-key" => Self::AndroidKey,
            "android-safetynet" => Self::AndroidSafetyNet,
            "fido-u2f" => Self::FidoU2f,
            "apple" => Self::Apple,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Packed => "packed",
            Self::Tpm => "tpm",
            Self::AndroidKey => "android-key",
            Self::AndroidSafetyNet => "android-safetynet",
            Self::FidoU2f => "fido-u2f",
            Self::Apple => "apple",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for AttestationFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
