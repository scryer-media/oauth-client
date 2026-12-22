//! The stored passkey, its serialized form, and the older form it is still read
//! from.

use std::fmt;

use coset::{CborSerializable, CoseKeyBuilder, iana};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::encoding::Base64UrlSafeData;

/// A registered passkey. The caller stores it as its serialized form.
#[derive(Debug, Clone)]
pub struct Passkey {
    pub(super) version: u8,
    pub(super) cred_id: Vec<u8>,
    pub(super) public_key_cose: Vec<u8>,
    pub(super) user_handle: Vec<u8>,
    pub(super) counter: u32,
    pub(super) transports: Option<Vec<String>>,
    pub(super) user_verified: bool,
    pub(super) backup_eligible: bool,
    pub(super) backup_state: bool,
}

impl Passkey {
    pub fn cred_id(&self) -> &Vec<u8> {
        &self.cred_id
    }

    pub fn update_credential(&mut self, result: &AuthenticationResult) -> Option<bool> {
        if result.cred_id != self.cred_id {
            return None;
        }
        debug_assert!(
            self.backup_eligible == result.backup_eligible
                || (!self.backup_eligible && result.backup_eligible && !result.backup_state),
            "backup eligibility policy must be validated before updating a passkey credential"
        );
        debug_assert!(
            !result.backup_state || self.backup_eligible,
            "backup state policy must be validated before updating a passkey credential"
        );

        let mut changed = false;
        if result.counter > self.counter {
            self.counter = result.counter;
            changed = true;
        }
        if result.backup_eligible && !self.backup_eligible {
            self.backup_eligible = true;
            changed = true;
        }
        if result.backup_state != self.backup_state {
            self.backup_state = result.backup_state;
            changed = true;
        }

        Some(changed)
    }
}

/// What a finished sign-in proved. Apply it with `Passkey::update_credential`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticationResult {
    pub(super) cred_id: Vec<u8>,
    pub(super) counter: u32,
    pub(super) user_verified: bool,
    pub(super) backup_eligible: bool,
    pub(super) backup_state: bool,
}

impl AuthenticationResult {
    pub fn cred_id(&self) -> &[u8] {
        &self.cred_id
    }
}

#[derive(Serialize, Deserialize)]
struct PasskeyWire {
    version: u8,
    cred_id: Base64UrlSafeData,
    public_key_cose: Base64UrlSafeData,
    user_handle: Base64UrlSafeData,
    counter: u32,
    transports: Option<Vec<String>>,
    user_verified: bool,
    backup_eligible: bool,
    backup_state: bool,
}

impl Serialize for Passkey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        PasskeyWire {
            version: self.version,
            cred_id: self.cred_id.clone().into(),
            public_key_cose: self.public_key_cose.clone().into(),
            user_handle: self.user_handle.clone().into(),
            counter: self.counter,
            transports: self.transports.clone(),
            user_verified: self.user_verified,
            backup_eligible: self.backup_eligible,
            backup_state: self.backup_state,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Passkey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        if let Ok(wire) = serde_json::from_value::<PasskeyWire>(value.clone()) {
            return Ok(Self {
                version: wire.version,
                cred_id: wire.cred_id.into(),
                public_key_cose: wire.public_key_cose.into(),
                user_handle: wire.user_handle.into(),
                counter: wire.counter,
                transports: wire.transports,
                user_verified: wire.user_verified,
                backup_eligible: wire.backup_eligible,
                backup_state: wire.backup_state,
            });
        }

        legacy_passkey_from_value(value).map_err(serde::de::Error::custom)
    }
}

/// A byte field of the older serialized form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyField {
    CredentialId,
    X,
    Y,
}

impl LegacyField {
    fn as_str(self) -> &'static str {
        match self {
            Self::CredentialId => "cred_id",
            Self::X => "x",
            Self::Y => "y",
        }
    }
}

impl fmt::Display for LegacyField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a value is neither the current nor the older serialized form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum LegacyPasskeyError {
    #[error("missing legacy credential")]
    MissingCredential,
    #[error("missing legacy public key")]
    MissingPublicKey,
    #[error("missing legacy algorithm")]
    MissingAlgorithm,
    #[error("unsupported legacy algorithm")]
    UnsupportedAlgorithm,
    #[error("missing legacy ES256 key")]
    MissingKey,
    #[error("missing legacy key curve")]
    MissingCurve,
    #[error("unsupported legacy ES256 curve")]
    UnsupportedCurve,
    #[error("could not encode legacy public key")]
    PublicKeyEncoding,
    #[error("missing legacy field {0}")]
    MissingField(LegacyField),
    #[error("invalid legacy byte field {0}")]
    InvalidField(LegacyField),
}

fn legacy_passkey_from_value(value: serde_json::Value) -> Result<Passkey, LegacyPasskeyError> {
    let cred = value
        .get("cred")
        .ok_or(LegacyPasskeyError::MissingCredential)?;
    let credential = cred
        .get("cred")
        .ok_or(LegacyPasskeyError::MissingPublicKey)?;
    let algorithm = credential
        .get("type_")
        .and_then(serde_json::Value::as_str)
        .ok_or(LegacyPasskeyError::MissingAlgorithm)?;
    if algorithm != "ES256" {
        return Err(LegacyPasskeyError::UnsupportedAlgorithm);
    }
    let key = credential
        .get("key")
        .and_then(|value| value.get("EC_EC2"))
        .ok_or(LegacyPasskeyError::MissingKey)?;
    let curve = key
        .get("curve")
        .and_then(serde_json::Value::as_str)
        .ok_or(LegacyPasskeyError::MissingCurve)?;
    if curve != "SECP256R1" {
        return Err(LegacyPasskeyError::UnsupportedCurve);
    }
    let x = decode_json_base64_url_field(key, LegacyField::X)?;
    let y = decode_json_base64_url_field(key, LegacyField::Y)?;
    let public_key_cose = CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y)
        .algorithm(iana::Algorithm::ES256)
        .build()
        .to_vec()
        .map_err(|_| LegacyPasskeyError::PublicKeyEncoding)?;

    Ok(Passkey {
        version: 1,
        cred_id: decode_json_base64_url_field(cred, LegacyField::CredentialId)?,
        public_key_cose,
        user_handle: Vec::new(),
        counter: cred
            .get("counter")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or_default(),
        transports: None,
        user_verified: cred
            .get("user_verified")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        backup_eligible: cred
            .get("backup_eligible")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        backup_state: cred
            .get("backup_state")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    })
}

fn decode_json_base64_url_field(
    value: &serde_json::Value,
    field: LegacyField,
) -> Result<Vec<u8>, LegacyPasskeyError> {
    let raw = value
        .get(field.as_str())
        .ok_or(LegacyPasskeyError::MissingField(field))?;
    serde_json::from_value::<Base64UrlSafeData>(raw.clone())
        .map(Vec::from)
        .map_err(|_| LegacyPasskeyError::InvalidField(field))
}
