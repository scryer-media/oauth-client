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
        // A stored passkey is either the current record or the older one,
        // whose fields are read one by one, so the record is held as a value
        // while the current shape is tried against it in place.
        let value = serde_json::Value::deserialize(deserializer)?;
        passkey_from_value(&value).map_err(serde::de::Error::custom)
    }
}

fn passkey_from_value(value: &serde_json::Value) -> Result<Passkey, StoredPasskeyFault> {
    if let Ok(wire) = PasskeyWire::deserialize(value) {
        return Ok(Passkey {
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
    legacy_passkey_from_value(value)
}

/// The most bytes a stored passkey is read from, far above any real record.
pub const MAX_STORED_PASSKEY_LEN: usize = 64 * 1024;
/// The deepest a stored passkey may nest objects and arrays. The older form
/// nests six deep.
pub const MAX_STORED_PASSKEY_DEPTH: usize = 8;

/// Why a stored passkey could not be read. It never carries the stored text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoredPasskeyError {
    /// Longer than [`MAX_STORED_PASSKEY_LEN`] or nested deeper than
    /// [`MAX_STORED_PASSKEY_DEPTH`].
    #[error("stored passkey is past its size or nesting bound")]
    OutOfBounds,
    /// Not JSON.
    #[error("stored passkey is not JSON at line {line}, column {column}")]
    Malformed { line: usize, column: usize },
    /// JSON, but neither the current nor the older serialized form.
    #[error("stored passkey is unreadable: {0}")]
    Unreadable(#[from] StoredPasskeyFault),
}

impl Passkey {
    /// Reads a passkey from its stored JSON, current or older form, checking
    /// the size and nesting bounds before anything is parsed.
    pub fn from_stored_json(stored: &[u8]) -> Result<Self, StoredPasskeyError> {
        if !super::bounds::within(stored, MAX_STORED_PASSKEY_LEN, MAX_STORED_PASSKEY_DEPTH) {
            return Err(StoredPasskeyError::OutOfBounds);
        }
        let value: serde_json::Value =
            serde_json::from_slice(stored).map_err(|error| StoredPasskeyError::Malformed {
                line: error.line(),
                column: error.column(),
            })?;
        Ok(passkey_from_value(&value)?)
    }
}

/// A byte field of the older serialized form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredPasskeyField {
    CredentialId,
    X,
    Y,
}

impl StoredPasskeyField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CredentialId => "cred_id",
            Self::X => "x",
            Self::Y => "y",
        }
    }
}

impl fmt::Display for StoredPasskeyField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a value is neither the current nor the older serialized form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoredPasskeyFault {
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
    MissingField(StoredPasskeyField),
    #[error("invalid legacy byte field {0}")]
    InvalidField(StoredPasskeyField),
}

fn legacy_passkey_from_value(value: &serde_json::Value) -> Result<Passkey, StoredPasskeyFault> {
    let cred = value
        .get("cred")
        .ok_or(StoredPasskeyFault::MissingCredential)?;
    let credential = cred
        .get("cred")
        .ok_or(StoredPasskeyFault::MissingPublicKey)?;
    let algorithm = credential
        .get("type_")
        .and_then(serde_json::Value::as_str)
        .ok_or(StoredPasskeyFault::MissingAlgorithm)?;
    if algorithm != "ES256" {
        return Err(StoredPasskeyFault::UnsupportedAlgorithm);
    }
    let key = credential
        .get("key")
        .and_then(|value| value.get("EC_EC2"))
        .ok_or(StoredPasskeyFault::MissingKey)?;
    let curve = key
        .get("curve")
        .and_then(serde_json::Value::as_str)
        .ok_or(StoredPasskeyFault::MissingCurve)?;
    if curve != "SECP256R1" {
        return Err(StoredPasskeyFault::UnsupportedCurve);
    }
    let x = decode_json_base64_url_field(key, StoredPasskeyField::X)?;
    let y = decode_json_base64_url_field(key, StoredPasskeyField::Y)?;
    let public_key_cose = CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y)
        .algorithm(iana::Algorithm::ES256)
        .build()
        .to_vec()
        .map_err(|_| StoredPasskeyFault::PublicKeyEncoding)?;

    Ok(Passkey {
        version: 1,
        cred_id: decode_json_base64_url_field(cred, StoredPasskeyField::CredentialId)?,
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
    field: StoredPasskeyField,
) -> Result<Vec<u8>, StoredPasskeyFault> {
    let raw = value
        .get(field.as_str())
        .ok_or(StoredPasskeyFault::MissingField(field))?;
    Base64UrlSafeData::deserialize(raw)
        .map(Vec::from)
        .map_err(|_| StoredPasskeyFault::InvalidField(field))
}
