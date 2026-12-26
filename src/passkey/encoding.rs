//! The wire encodings: base64url bytes, client data, the attestation object,
//! authenticator data and COSE keys.

use std::io::Cursor;
use std::ops::Deref;

use aws_lc_rs::{digest, signature};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::value::Value as CborValue;
use coset::{AsCborValue, CborSerializable, CoseKey, iana};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Visitor};

use super::error::{AttestationFormat, WebauthnError, WebauthnResult};

pub(super) const FLAG_UP: u8 = 0x01;
pub(super) const FLAG_UV: u8 = 0x04;
pub(super) const FLAG_BE: u8 = 0x08;
pub(super) const FLAG_BS: u8 = 0x10;
pub(super) const FLAG_AT: u8 = 0x40;
pub(super) const FLAG_ED: u8 = 0x80;

/// Bytes that serialize as unpadded base64url.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Base64UrlSafeData(Vec<u8>);

impl Base64UrlSafeData {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for Base64UrlSafeData {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for Base64UrlSafeData {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Base64UrlSafeData {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl From<Base64UrlSafeData> for Vec<u8> {
    fn from(value: Base64UrlSafeData) -> Self {
        value.0
    }
}

impl Serialize for Base64UrlSafeData {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Base64UrlSafeData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Base64UrlVisitor;

        impl<'de> Visitor<'de> for Base64UrlVisitor {
            type Value = Base64UrlSafeData;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a base64url string or byte array")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let value = value.trim();
                URL_SAFE_NO_PAD
                    .decode(value)
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(value))
                    .map(Base64UrlSafeData)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Str(value), &self))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&value)
            }

            fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Base64UrlSafeData(value.to_vec()))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or_default());
                while let Some(byte) = seq.next_element()? {
                    bytes.push(byte);
                }
                Ok(Base64UrlSafeData(bytes))
            }
        }

        deserializer.deserialize_any(Base64UrlVisitor)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    ty: String,
    challenge: String,
    origin: String,
    cross_origin: Option<bool>,
}

/// The most bytes of `clientDataJSON` a ceremony reads, far above any real
/// client data.
pub const MAX_CLIENT_DATA_JSON_LEN: usize = 64 * 1024;
/// The deepest `clientDataJSON` may nest objects and arrays.
pub const MAX_CLIENT_DATA_JSON_DEPTH: usize = 8;

pub(super) fn validate_client_data_json(
    client_data_json: &[u8],
    expected_type: &str,
    expected_challenge: &[u8],
    expected_origin: &str,
) -> WebauthnResult<()> {
    if !super::bounds::within(
        client_data_json,
        MAX_CLIENT_DATA_JSON_LEN,
        MAX_CLIENT_DATA_JSON_DEPTH,
    ) {
        return Err(WebauthnError::InvalidClientData);
    }
    // The parser skips members it does not read without checking their text,
    // so the whole document is checked here.
    let client_data_json =
        std::str::from_utf8(client_data_json).map_err(|_| WebauthnError::InvalidClientData)?;
    let client_data: ClientData =
        serde_json::from_str(client_data_json).map_err(|_| WebauthnError::InvalidClientData)?;
    if client_data.ty != expected_type {
        return Err(WebauthnError::InvalidClientData);
    }
    if client_data.challenge != URL_SAFE_NO_PAD.encode(expected_challenge) {
        return Err(WebauthnError::InvalidClientData);
    }
    if client_data.origin != expected_origin {
        return Err(WebauthnError::InvalidClientData);
    }
    if client_data.cross_origin.unwrap_or(false) {
        return Err(WebauthnError::InvalidClientData);
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct AttestationObject {
    pub(super) fmt: AttestationFormat,
    pub(super) auth_data: Vec<u8>,
    pub(super) att_stmt_empty: bool,
}

pub(super) fn parse_attestation_object(bytes: &[u8]) -> WebauthnResult<AttestationObject> {
    let value: CborValue = ciborium::de::from_reader(Cursor::new(bytes))
        .map_err(|_| WebauthnError::InvalidAttestationObject)?;
    let CborValue::Map(entries) = value else {
        return Err(WebauthnError::InvalidAttestationObject);
    };
    let fmt = AttestationFormat::from_protocol(cbor_text_field(&entries, "fmt")?);
    let auth_data = cbor_bytes_field(&entries, "authData")?;
    let att_stmt_empty = cbor_map_is_empty_field(&entries, "attStmt")?;

    Ok(AttestationObject {
        fmt,
        auth_data,
        att_stmt_empty,
    })
}

#[derive(Debug)]
pub(super) struct AuthenticatorData {
    pub(super) counter: u32,
    pub(super) user_verified: bool,
    pub(super) backup_eligible: bool,
    pub(super) backup_state: bool,
    pub(super) attested_credential: Option<AttestedCredential>,
}

#[derive(Debug)]
pub(super) struct AttestedCredential {
    pub(super) credential_id: Vec<u8>,
    pub(super) public_key_cose: Vec<u8>,
}

// WebAuthn fixes rpIdHash and clientDataHash as SHA-256.
pub(super) fn parse_authenticator_data(
    authenticator_data: &[u8],
    expected_rp_id: Option<&str>,
) -> WebauthnResult<AuthenticatorData> {
    if authenticator_data.len() < 37 {
        return Err(WebauthnError::InvalidAuthenticatorData);
    }
    if let Some(rp_id) = expected_rp_id {
        let rp_id_hash = digest::digest(&digest::SHA256, rp_id.as_bytes());
        if authenticator_data[..32] != rp_id_hash.as_ref()[..] {
            return Err(WebauthnError::RpIdHashMismatch);
        }
    }

    let flags = authenticator_data[32];
    if flags & FLAG_UP == 0 {
        return Err(WebauthnError::UserPresenceRequired);
    }
    if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
        return Err(WebauthnError::InvalidAuthenticatorData);
    }
    if flags & FLAG_UV == 0 {
        return Err(WebauthnError::UserVerificationRequired);
    }
    let counter = u32::from_be_bytes(
        authenticator_data[33..37]
            .try_into()
            .map_err(|_| WebauthnError::InvalidAuthenticatorData)?,
    );
    let attested_credential = if flags & FLAG_AT != 0 {
        Some(parse_attested_credential_data(
            &authenticator_data[37..],
            flags & FLAG_ED != 0,
        )?)
    } else {
        None
    };

    Ok(AuthenticatorData {
        counter,
        user_verified: flags & FLAG_UV != 0,
        backup_eligible: flags & FLAG_BE != 0,
        backup_state: flags & FLAG_BS != 0,
        attested_credential,
    })
}

fn parse_attested_credential_data(
    bytes: &[u8],
    has_extensions: bool,
) -> WebauthnResult<AttestedCredential> {
    if bytes.len() < 18 {
        return Err(WebauthnError::InvalidAuthenticatorData);
    }
    let credential_id_len = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
    let credential_id_start = 18;
    let credential_id_end = credential_id_start + credential_id_len;
    if bytes.len() <= credential_id_end {
        return Err(WebauthnError::InvalidAuthenticatorData);
    }
    let credential_id = bytes[credential_id_start..credential_id_end].to_vec();
    let mut cursor = Cursor::new(&bytes[credential_id_end..]);
    let cbor_key: CborValue =
        ciborium::de::from_reader(&mut cursor).map_err(|_| WebauthnError::InvalidPublicKey)?;
    let cose_key =
        CoseKey::from_cbor_value(cbor_key).map_err(|_| WebauthnError::InvalidPublicKey)?;
    let consumed = cursor.position() as usize;
    if !has_extensions && consumed != bytes[credential_id_end..].len() {
        return Err(WebauthnError::InvalidAuthenticatorData);
    }
    let public_key_cose = cose_key
        .to_vec()
        .map_err(|_| WebauthnError::InvalidPublicKey)?;

    Ok(AttestedCredential {
        credential_id,
        public_key_cose,
    })
}

pub(super) fn validate_es256_cose_key(public_key_cose: &[u8]) -> WebauthnResult<()> {
    let cose_key =
        CoseKey::from_slice(public_key_cose).map_err(|_| WebauthnError::InvalidPublicKey)?;
    if !matches!(
        cose_key.alg,
        Some(coset::RegisteredLabelWithPrivate::Assigned(
            iana::Algorithm::ES256
        ))
    ) {
        return Err(WebauthnError::UnsupportedPublicKey);
    }
    cose_key
        .to_sec1_octet_string()
        .map_err(|_| WebauthnError::InvalidPublicKey)?;
    Ok(())
}

pub(super) fn verify_es256_assertion_signature(
    public_key_cose: &[u8],
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature_bytes: &[u8],
) -> WebauthnResult<()> {
    let cose_key =
        CoseKey::from_slice(public_key_cose).map_err(|_| WebauthnError::InvalidPublicKey)?;
    if !matches!(
        cose_key.alg,
        Some(coset::RegisteredLabelWithPrivate::Assigned(
            iana::Algorithm::ES256
        ))
    ) {
        return Err(WebauthnError::UnsupportedPublicKey);
    }
    let sec1_public_key = cose_key
        .to_sec1_octet_string()
        .map_err(|_| WebauthnError::InvalidPublicKey)?;
    let verifying_key =
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, sec1_public_key);
    let signed_bytes = assertion_signed_bytes(authenticator_data, client_data_json);

    verifying_key
        .verify(&signed_bytes, signature_bytes)
        .map_err(|_| WebauthnError::InvalidSignature)
}

// WebAuthn fixes rpIdHash and clientDataHash as SHA-256.
pub(super) fn assertion_signed_bytes(
    authenticator_data: &[u8],
    client_data_json: &[u8],
) -> Vec<u8> {
    let mut signed_bytes = Vec::with_capacity(authenticator_data.len() + 32);
    signed_bytes.extend_from_slice(authenticator_data);
    signed_bytes.extend_from_slice(digest::digest(&digest::SHA256, client_data_json).as_ref());
    signed_bytes
}

fn cbor_text_field<'a>(
    entries: &'a [(CborValue, CborValue)],
    name: &str,
) -> WebauthnResult<&'a str> {
    entries
        .iter()
        .find_map(|(key, value)| {
            matches!(key, CborValue::Text(key) if key == name).then_some(value)
        })
        .and_then(|value| match value {
            CborValue::Text(value) => Some(value.as_str()),
            _ => None,
        })
        .ok_or(WebauthnError::InvalidAttestationObject)
}

fn cbor_bytes_field(entries: &[(CborValue, CborValue)], name: &str) -> WebauthnResult<Vec<u8>> {
    entries
        .iter()
        .find_map(|(key, value)| {
            matches!(key, CborValue::Text(key) if key == name).then_some(value)
        })
        .and_then(|value| match value {
            CborValue::Bytes(value) => Some(value.clone()),
            _ => None,
        })
        .ok_or(WebauthnError::InvalidAttestationObject)
}

fn cbor_map_is_empty_field(entries: &[(CborValue, CborValue)], name: &str) -> WebauthnResult<bool> {
    entries
        .iter()
        .find_map(|(key, value)| {
            matches!(key, CborValue::Text(key) if key == name).then_some(value)
        })
        .and_then(|value| match value {
            CborValue::Map(entries) => Some(entries.is_empty()),
            _ => None,
        })
        .ok_or(WebauthnError::InvalidAttestationObject)
}
