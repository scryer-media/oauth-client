//! Registering a passkey: the options, the state kept in between, and the check
//! of the browser's answer.

use coset::iana;
use passkey_types::webauthn::{
    AttestationConveyancePreference, AuthenticatorSelectionCriteria, PublicKeyCredentialParameters,
    PublicKeyCredentialRpEntity, PublicKeyCredentialType, PublicKeyCredentialUserEntity,
    ResidentKeyRequirement, UserVerificationRequirement,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::credential::Passkey;
use super::encoding::{
    Base64UrlSafeData, parse_attestation_object, parse_authenticator_data,
    validate_client_data_json, validate_es256_cose_key,
};
use super::error::{AttestationFormat, WebauthnError, WebauthnResult};
use super::options::{
    CredentialCreationOptions, PublicKeyCredentialCreationOptions,
    public_key_credential_descriptor, registration_extensions,
};
use super::relying_party::{Webauthn, draw_challenge};
use crate::pkce::{OsRandom, RandomSource};

/// A registration in progress. The caller stores it until the browser answers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRegistration {
    pub(super) challenge: Vec<u8>,
    pub(super) user_uuid: Uuid,
    pub(super) user_handle: Vec<u8>,
    pub(super) rp_id: String,
    pub(super) rp_origin: String,
}

/// The browser's answer to a registration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RegisterPublicKeyCredential {
    pub id: String,
    #[serde(rename = "rawId")]
    pub raw_id: Base64UrlSafeData,
    pub response: AuthenticatorAttestationResponseRaw,
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(default, alias = "clientExtensionResults", alias = "extensions")]
    pub extensions: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuthenticatorAttestationResponseRaw {
    #[serde(rename = "attestationObject")]
    pub attestation_object: Base64UrlSafeData,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: Base64UrlSafeData,
    #[serde(default)]
    pub transports: Option<Vec<String>>,
}

impl Webauthn {
    pub fn start_passkey_registration(
        &self,
        user_uuid: Uuid,
        username: &str,
        display_name: &str,
        exclude_credentials: Option<Vec<Vec<u8>>>,
    ) -> WebauthnResult<(CredentialCreationOptions, PasskeyRegistration)> {
        self.start_passkey_registration_with(
            &OsRandom,
            user_uuid,
            username,
            display_name,
            exclude_credentials,
        )
    }

    pub(super) fn start_passkey_registration_with(
        &self,
        random: &dyn RandomSource,
        user_uuid: Uuid,
        username: &str,
        display_name: &str,
        exclude_credentials: Option<Vec<Vec<u8>>>,
    ) -> WebauthnResult<(CredentialCreationOptions, PasskeyRegistration)> {
        let challenge = draw_challenge(random)?;
        let user_handle = user_uuid.as_bytes().to_vec();
        let options = CredentialCreationOptions {
            public_key: PublicKeyCredentialCreationOptions {
                rp: PublicKeyCredentialRpEntity {
                    id: Some(self.rp_id.clone()),
                    name: self.rp_name.clone(),
                },
                user: PublicKeyCredentialUserEntity {
                    id: user_handle.clone().into(),
                    display_name: display_name.to_string(),
                    name: username.to_string(),
                },
                challenge: challenge.clone().into(),
                pub_key_cred_params: vec![PublicKeyCredentialParameters {
                    ty: PublicKeyCredentialType::PublicKey,
                    alg: iana::Algorithm::ES256,
                }],
                timeout: None,
                exclude_credentials: exclude_credentials.map(|credentials| {
                    credentials
                        .into_iter()
                        .map(public_key_credential_descriptor)
                        .collect()
                }),
                authenticator_selection: Some(AuthenticatorSelectionCriteria {
                    authenticator_attachment: None,
                    resident_key: Some(ResidentKeyRequirement::Required),
                    require_resident_key: true,
                    user_verification: UserVerificationRequirement::Required,
                }),
                hints: None,
                attestation: AttestationConveyancePreference::None,
                attestation_formats: None,
                extensions: Some(registration_extensions()),
            },
        };

        Ok((
            options,
            PasskeyRegistration {
                challenge,
                user_uuid,
                user_handle,
                rp_id: self.rp_id.clone(),
                rp_origin: self.rp_origin.clone(),
            },
        ))
    }

    pub fn finish_passkey_registration(
        &self,
        credential: &RegisterPublicKeyCredential,
        state: &PasskeyRegistration,
    ) -> WebauthnResult<Passkey> {
        if state.rp_id != self.rp_id || state.rp_origin != self.rp_origin {
            return Err(WebauthnError::InvalidClientData);
        }
        if credential.type_ != "public-key" {
            return Err(WebauthnError::InvalidCredential);
        }

        validate_client_data_json(
            credential.response.client_data_json.as_slice(),
            "webauthn.create",
            &state.challenge,
            &self.rp_origin,
        )?;
        let attestation =
            parse_attestation_object(credential.response.attestation_object.as_slice())?;
        if attestation.fmt != AttestationFormat::None {
            return Err(WebauthnError::UnsupportedAttestationFormat(attestation.fmt));
        }
        if !attestation.att_stmt_empty {
            return Err(WebauthnError::InvalidAttestationObject);
        }
        let auth_data = parse_authenticator_data(&attestation.auth_data, Some(&self.rp_id))?;
        let attested = auth_data
            .attested_credential
            .ok_or(WebauthnError::InvalidAuthenticatorData)?;
        if credential.raw_id.as_slice() != attested.credential_id.as_slice() {
            return Err(WebauthnError::InvalidCredential);
        }
        validate_es256_cose_key(&attested.public_key_cose)?;

        Ok(Passkey {
            version: 1,
            cred_id: attested.credential_id,
            public_key_cose: attested.public_key_cose,
            user_handle: state.user_handle.clone(),
            counter: auth_data.counter,
            transports: credential.response.transports.clone(),
            user_verified: auth_data.user_verified,
            backup_eligible: auth_data.backup_eligible,
            backup_state: auth_data.backup_state,
        })
    }
}
