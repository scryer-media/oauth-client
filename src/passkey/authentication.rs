//! Signing in with a passkey, for a known account or a discoverable credential.

use passkey_types::webauthn::{AttestationConveyancePreference, UserVerificationRequirement};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::credential::{AuthenticationResult, Passkey};
use super::encoding::{
    AuthenticatorData, Base64UrlSafeData, parse_authenticator_data, validate_client_data_json,
    verify_es256_assertion_signature,
};
use super::error::{WebauthnError, WebauthnResult};
use super::options::{
    CredentialRequestOptions, PublicKeyCredentialRequestOptions, authentication_extensions,
    public_key_credential_descriptor,
};
use super::relying_party::{Webauthn, draw_challenge};
use crate::pkce::{OsRandom, RandomSource};

/// A sign-in for a known account, in progress. The caller stores it until the
/// browser answers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyAuthentication {
    pub(super) challenge: Vec<u8>,
    pub(super) rp_id: String,
    pub(super) rp_origin: String,
    pub(super) allowed_credentials: Vec<Vec<u8>>,
}

/// A sign-in that names no account, in progress. The caller stores it until the
/// browser answers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverableAuthentication {
    pub(super) challenge: Vec<u8>,
    pub(super) rp_id: String,
    pub(super) rp_origin: String,
}

/// A passkey offered to a discoverable sign-in.
#[derive(Debug, Clone)]
pub struct DiscoverableKey {
    passkey: Passkey,
}

impl From<Passkey> for DiscoverableKey {
    fn from(passkey: Passkey) -> Self {
        Self { passkey }
    }
}

impl From<&Passkey> for DiscoverableKey {
    fn from(passkey: &Passkey) -> Self {
        Self {
            passkey: passkey.clone(),
        }
    }
}

/// The browser's answer to a sign-in.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PublicKeyCredential {
    pub id: String,
    #[serde(rename = "rawId")]
    pub raw_id: Base64UrlSafeData,
    pub response: AuthenticatorAssertionResponseRaw,
    #[serde(default, alias = "clientExtensionResults")]
    pub extensions: serde_json::Value,
    #[serde(rename = "type")]
    pub type_: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuthenticatorAssertionResponseRaw {
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: Base64UrlSafeData,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: Base64UrlSafeData,
    pub signature: Base64UrlSafeData,
    #[serde(rename = "userHandle")]
    pub user_handle: Option<Base64UrlSafeData>,
}

impl Webauthn {
    pub fn start_passkey_authentication(
        &self,
        passkeys: &[Passkey],
    ) -> WebauthnResult<(CredentialRequestOptions, PasskeyAuthentication)> {
        self.start_passkey_authentication_with(&OsRandom, passkeys)
    }

    pub(super) fn start_passkey_authentication_with(
        &self,
        random: &dyn RandomSource,
        passkeys: &[Passkey],
    ) -> WebauthnResult<(CredentialRequestOptions, PasskeyAuthentication)> {
        if passkeys.is_empty() {
            return Err(WebauthnError::CredentialNotFound);
        }
        let challenge = draw_challenge(random)?;
        let options = self.request_options(
            challenge.clone(),
            Some(
                passkeys
                    .iter()
                    .map(|passkey| passkey.cred_id.clone())
                    .collect(),
            ),
        );

        Ok((
            options,
            PasskeyAuthentication {
                challenge,
                rp_id: self.rp_id.clone(),
                rp_origin: self.rp_origin.clone(),
                allowed_credentials: passkeys
                    .iter()
                    .map(|passkey| passkey.cred_id.clone())
                    .collect(),
            },
        ))
    }

    pub fn start_discoverable_authentication(
        &self,
    ) -> WebauthnResult<(CredentialRequestOptions, DiscoverableAuthentication)> {
        self.start_discoverable_authentication_with(&OsRandom)
    }

    pub(super) fn start_discoverable_authentication_with(
        &self,
        random: &dyn RandomSource,
    ) -> WebauthnResult<(CredentialRequestOptions, DiscoverableAuthentication)> {
        let challenge = draw_challenge(random)?;
        let options = self.request_options(challenge.clone(), None);

        Ok((
            options,
            DiscoverableAuthentication {
                challenge,
                rp_id: self.rp_id.clone(),
                rp_origin: self.rp_origin.clone(),
            },
        ))
    }

    pub fn identify_discoverable_authentication<'a>(
        &self,
        credential: &'a PublicKeyCredential,
    ) -> WebauthnResult<(Uuid, &'a [u8])> {
        if credential.type_ != "public-key" {
            return Err(WebauthnError::InvalidCredential);
        }
        let user_handle = credential
            .response
            .user_handle
            .as_ref()
            .ok_or(WebauthnError::MissingUserHandle)?;
        let user_uuid = Uuid::from_slice(user_handle.as_slice())
            .map_err(|_| WebauthnError::MissingUserHandle)?;
        Ok((user_uuid, credential.raw_id.as_slice()))
    }

    pub fn finish_passkey_authentication(
        &self,
        credential: &PublicKeyCredential,
        state: &PasskeyAuthentication,
        passkey: &Passkey,
    ) -> WebauthnResult<AuthenticationResult> {
        if state.rp_id != self.rp_id || state.rp_origin != self.rp_origin {
            return Err(WebauthnError::InvalidClientData);
        }
        if !state
            .allowed_credentials
            .iter()
            .any(|credential_id| credential_id == credential.raw_id.as_slice())
        {
            return Err(WebauthnError::CredentialNotFound);
        }
        if passkey.cred_id != credential.raw_id.as_slice() {
            return Err(WebauthnError::CredentialNotFound);
        }
        if let Some(user_handle) = credential.response.user_handle.as_ref()
            && user_handle.as_slice() != passkey.user_handle.as_slice()
        {
            return Err(WebauthnError::InvalidCredential);
        }
        finish_authentication_with_passkey(
            credential,
            passkey,
            &state.challenge,
            self,
            BackupEligibilityPolicy::AllowFalseToTrueBackupEligibilityUpgrade,
        )
    }

    pub fn finish_discoverable_authentication(
        &self,
        credential: &PublicKeyCredential,
        state: DiscoverableAuthentication,
        credentials: &[DiscoverableKey],
    ) -> WebauthnResult<AuthenticationResult> {
        if state.rp_id != self.rp_id || state.rp_origin != self.rp_origin {
            return Err(WebauthnError::InvalidClientData);
        }
        let passkey = credentials
            .iter()
            .map(|key| &key.passkey)
            .find(|passkey| passkey.cred_id == credential.raw_id.as_slice())
            .ok_or(WebauthnError::CredentialNotFound)?;
        finish_authentication_with_passkey(
            credential,
            passkey,
            &state.challenge,
            self,
            BackupEligibilityPolicy::RejectBackupEligibilityChanges,
        )
    }

    fn request_options(
        &self,
        challenge: Vec<u8>,
        allow_credentials: Option<Vec<Vec<u8>>>,
    ) -> CredentialRequestOptions {
        CredentialRequestOptions {
            public_key: PublicKeyCredentialRequestOptions {
                challenge: challenge.into(),
                timeout: None,
                rp_id: Some(self.rp_id.clone()),
                allow_credentials: allow_credentials.map(|credentials| {
                    credentials
                        .into_iter()
                        .map(public_key_credential_descriptor)
                        .collect()
                }),
                user_verification: UserVerificationRequirement::Required,
                hints: None,
                attestation: AttestationConveyancePreference::None,
                attestation_formats: None,
                extensions: Some(authentication_extensions()),
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum BackupEligibilityPolicy {
    AllowFalseToTrueBackupEligibilityUpgrade,
    RejectBackupEligibilityChanges,
}

pub(super) fn finish_authentication_with_passkey(
    credential: &PublicKeyCredential,
    passkey: &Passkey,
    challenge: &[u8],
    runtime: &Webauthn,
    backup_policy: BackupEligibilityPolicy,
) -> WebauthnResult<AuthenticationResult> {
    if credential.type_ != "public-key" {
        return Err(WebauthnError::InvalidCredential);
    }
    validate_client_data_json(
        credential.response.client_data_json.as_slice(),
        "webauthn.get",
        challenge,
        &runtime.rp_origin,
    )?;
    let auth_data = parse_authenticator_data(
        credential.response.authenticator_data.as_slice(),
        Some(&runtime.rp_id),
    )?;
    verify_es256_assertion_signature(
        &passkey.public_key_cose,
        credential.response.authenticator_data.as_slice(),
        credential.response.client_data_json.as_slice(),
        credential.response.signature.as_slice(),
    )?;
    validate_backup_eligibility(passkey, &auth_data, backup_policy)?;
    if (passkey.counter != 0 || auth_data.counter != 0) && auth_data.counter <= passkey.counter {
        return Err(WebauthnError::CounterReplay);
    }

    Ok(AuthenticationResult {
        cred_id: credential.raw_id.as_slice().to_vec(),
        counter: auth_data.counter,
        user_verified: auth_data.user_verified,
        backup_eligible: auth_data.backup_eligible,
        backup_state: auth_data.backup_state,
    })
}

fn validate_backup_eligibility(
    passkey: &Passkey,
    auth_data: &AuthenticatorData,
    policy: BackupEligibilityPolicy,
) -> WebauthnResult<()> {
    if passkey.backup_eligible != auth_data.backup_eligible {
        let allowed_upgrade = matches!(
            policy,
            BackupEligibilityPolicy::AllowFalseToTrueBackupEligibilityUpgrade
        ) && !passkey.backup_eligible
            && auth_data.backup_eligible
            && !auth_data.backup_state;
        if !allowed_upgrade {
            return Err(WebauthnError::CredentialBackupEligibilityInconsistent);
        }
    }

    if auth_data.backup_state && !passkey.backup_eligible {
        return Err(WebauthnError::CredentialMayNotBeHardwareBound);
    }

    Ok(())
}
