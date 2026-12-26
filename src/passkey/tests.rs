use std::assert_matches;

use aws_lc_rs::{
    digest,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::value::Value as CborValue;
use coset::{CborSerializable, CoseKeyBuilder, iana};
use serde::{Serialize, de::DeserializeOwned};
use url::Url;
use uuid::Uuid;

use super::authentication::{BackupEligibilityPolicy, finish_authentication_with_passkey};
use super::encoding::{
    FLAG_AT, FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV, assertion_signed_bytes, parse_attestation_object,
    parse_authenticator_data, validate_client_data_json, verify_es256_assertion_signature,
};
use super::*;
use crate::pkce::{RandomSource, RandomUnavailable};

fn authenticator_data_for(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut authenticator_data = Vec::with_capacity(37);
    authenticator_data
        .extend_from_slice(digest::digest(&digest::SHA256, rp_id.as_bytes()).as_ref());
    authenticator_data.push(flags);
    authenticator_data.extend_from_slice(&counter.to_be_bytes());
    authenticator_data
}

fn sign(key_pair: &EcdsaKeyPair, message: &[u8]) -> Vec<u8> {
    key_pair
        .sign_digest(&digest::digest(&digest::SHA256, message))
        .expect("sign")
        .as_ref()
        .to_vec()
}

fn es256_cose_public_key(key_pair: &EcdsaKeyPair) -> Vec<u8> {
    let public_key = key_pair.public_key().as_ref();
    CoseKeyBuilder::new_ec2_pub_key(
        iana::EllipticCurve::P_256,
        public_key[1..33].to_vec(),
        public_key[33..65].to_vec(),
    )
    .algorithm(iana::Algorithm::ES256)
    .build()
    .to_vec()
    .expect("serialize COSE key")
}

fn none_attestation_object_with_statement(auth_data: Vec<u8>, att_stmt: CborValue) -> Vec<u8> {
    let value = CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_string()),
            CborValue::Text("none".to_string()),
        ),
        (
            CborValue::Text("authData".to_string()),
            CborValue::Bytes(auth_data),
        ),
        (CborValue::Text("attStmt".to_string()), att_stmt),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&value, &mut bytes).expect("serialize attestation object");
    bytes
}

fn test_runtime() -> Webauthn {
    let origin = Url::parse("https://scryer.test").unwrap();
    WebauthnBuilder::new("scryer.test", &origin)
        .unwrap()
        .build()
        .unwrap()
}

fn test_passkey(
    key_pair: &EcdsaKeyPair,
    backup_eligible: bool,
    backup_state: bool,
    counter: u32,
    user_handle: Vec<u8>,
) -> Passkey {
    Passkey {
        version: 1,
        cred_id: b"cred".to_vec(),
        public_key_cose: es256_cose_public_key(key_pair),
        user_handle,
        counter,
        transports: None,
        user_verified: true,
        backup_eligible,
        backup_state,
    }
}

fn username_auth_state() -> PasskeyAuthentication {
    PasskeyAuthentication {
        challenge: b"authentication challenge".to_vec(),
        rp_id: "scryer.test".to_string(),
        rp_origin: "https://scryer.test".to_string(),
        allowed_credentials: vec![b"cred".to_vec()],
    }
}

fn discoverable_auth_state() -> DiscoverableAuthentication {
    DiscoverableAuthentication {
        challenge: b"authentication challenge".to_vec(),
        rp_id: "scryer.test".to_string(),
        rp_origin: "https://scryer.test".to_string(),
    }
}

fn signed_public_key_credential(
    key_pair: &EcdsaKeyPair,
    flags: u8,
    counter: u32,
    user_handle: Option<Vec<u8>>,
) -> PublicKeyCredential {
    let authenticator_data = authenticator_data_for("scryer.test", flags, counter);
    let client_data_json = br#"{"type":"webauthn.get","challenge":"YXV0aGVudGljYXRpb24gY2hhbGxlbmdl","origin":"https://scryer.test"}"#;
    let signed_bytes = assertion_signed_bytes(&authenticator_data, client_data_json);
    let signature = sign(&key_pair, &signed_bytes);

    PublicKeyCredential {
        id: "Y3JlZA".to_string(),
        raw_id: b"cred".to_vec().into(),
        response: AuthenticatorAssertionResponseRaw {
            authenticator_data: authenticator_data.into(),
            client_data_json: client_data_json.to_vec().into(),
            signature: signature.into(),
            user_handle: user_handle.map(Into::into),
        },
        extensions: serde_json::Value::Object(Default::default()),
        type_: "public-key".to_string(),
    }
}

#[test]
fn registration_options_are_browser_json_compatible() {
    let origin = Url::parse("https://scryer.test").unwrap();
    let runtime = WebauthnBuilder::new("scryer.test", &origin)
        .unwrap()
        .rp_name("Scryer")
        .build()
        .unwrap();
    let user_uuid = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();

    let (options, state) = runtime
        .start_passkey_registration(user_uuid, "admin", "Admin", None)
        .unwrap();
    let payload = serde_json::to_value(&options).unwrap();

    assert_eq!(payload["publicKey"]["rp"]["id"], "scryer.test");
    assert_eq!(payload["publicKey"]["user"]["name"], "admin");
    assert!(payload["publicKey"]["challenge"].as_str().unwrap().len() > 20);
    assert_eq!(
        payload["publicKey"]["user"]["id"],
        URL_SAFE_NO_PAD.encode(user_uuid.as_bytes())
    );
    assert_eq!(
        payload["publicKey"]["authenticatorSelection"]["residentKey"],
        "required"
    );
    assert_eq!(
        payload["publicKey"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(payload["publicKey"]["extensions"]["credProps"], true);
    assert_eq!(payload["publicKey"]["extensions"]["uvm"], true);
    assert_eq!(
        payload["publicKey"]["extensions"]["credProtect"]["credentialProtectionPolicy"],
        "userVerificationRequired"
    );
    assert_eq!(
        payload["publicKey"]["extensions"]["credProtect"]["enforceCredentialProtectionPolicy"],
        false
    );
    assert_eq!(state.user_uuid, user_uuid);
}

#[test]
fn authentication_options_are_browser_json_compatible() {
    let origin = Url::parse("https://scryer.test").unwrap();
    let runtime = WebauthnBuilder::new("scryer.test", &origin)
        .unwrap()
        .build()
        .unwrap();
    let passkey = Passkey {
        version: 1,
        cred_id: b"cred".to_vec(),
        public_key_cose: b"key".to_vec(),
        user_handle: b"user".to_vec(),
        counter: 0,
        transports: None,
        user_verified: false,
        backup_eligible: false,
        backup_state: false,
    };

    let (options, state) = runtime
        .start_passkey_authentication(&[passkey])
        .expect("start auth");
    let payload = serde_json::to_value(&options).unwrap();

    assert_eq!(payload["publicKey"]["rpId"], "scryer.test");
    assert_eq!(payload["publicKey"]["allowCredentials"][0]["id"], "Y3JlZA");
    assert_eq!(payload["publicKey"]["userVerification"], "required");
    assert_eq!(payload["publicKey"]["extensions"]["uvm"], true);
    assert!(
        payload["publicKey"]["extensions"]
            .as_object()
            .expect("extensions object")
            .get("credProtect")
            .is_none()
    );
    assert_eq!(state.allowed_credentials, vec![b"cred".to_vec()]);
}

#[test]
fn client_data_and_authenticator_header_reject_tampering() {
    let challenge = b"authentication challenge";
    let client_data_json = br#"{"type":"webauthn.get","challenge":"YXV0aGVudGljYXRpb24gY2hhbGxlbmdl","origin":"https://scryer.test"}"#;
    let authenticator_data = authenticator_data_for("scryer.test", FLAG_UP | FLAG_UV, 42);

    validate_client_data_json(
        client_data_json,
        "webauthn.get",
        challenge,
        "https://scryer.test",
    )
    .expect("valid client data");
    let header = parse_authenticator_data(&authenticator_data, Some("scryer.test")).unwrap();
    assert_eq!(header.counter, 42);
    assert!(header.user_verified);

    assert_matches!(
        validate_client_data_json(
            client_data_json,
            "webauthn.get",
            b"different challenge",
            "https://scryer.test",
        ),
        Err(WebauthnError::InvalidClientData)
    );
    assert_matches!(
        parse_authenticator_data(&authenticator_data, Some("other.test")),
        Err(WebauthnError::RpIdHashMismatch)
    );
}

#[test]
fn backup_state_requires_backup_eligible_flag() {
    let authenticator_data = authenticator_data_for("scryer.test", FLAG_UP | FLAG_BS, 0);

    assert_matches!(
        parse_authenticator_data(&authenticator_data, Some("scryer.test")),
        Err(WebauthnError::InvalidAuthenticatorData)
    );
}

#[test]
fn user_verification_is_required() {
    let authenticator_data = authenticator_data_for("scryer.test", FLAG_UP, 0);

    assert_matches!(
        parse_authenticator_data(&authenticator_data, Some("scryer.test")),
        Err(WebauthnError::UserVerificationRequired)
    );
}

#[test]
fn none_attestation_requires_empty_statement() {
    let valid = none_attestation_object_with_statement(
        b"authenticator data".to_vec(),
        CborValue::Map(vec![]),
    );
    parse_attestation_object(&valid).expect("empty none attestation statement");

    let invalid = none_attestation_object_with_statement(
        b"authenticator data".to_vec(),
        CborValue::Map(vec![(
            CborValue::Text("sig".to_string()),
            CborValue::Bytes(vec![1]),
        )]),
    );

    let parsed = parse_attestation_object(&invalid).expect("parse non-empty statement");
    assert!(!parsed.att_stmt_empty);
}

#[test]
fn registration_rejects_non_empty_none_attestation_statement() {
    let origin = Url::parse("https://scryer.test").unwrap();
    let runtime = WebauthnBuilder::new("scryer.test", &origin)
        .unwrap()
        .build()
        .unwrap();
    let user_uuid = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
    let (_, state) = runtime
        .start_passkey_registration(user_uuid, "admin", "Admin", None)
        .unwrap();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let public_key_cose = es256_cose_public_key(&key_pair);
    let credential_id = b"cred".to_vec();
    let mut auth_data = authenticator_data_for("scryer.test", FLAG_UP | FLAG_UV | FLAG_AT, 0);
    auth_data.extend_from_slice(&[0; 16]);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&public_key_cose);
    let attestation_object = none_attestation_object_with_statement(
        auth_data,
        CborValue::Map(vec![(
            CborValue::Text("sig".to_string()),
            CborValue::Bytes(vec![1]),
        )]),
    );
    let client_data_json = serde_json::json!({
        "type": "webauthn.create",
        "challenge": URL_SAFE_NO_PAD.encode(&state.challenge),
        "origin": "https://scryer.test"
    })
    .to_string();
    let credential = RegisterPublicKeyCredential {
        id: URL_SAFE_NO_PAD.encode(&credential_id),
        raw_id: credential_id.into(),
        response: AuthenticatorAttestationResponseRaw {
            attestation_object: attestation_object.into(),
            client_data_json: client_data_json.into_bytes().into(),
            transports: None,
        },
        type_: "public-key".to_string(),
        extensions: serde_json::Value::Object(Default::default()),
    };

    assert_matches!(
        runtime.finish_passkey_registration(&credential, &state),
        Err(WebauthnError::InvalidAttestationObject)
    );
}

#[test]
fn aws_lc_verifies_es256_assertion_signature_from_cose_key() {
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let public_key_cose = es256_cose_public_key(&key_pair);
    let authenticator_data = authenticator_data_for("scryer.test", FLAG_UP | FLAG_UV, 42);
    let client_data_json = br#"{"type":"webauthn.get","challenge":"YXV0aGVudGljYXRpb24gY2hhbGxlbmdl","origin":"https://scryer.test"}"#;
    let signed_bytes = assertion_signed_bytes(&authenticator_data, client_data_json);
    let signature = sign(&key_pair, &signed_bytes);

    verify_es256_assertion_signature(
        &public_key_cose,
        &authenticator_data,
        client_data_json,
        &signature,
    )
    .expect("valid signature");

    let mut tampered = client_data_json.to_vec();
    tampered.extend_from_slice(b" ");
    assert_matches!(
        verify_es256_assertion_signature(
            &public_key_cose,
            &authenticator_data,
            &tampered,
            &signature,
        ),
        Err(WebauthnError::InvalidSignature)
    );
}

#[test]
fn counter_replay_is_rejected() {
    let origin = Url::parse("https://scryer.test").unwrap();
    let runtime = WebauthnBuilder::new("scryer.test", &origin)
        .unwrap()
        .build()
        .unwrap();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let public_key_cose = es256_cose_public_key(&key_pair);
    let passkey = Passkey {
        version: 1,
        cred_id: b"cred".to_vec(),
        public_key_cose,
        user_handle: Uuid::nil().as_bytes().to_vec(),
        counter: 7,
        transports: None,
        user_verified: true,
        backup_eligible: false,
        backup_state: false,
    };
    let challenge = b"authentication challenge".to_vec();
    let client_data_json = br#"{"type":"webauthn.get","challenge":"YXV0aGVudGljYXRpb24gY2hhbGxlbmdl","origin":"https://scryer.test"}"#;
    let authenticator_data = authenticator_data_for("scryer.test", FLAG_UP | FLAG_UV, 0);
    let signed_bytes = assertion_signed_bytes(&authenticator_data, client_data_json);
    let signature = sign(&key_pair, &signed_bytes);
    let credential = PublicKeyCredential {
        id: "Y3JlZA".to_string(),
        raw_id: b"cred".to_vec().into(),
        response: AuthenticatorAssertionResponseRaw {
            authenticator_data: authenticator_data.into(),
            client_data_json: client_data_json.to_vec().into(),
            signature: signature.into(),
            user_handle: Some(Uuid::nil().as_bytes().to_vec().into()),
        },
        extensions: serde_json::Value::Object(Default::default()),
        type_: "public-key".to_string(),
    };

    assert_matches!(
        finish_authentication_with_passkey(
            &credential,
            &passkey,
            &challenge,
            &runtime,
            BackupEligibilityPolicy::AllowFalseToTrueBackupEligibilityUpgrade,
        ),
        Err(WebauthnError::CounterReplay)
    );
}

#[test]
fn username_auth_allows_backup_eligible_upgrade_without_backup_state() {
    let runtime = test_runtime();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let user_handle = Uuid::nil().as_bytes().to_vec();
    let passkey = test_passkey(&key_pair, false, false, 0, user_handle.clone());
    let credential =
        signed_public_key_credential(&key_pair, FLAG_UP | FLAG_UV | FLAG_BE, 1, Some(user_handle));

    let result = runtime
        .finish_passkey_authentication(&credential, &username_auth_state(), &passkey)
        .expect("backup eligibility upgrade");

    assert!(result.backup_eligible);
    assert!(!result.backup_state);
    let mut updated = passkey.clone();
    assert_eq!(updated.update_credential(&result), Some(true));
    assert!(updated.backup_eligible);
    assert!(!updated.backup_state);
}

#[test]
fn username_auth_rejects_backup_eligible_downgrade() {
    let runtime = test_runtime();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let user_handle = Uuid::nil().as_bytes().to_vec();
    let passkey = test_passkey(&key_pair, true, false, 0, user_handle.clone());
    let credential =
        signed_public_key_credential(&key_pair, FLAG_UP | FLAG_UV, 1, Some(user_handle));

    assert_matches!(
        runtime.finish_passkey_authentication(&credential, &username_auth_state(), &passkey),
        Err(WebauthnError::CredentialBackupEligibilityInconsistent)
    );
}

#[test]
fn username_auth_rejects_backup_eligible_upgrade_with_backup_state() {
    let runtime = test_runtime();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let user_handle = Uuid::nil().as_bytes().to_vec();
    let passkey = test_passkey(&key_pair, false, false, 0, user_handle.clone());
    let credential = signed_public_key_credential(
        &key_pair,
        FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS,
        1,
        Some(user_handle),
    );

    assert_matches!(
        runtime.finish_passkey_authentication(&credential, &username_auth_state(), &passkey),
        Err(WebauthnError::CredentialBackupEligibilityInconsistent)
    );
}

#[test]
fn discoverable_auth_rejects_backup_eligible_changes() {
    let runtime = test_runtime();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let passkey = test_passkey(&key_pair, false, false, 0, Uuid::nil().as_bytes().to_vec());
    let credential = signed_public_key_credential(&key_pair, FLAG_UP | FLAG_UV | FLAG_BE, 1, None);
    let discoverable = DiscoverableKey::from(passkey);

    assert_matches!(
        runtime.finish_discoverable_authentication(
            &credential,
            discoverable_auth_state(),
            &[discoverable],
        ),
        Err(WebauthnError::CredentialBackupEligibilityInconsistent)
    );
}

#[test]
fn stored_backup_eligible_allows_backup_state_change() {
    let runtime = test_runtime();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let user_handle = Uuid::nil().as_bytes().to_vec();
    let passkey = test_passkey(&key_pair, true, false, 0, user_handle.clone());
    let credential = signed_public_key_credential(
        &key_pair,
        FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS,
        1,
        Some(user_handle),
    );

    let result = runtime
        .finish_passkey_authentication(&credential, &username_auth_state(), &passkey)
        .expect("backup state change");

    assert!(result.backup_eligible);
    assert!(result.backup_state);
    let mut updated = passkey.clone();
    assert_eq!(updated.update_credential(&result), Some(true));
    assert!(updated.backup_state);
}

#[test]
fn username_auth_rejects_mismatched_user_handle_when_present() {
    let runtime = test_runtime();
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("generate key");
    let passkey = test_passkey(&key_pair, false, false, 0, Uuid::nil().as_bytes().to_vec());
    let credential = signed_public_key_credential(
        &key_pair,
        FLAG_UP | FLAG_UV,
        1,
        Some(Uuid::max().as_bytes().to_vec()),
    );

    assert_matches!(
        runtime.finish_passkey_authentication(&credential, &username_auth_state(), &passkey),
        Err(WebauthnError::InvalidCredential)
    );
}

#[test]
fn legacy_es256_passkey_json_deserializes() {
    let legacy_x = vec![0; 32];
    let legacy_y = vec![1; 32];
    let legacy = serde_json::json!({
        "cred": {
            "cred_id": "Y3JlZA",
            "cred": {
                "type_": "ES256",
                "key": {
                    "EC_EC2": {
                        "curve": "SECP256R1",
                        "x": legacy_x,
                        "y": legacy_y
                    }
                }
            },
            "counter": 3,
            "user_verified": true,
            "backup_eligible": false,
            "backup_state": false
        }
    });

    let passkey: Passkey = serde_json::from_value(legacy).expect("legacy passkey");

    assert_eq!(passkey.cred_id, b"cred");
    assert_eq!(passkey.counter, 3);
    assert!(passkey.user_verified);
}

/// The bytes one draw returns.
struct FixedRandom(Vec<u8>);

impl RandomSource for FixedRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
        buffer.copy_from_slice(&self.0);
        Ok(())
    }
}

struct NoRandom;

impl RandomSource for NoRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), RandomUnavailable> {
        Err(RandomUnavailable)
    }
}

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../tests/fixtures/passkey/", $name, ".json"))
    };
}

fn read<T: DeserializeOwned>(stored: &str) -> T {
    serde_json::from_str(stored).unwrap()
}

fn write(value: &impl Serialize) -> String {
    serde_json::to_string(value).unwrap()
}

fn named_runtime() -> Webauthn {
    let origin = Url::parse("https://scryer.test").unwrap();
    WebauthnBuilder::new("scryer.test", &origin)
        .unwrap()
        .rp_name("Scryer")
        .build()
        .unwrap()
}

#[test]
fn stored_registration_state_keeps_its_form() {
    let stored = fixture!("registration_state");
    assert_eq!(write(&read::<PasskeyRegistration>(stored)), stored);
}

#[test]
fn stored_authentication_state_keeps_its_form() {
    let stored = fixture!("authentication_state");
    assert_eq!(write(&read::<PasskeyAuthentication>(stored)), stored);
}

#[test]
fn stored_discoverable_state_keeps_its_form() {
    let stored = fixture!("discoverable_state");
    assert_eq!(write(&read::<DiscoverableAuthentication>(stored)), stored);
}

#[test]
fn stored_passkeys_keep_their_form() {
    for stored in [
        fixture!("passkey"),
        fixture!("passkey_after_authentication"),
        fixture!("legacy_passkey_converted"),
    ] {
        assert_eq!(write(&read::<Passkey>(stored)), stored);
    }
}

#[test]
fn authentication_results_keep_their_form() {
    for stored in [
        fixture!("authentication_result"),
        fixture!("discoverable_result"),
    ] {
        assert_eq!(write(&read::<AuthenticationResult>(stored)), stored);
    }
}

#[test]
fn a_legacy_passkey_is_rewritten_in_the_current_form() {
    assert_eq!(
        write(&read::<Passkey>(fixture!("legacy_passkey"))),
        fixture!("legacy_passkey_converted")
    );
}

#[test]
fn a_stored_registration_finishes_with_the_same_passkey() {
    let state: PasskeyRegistration = read(fixture!("registration_state"));
    let (options, started) = named_runtime()
        .start_passkey_registration_with(
            &FixedRandom(state.challenge.clone()),
            state.user_uuid,
            "jen",
            "Jen",
            Some(vec![b"older credential".to_vec()]),
        )
        .unwrap();
    assert_eq!(write(&options), fixture!("registration_options"));
    assert_eq!(write(&started), fixture!("registration_state"));

    let passkey = named_runtime()
        .finish_passkey_registration(&read(fixture!("registration_response")), &state)
        .unwrap();
    assert_eq!(write(&passkey), fixture!("passkey"));
}

#[test]
fn a_stored_authentication_finishes_with_the_same_result() {
    let state: PasskeyAuthentication = read(fixture!("authentication_state"));
    let mut passkey: Passkey = read(fixture!("passkey"));
    let (options, started) = named_runtime()
        .start_passkey_authentication_with(
            &FixedRandom(state.challenge.clone()),
            std::slice::from_ref(&passkey),
        )
        .unwrap();
    assert_eq!(write(&options), fixture!("authentication_options"));
    assert_eq!(write(&started), fixture!("authentication_state"));

    let result = named_runtime()
        .finish_passkey_authentication(&read(fixture!("authentication_response")), &state, &passkey)
        .unwrap();
    assert_eq!(write(&result), fixture!("authentication_result"));
    assert_eq!(passkey.update_credential(&result), Some(true));
    assert_eq!(write(&passkey), fixture!("passkey_after_authentication"));
}

#[test]
fn a_stored_discoverable_authentication_finishes_with_the_same_result() {
    let state: DiscoverableAuthentication = read(fixture!("discoverable_state"));
    let passkey: Passkey = read(fixture!("passkey_after_authentication"));
    let (options, started) = named_runtime()
        .start_discoverable_authentication_with(&FixedRandom(state.challenge.clone()))
        .unwrap();
    assert_eq!(write(&options), fixture!("discoverable_options"));
    assert_eq!(write(&started), fixture!("discoverable_state"));

    let response: PublicKeyCredential = read(fixture!("discoverable_response"));
    let (user_uuid, credential_id) = named_runtime()
        .identify_discoverable_authentication(&response)
        .unwrap();
    assert_eq!(user_uuid.as_bytes().as_slice(), passkey.user_handle);
    assert_eq!(credential_id, passkey.cred_id().as_slice());
    let result = named_runtime()
        .finish_discoverable_authentication(&response, state, &[DiscoverableKey::from(&passkey)])
        .unwrap();
    assert_eq!(write(&result), fixture!("discoverable_result"));
}

#[test]
fn no_random_bytes_means_no_ceremony() {
    let runtime = named_runtime();
    let passkey: Passkey = read(fixture!("passkey"));
    assert_matches!(
        runtime.start_passkey_registration_with(&NoRandom, Uuid::nil(), "jen", "Jen", None),
        Err(WebauthnError::Random)
    );
    assert_matches!(
        runtime.start_passkey_authentication_with(&NoRandom, &[passkey]),
        Err(WebauthnError::Random)
    );
    assert_matches!(
        runtime.start_discoverable_authentication_with(&NoRandom),
        Err(WebauthnError::Random)
    );
}

#[test]
fn a_relying_party_is_refused_for_its_cause() {
    for (rp_id, origin, problem) in [
        (" ", "https://scryer.test", RelyingPartyProblem::RpIdMissing),
        (
            "scryer.test",
            "data:text/plain,x",
            RelyingPartyProblem::OriginHostMissing,
        ),
        (
            "scryer.test",
            "http://scryer.test",
            RelyingPartyProblem::OriginNotHttps,
        ),
        (
            "scryer.test",
            "https://other.test",
            RelyingPartyProblem::OriginHostMismatch,
        ),
    ] {
        assert_eq!(
            WebauthnBuilder::new(rp_id, &Url::parse(origin).unwrap()).unwrap_err(),
            WebauthnError::InvalidRelyingParty(problem)
        );
    }
}

#[test]
fn attestation_formats_other_than_none_are_named() {
    let state: PasskeyRegistration = read(fixture!("registration_state"));
    for (name, format) in [
        ("packed", AttestationFormat::Packed),
        ("tpm", AttestationFormat::Tpm),
        ("android-key", AttestationFormat::AndroidKey),
        ("android-safetynet", AttestationFormat::AndroidSafetyNet),
        ("fido-u2f", AttestationFormat::FidoU2f),
        ("apple", AttestationFormat::Apple),
        ("something-new", AttestationFormat::Other),
    ] {
        let mut credential: RegisterPublicKeyCredential = read(fixture!("registration_response"));
        let value = CborValue::Map(vec![
            (CborValue::Text("fmt".into()), CborValue::Text(name.into())),
            (CborValue::Text("authData".into()), CborValue::Bytes(vec![])),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        ]);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&value, &mut bytes).unwrap();
        credential.response.attestation_object = bytes.into();
        assert_eq!(
            named_runtime()
                .finish_passkey_registration(&credential, &state)
                .unwrap_err(),
            WebauthnError::UnsupportedAttestationFormat(format)
        );
    }
}

#[test]
fn an_unreadable_stored_passkey_says_why_and_quotes_nothing() {
    use super::{StoredPasskeyError, StoredPasskeyFault, StoredPasskeyField};
    for (stored, fault) in [
        (r#"{"other":1}"#, StoredPasskeyFault::MissingCredential),
        (
            r#"{"cred":{"cred":{"type_":"synthetic-secret"}}}"#,
            StoredPasskeyFault::UnsupportedAlgorithm,
        ),
        (
            r#"{"cred":{"cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"synthetic secret!"}}}}}"#,
            StoredPasskeyFault::InvalidField(StoredPasskeyField::X),
        ),
        (
            r#"{"cred":{"cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":[1]}}}}}"#,
            StoredPasskeyFault::MissingField(StoredPasskeyField::Y),
        ),
    ] {
        let error = Passkey::from_stored_json(stored.as_bytes()).unwrap_err();
        assert_eq!(error, StoredPasskeyError::Unreadable(fault), "{stored}");
        assert!(!error.to_string().contains("synthetic"), "{stored}");
    }
    let error = Passkey::from_stored_json(br#"{"cred": synthetic-secret"#).unwrap_err();
    assert_eq!(
        error,
        StoredPasskeyError::Malformed {
            line: 1,
            column: 10
        }
    );
    assert!(!error.to_string().contains("synthetic-secret"));
}

#[test]
fn a_stored_passkey_past_its_bounds_is_refused_before_it_is_parsed() {
    use super::{MAX_STORED_PASSKEY_DEPTH, MAX_STORED_PASSKEY_LEN, StoredPasskeyError};
    let long = format!(r#"{{"other":"{}"}}"#, "x".repeat(MAX_STORED_PASSKEY_LEN));
    assert_eq!(
        Passkey::from_stored_json(long.as_bytes()).unwrap_err(),
        StoredPasskeyError::OutOfBounds
    );
    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_STORED_PASSKEY_DEPTH + 1),
        "]".repeat(MAX_STORED_PASSKEY_DEPTH + 1)
    );
    assert_eq!(
        Passkey::from_stored_json(deep.as_bytes()).unwrap_err(),
        StoredPasskeyError::OutOfBounds
    );
}

#[test]
fn a_stored_passkey_reads_the_same_bounded_as_through_serde() {
    let stored = serde_json::to_vec(&serde_json::json!({
        "cred": {
            "cred_id": "Y3JlZA",
            "cred": {
                "type_": "ES256",
                "key": {"EC_EC2": {"curve": "SECP256R1", "x": vec![0; 32], "y": vec![1; 32]}}
            },
            "counter": 3,
            "user_verified": true
        }
    }))
    .unwrap();
    let bounded = Passkey::from_stored_json(&stored).unwrap();
    let through_serde: Passkey = serde_json::from_slice(&stored).unwrap();
    assert_eq!(
        serde_json::to_string(&bounded).unwrap(),
        serde_json::to_string(&through_serde).unwrap()
    );
    let current = serde_json::to_vec(&bounded).unwrap();
    assert_eq!(
        serde_json::to_vec(&Passkey::from_stored_json(&current).unwrap()).unwrap(),
        current
    );
}

#[test]
fn client_data_past_its_bounds_is_refused() {
    use super::{MAX_CLIENT_DATA_JSON_DEPTH, MAX_CLIENT_DATA_JSON_LEN};
    let challenge = b"synthetic-challenge";
    let client_data = |extra: &str| {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://example.test","extra":{extra}}}"#,
            URL_SAFE_NO_PAD.encode(challenge)
        )
    };
    let check = |json: &str| {
        validate_client_data_json(
            json.as_bytes(),
            "webauthn.get",
            challenge,
            "https://example.test",
        )
    };
    let nested = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    // The outer object is one level.
    check(&client_data(&nested(MAX_CLIENT_DATA_JSON_DEPTH - 1))).unwrap();
    assert_eq!(
        check(&client_data(&nested(MAX_CLIENT_DATA_JSON_DEPTH))).unwrap_err(),
        WebauthnError::InvalidClientData
    );
    let long = format!(r#""{}""#, "x".repeat(MAX_CLIENT_DATA_JSON_LEN));
    assert_eq!(
        check(&client_data(&long)).unwrap_err(),
        WebauthnError::InvalidClientData
    );
}

#[test]
fn client_data_that_is_not_utf8_is_refused_even_in_a_member_nothing_reads() {
    let challenge = b"synthetic-challenge";
    let mut json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://example.test","extra":""#,
        URL_SAFE_NO_PAD.encode(challenge)
    )
    .into_bytes();
    let check = |json: &[u8]| {
        validate_client_data_json(json, "webauthn.get", challenge, "https://example.test")
    };
    let mut valid = json.clone();
    valid.extend_from_slice(b"\"}");
    check(&valid).unwrap();
    json.extend_from_slice(b"\xff\"}");
    assert_eq!(check(&json).unwrap_err(), WebauthnError::InvalidClientData);
}
