use super::Result;
use ark30_codec::Value;
use ark30_core::{
    PublicKeyBundle, PublicKeyEntry, SignatureBundle, SignatureEntry,
    v2::{self, ActionBinding, Authorization, Extension, Profile, Signed, State, Trust},
};
use ark30_crypto::{KeyHandle, RustCryptoProvider, SignatureProvider, hash_parts, random_array};
use hiero_sdk::{PublicKey, TopicId, TransactionId};
use std::{collections::BTreeMap, time::SystemTime};

fn protected_keys(provider: &RustCryptoProvider) -> Result<(PublicKeyBundle, Vec<KeyHandle>)> {
    let mut entries = Vec::new();
    let mut handles = Vec::new();
    for &algorithm in Profile::Protected.algorithms() {
        let key = provider.generate(algorithm)?;
        entries.push(PublicKeyEntry {
            algorithm,
            public_key: key.public_key,
        });
        handles.push(key.handle);
    }
    Ok((PublicKeyBundle { entries }, handles))
}

fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

/// The HCS message is the SHA3-512 digest of the complete verified ARK artifact.
pub(super) fn message(
    network: &str,
    topic: TopicId,
    id: TransactionId,
    submit_key: PublicKey,
) -> Result<[u8; 64]> {
    let provider = RustCryptoProvider::new();
    let (public_keys, handles) = protected_keys(&provider)?;
    let (next_keys, _) = protected_keys(&provider)?;
    // A fresh application identity and verifier checkpoint for this example run.
    let trust = Trust {
        domain: "ark30.native-signers".into(),
        network: network.into(),
        purpose: "publish".into(),
        identity: random_array::<32>()?.to_vec(),
        policy_id: hash_parts(&[b"ark30.native-signers/Protected/v1"]),
        profile: Profile::Protected,
        policy_version: 1,
        recovery_binding: None,
    };
    let salt = random_array()?;
    let state = State {
        key_epoch: 0,
        sequence: 0,
        recovery_epoch: 0,
        commitment: v2::commitment(&public_keys, &salt, 0, &trust.policy_id)?,
    };
    let action = ark30_codec::encode(&Value::Array(vec![
        Value::Text(topic.to_string()),
        Value::Text(id.to_string()),
        Value::Bytes(submit_key.to_bytes_der()),
    ]))?;
    let issued = now_ms()?;
    let envelope = Authorization {
        domain: trust.domain.clone(),
        network: trust.network.clone(),
        purpose: trust.purpose.clone(),
        identity: trust.identity.clone(),
        policy_id: trust.policy_id,
        key_epoch: state.key_epoch,
        sequence: state.sequence,
        recovery_epoch: state.recovery_epoch,
        nonce: random_array()?,
        issued_at_ms: issued,
        expires_at_ms: issued + 120_000,
        operation: "hcs.submit".into(),
        action_binding: ActionBinding::for_action(&action),
        operation_context: action,
        current_commitment: state.commitment,
        next_commitment: v2::commitment(&next_keys, &random_array()?, 1, &trust.policy_id)?,
        algorithms: trust.profile.algorithms().to_vec(),
        extensions: BTreeMap::from([(
            v2::POLICY_EXTENSION.into(),
            Extension {
                mandatory: true,
                bytes: ark30_codec::encode(&Value::Unsigned(trust.policy_version))?,
            },
        )]),
    };
    let signing_bytes = envelope.signing_bytes()?;
    let mut entries = Vec::new();
    for key in handles {
        entries.push(SignatureEntry {
            algorithm: key.algorithm(),
            signature: provider.sign(&key, &signing_bytes)?,
        });
    }
    let signed = Signed {
        envelope: envelope.encode()?,
        public_keys,
        salt,
        signatures: SignatureBundle { entries },
    };
    v2::verify(
        &signed,
        &trust,
        &state,
        now_ms()?,
        &RustCryptoProvider::new(),
    )?;
    Ok(hash_parts(&[&signed.encode()?]))
}
