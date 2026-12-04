use crate::{
    Checkpoint, Error, WalletBinding,
    model::{KeySet, Pending, Record},
};
use ark30_chain::{AuthorizationArtifact, ConsensusTime, SubmissionPlan};
use ark30_core::{
    AuthorizationEnvelope, IdentityState, Profile, PublicKeyBundle, SignedAuthorization,
    VerificationContext, verify_authorization,
};
use ark30_crypto::{AlgorithmId, SecretKeyMaterial, SoftwareCustody};
use ark30_keystore::{SecretBytes, SecretReader, SecretWriter};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"HOL-ARK-30/WALLET/v2";
const LEGACY_MAGIC: &[u8] = b"HOL-ARK-30/WALLET/v1";
pub(crate) const MAX_CHECKPOINTS: usize = 16;
fn write_checkpoint(writer: &mut SecretWriter, checkpoint: &Checkpoint) -> Result<(), Error> {
    writer.fixed(&checkpoint.authorization_id)?;
    writer.fixed(&checkpoint.signed_hash)?;
    writer.fixed(&checkpoint.artifact_hash)?;
    writer.blob(checkpoint.artifact_locator.as_bytes())?;
    writer.blob(checkpoint.transaction_id.as_bytes())?;
    writer.u64(checkpoint.topic_sequence)?;
    writer.i64(checkpoint.consensus_time.seconds)?;
    writer.u64(checkpoint.consensus_time.nanos.into())?;
    Ok(())
}
fn read_checkpoint(reader: &mut SecretReader<'_>) -> Result<Checkpoint, Error> {
    let checkpoint = Checkpoint {
        authorization_id: fixed(reader)?,
        signed_hash: fixed(reader)?,
        artifact_hash: fixed(reader)?,
        artifact_locator: text(reader, 512)?,
        transaction_id: text(reader, 256)?,
        topic_sequence: reader.u64()?,
        consensus_time: ConsensusTime {
            seconds: reader.i64()?,
            nanos: u32::try_from(reader.u64()?).map_err(|_| Error::InvalidSnapshot)?,
        },
    };
    if checkpoint.topic_sequence == 0 || checkpoint.consensus_time.nanos >= 1_000_000_000 {
        return Err(Error::InvalidSnapshot);
    }
    Ok(checkpoint)
}
fn fixed<const N: usize>(reader: &mut SecretReader<'_>) -> Result<[u8; N], Error> {
    reader
        .fixed(N)?
        .try_into()
        .map_err(|_| Error::InvalidSnapshot)
}
fn text(reader: &mut SecretReader<'_>, limit: usize) -> Result<String, Error> {
    let bytes = reader.blob(limit)?;
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidSnapshot)?;
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(Error::InvalidSnapshot);
    }
    Ok(text.into())
}
fn write_keyset(
    writer: &mut SecretWriter,
    keys: &KeySet,
    provider: &dyn SoftwareCustody,
) -> Result<(), Error> {
    writer.blob(&keys.bundle.encode()?)?;
    writer.fixed(keys.salt.as_ref())?;
    writer.u64(keys.handles.len() as u64)?;
    for handle in &keys.handles {
        writer.u64(handle.algorithm().wire_id().into())?;
        provider
            .export_key(handle)?
            .with_bytes(|bytes| writer.blob(bytes))?;
    }
    Ok(())
}
fn read_keyset(
    reader: &mut SecretReader<'_>,
    binding: &WalletBinding,
    provider: &dyn SoftwareCustody,
) -> Result<KeySet, Error> {
    let bundle = PublicKeyBundle::decode(reader.blob(8192)?)?;
    let salt = Zeroizing::new(fixed(reader)?);
    let required = binding.policy.manifest().profile.algorithms();
    let count = reader.u64()?;
    if count != required.len() as u64 || bundle.entries.len() != required.len() {
        return Err(Error::InvalidSnapshot);
    }
    let mut handles = vec![];
    for (entry, algorithm) in bundle.entries.iter().zip(required) {
        if entry.algorithm != *algorithm || AlgorithmId::from_wire(reader.u64()?)? != *algorithm {
            return Err(Error::InvalidSnapshot);
        }
        let material =
            SecretKeyMaterial::new(*algorithm, Zeroizing::new(reader.blob(128)?.to_vec()))?;
        let key = provider.import_key(material)?;
        if key.public_key != entry.public_key {
            return Err(Error::InvalidSnapshot);
        }
        handles.push(key.handle);
    }
    Ok(KeySet {
        bundle,
        handles,
        salt,
    })
}
pub(crate) fn encode(
    record: &Record,
    binding: &WalletBinding,
    provider: &dyn SoftwareCustody,
) -> Result<SecretBytes, Error> {
    let mut writer = SecretWriter::new();
    writer.fixed(MAGIC)?;
    writer.blob(&binding.policy.encode()?)?;
    writer.blob(binding.chain_scope.network().as_bytes())?;
    writer.blob(binding.chain_scope.topic().as_bytes())?;
    writer.u64(u64::from(record.active))?;
    if let Some(registration) = &record.registration {
        writer.u64(1)?;
        write_checkpoint(&mut writer, registration)?;
    } else {
        writer.u64(0)?;
    }
    writer.u64(record.state.current_epoch)?;
    writer.u64(record.state.next_sequence)?;
    writer.u64(record.state.recovery_epoch)?;
    writer.fixed(&record.state.current_commitment)?;
    write_keyset(&mut writer, &record.current, provider)?;
    if let Some(staged) = &record.staged {
        writer.u64(1)?;
        write_keyset(&mut writer, staged, provider)?;
    } else {
        writer.u64(0)?;
    }
    match &record.pending {
        None => writer.u64(0)?,
        Some(Pending::Prepared { id, envelope }) => {
            writer.u64(1)?;
            writer.fixed(id)?;
            writer.blob(envelope)?;
        }
        Some(Pending::Signed { id, signed }) => {
            writer.u64(2)?;
            writer.fixed(id)?;
            writer.blob(signed)?;
        }
        Some(Pending::Submitted {
            id,
            signed,
            plan,
            artifact,
        }) => {
            writer.u64(3)?;
            writer.fixed(id)?;
            writer.blob(signed)?;
            writer.blob(plan.transaction_id().as_bytes())?;
            writer.fixed(artifact.hash())?;
            writer.blob(artifact.locator().as_bytes())?;
        }
    }
    if record.checkpoints.len() > MAX_CHECKPOINTS {
        return Err(Error::Limit);
    }
    writer.u64(record.checkpoints.len() as u64)?;
    for checkpoint in &record.checkpoints {
        write_checkpoint(&mut writer, checkpoint)?;
    }
    if let Some(journal) = &record.execution {
        writer.u64(1)?;
        writer.blob(&journal.encode()?)?;
    } else {
        writer.u64(0)?;
    }
    writer.u64(record.execution_history.len() as u64)?;
    for summary in &record.execution_history {
        writer.blob(&crate::execution::encode_summary(summary)?)?;
    }
    Ok(writer.finish())
}
pub(crate) fn decode(
    plaintext: &SecretBytes,
    binding: &WalletBinding,
    provider: &dyn SoftwareCustody,
) -> Result<Record, Error> {
    plaintext.with_bytes(|bytes| {
        let mut reader = SecretReader::new(bytes)?;
        let magic = reader.fixed(MAGIC.len())?;
        let legacy = magic == LEGACY_MAGIC;
        if (!legacy && magic != MAGIC)
            || reader.blob(4096)? != binding.policy.encode()?
            || text(&mut reader, 128)? != binding.chain_scope.network()
            || text(&mut reader, 128)? != binding.chain_scope.topic()
        {
            return Err(Error::InvalidSnapshot);
        }
        let active = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidSnapshot),
        };
        let registration = match reader.u64()? {
            0 => None,
            1 => Some(read_checkpoint(&mut reader)?),
            _ => return Err(Error::InvalidSnapshot),
        };
        let state = IdentityState {
            identity_id: binding.metadata.identity.clone(),
            policy_id: binding.metadata.policy_id,
            current_epoch: reader.u64()?,
            next_sequence: reader.u64()?,
            recovery_epoch: reader.u64()?,
            current_commitment: fixed(&mut reader)?,
        };
        let current = read_keyset(&mut reader, binding, provider)?;
        let staged = match reader.u64()? {
            0 => None,
            1 => Some(read_keyset(&mut reader, binding, provider)?),
            _ => return Err(Error::InvalidSnapshot),
        };
        let phase = reader.u64()?;
        let pending = if phase == 0 {
            None
        } else {
            let id = fixed(&mut reader)?;
            let data = reader.blob(100 * 1024)?.to_vec();
            Some(match phase {
                1 => Pending::Prepared { id, envelope: data },
                2 => Pending::Signed { id, signed: data },
                3 => {
                    let plan =
                        SubmissionPlan::new(binding.chain_scope.clone(), &text(&mut reader, 256)?)?;
                    let hash: [u8; 64] = fixed(&mut reader)?;
                    let locator = text(&mut reader, 512)?;
                    let signed = SignedAuthorization::decode(&data)?;
                    let env = AuthorizationEnvelope::decode(&signed.envelope_bytes)?;
                    let verified = verify_authorization(
                        provider,
                        &binding.policy,
                        &state,
                        &signed,
                        VerificationContext::new(env.issued_at, &env.purpose),
                    )?;
                    let artifact =
                        AuthorizationArtifact::new(binding.policy.clone(), signed, &verified)?
                            .reference(&verified, &locator)?;
                    if artifact.hash() != &hash {
                        return Err(Error::InvalidSnapshot);
                    }
                    Pending::Submitted {
                        id,
                        signed: data,
                        plan,
                        artifact: Box::new(artifact),
                    }
                }
                _ => return Err(Error::InvalidSnapshot),
            })
        };
        let count = reader.u64()?;
        if count > MAX_CHECKPOINTS as u64 {
            return Err(Error::Limit);
        }
        let mut checkpoints: Vec<Checkpoint> = vec![];
        for _ in 0..count {
            let checkpoint = read_checkpoint(&mut reader)?;
            if checkpoints
                .iter()
                .any(|c| c.authorization_id == checkpoint.authorization_id)
                || checkpoints
                    .last()
                    .is_some_and(|c| c.topic_sequence >= checkpoint.topic_sequence)
            {
                return Err(Error::InvalidSnapshot);
            }
            checkpoints.push(checkpoint);
        }
        let execution = if legacy {
            None
        } else {
            match reader.u64()? {
                0 => None,
                1 => Some(crate::execution::Journal::decode(
                    reader.blob(100 * 1024)?,
                    binding,
                )?),
                _ => return Err(Error::InvalidSnapshot),
            }
        };
        let mut execution_history = vec![];
        if !legacy {
            let count = reader.u64()?;
            if count > MAX_CHECKPOINTS as u64 {
                return Err(Error::Limit);
            }
            for _ in 0..count {
                execution_history.push(crate::execution::decode_summary(reader.blob(2048)?)?);
            }
        }
        reader.finish()?;
        let record = Record {
            state,
            active,
            registration,
            current,
            staged,
            pending,
            checkpoints,
            execution,
            execution_history,
        };
        validate(&record, binding, provider)?;
        Ok(record)
    })
}
pub(crate) fn validate(
    record: &Record,
    binding: &WalletBinding,
    provider: &dyn SoftwareCustody,
) -> Result<(), Error> {
    if record.execution_history.len() > MAX_CHECKPOINTS {
        return Err(Error::Limit);
    }
    for (index, summary) in record.execution_history.iter().enumerate() {
        crate::execution::validate_summary(summary)?;
        if record.execution_history[..index]
            .iter()
            .any(|old| old.receipt.authorization_id() == summary.receipt.authorization_id())
            || (index > 0
                && record.execution_history[index - 1].result_topic_sequence
                    >= summary.result_topic_sequence)
            || summary.receipt.authorization_topic_sequence()
                > record
                    .checkpoints
                    .last()
                    .map_or(0, |checkpoint| checkpoint.topic_sequence)
        {
            return Err(Error::InvalidSnapshot);
        }
    }
    if let Some(journal) = &record.execution {
        if record.pending.is_some()
            || record.staged.is_some()
            || record.execution_history.iter().any(|summary| {
                summary.receipt.authorization_id() == &journal.checkpoint.authorization_id
            })
        {
            return Err(Error::InvalidSnapshot);
        }
        journal.validate(binding, &record.state, &record.checkpoints, provider)?;
    }
    let root = binding.policy.manifest().profile == Profile::Root;
    if record.checkpoints.len() as u64 > record.state.current_epoch
        || (root && (!record.active || record.registration.is_some()))
        || (!root && record.active != record.registration.is_some())
        || (!record.active
            && (record.state.current_epoch != 0
                || record.state.next_sequence != 0
                || record.state.recovery_epoch != 0
                || !record.checkpoints.is_empty()))
        || record.registration.as_ref().is_some_and(|registration| {
            record
                .checkpoints
                .first()
                .is_some_and(|c| c.topic_sequence <= registration.topic_sequence)
        })
    {
        return Err(Error::InvalidSnapshot);
    }
    if record
        .current
        .commitment(record.state.current_epoch, &binding.policy)?
        != record.state.current_commitment
        || record.staged.is_some() != record.pending.is_some()
        || (!record.active && record.pending.is_some())
    {
        return Err(Error::InvalidSnapshot);
    }
    if let Some(pending) = &record.pending {
        let env = pending.envelope()?;
        let state = &record.state;
        let staged = record.staged.as_ref().ok_or(Error::InvalidSnapshot)?;
        let manifest = binding.policy.manifest();
        if pending.id() != &env.authorization_id()?
            || env.domain != manifest.domain
            || env.network_id != manifest.network_id
            || env.identity_id != state.identity_id
            || env.policy_id != state.policy_id
            || env.key_epoch != state.current_epoch
            || env.sequence_number != state.next_sequence
            || env.recovery_epoch != state.recovery_epoch
            || env.current_key_commitment != state.current_commitment
            || !manifest.allowed_purposes.contains(&env.purpose)
            || env.mandatory_algorithms != manifest.profile.algorithms()
            || state.next_sequence == u64::MAX
            || i128::from(env.expires_at) - i128::from(env.issued_at)
                > i128::from(manifest.max_lifetime_secs)
            || staged.commitment(
                state.current_epoch.checked_add(1).ok_or(Error::Limit)?,
                &binding.policy,
            )? != env.next_key_commitment
            || env.next_key_commitment == state.current_commitment
            || record
                .checkpoints
                .iter()
                .any(|c| c.authorization_id == *pending.id())
        {
            return Err(Error::InvalidSnapshot);
        }
        if !matches!(pending, Pending::Prepared { .. }) {
            let signed = pending.signed()?;
            if signed.public_keys != record.current.bundle
                || signed.commitment_salt != *record.current.salt
            {
                return Err(Error::InvalidSnapshot);
            }
            verify_authorization(
                provider,
                &binding.policy,
                state,
                &signed,
                VerificationContext::new(env.issued_at, &env.purpose),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::KeySet;
    use ark30_crypto::RustCryptoProvider;
    fn fixture() -> (WalletBinding, Record, RustCryptoProvider) {
        let policy = ark30_core::ArkPolicy::new(ark30_core::PolicyManifest {
            profile: Profile::Root,
            domain: "ark.unit".into(),
            network_id: "local".into(),
            identity_id: "ark:snapshot-test".into(),
            allowed_purposes: vec!["audit".into()],
            root_authority: [0; 64],
            max_lifetime_secs: 600,
        })
        .unwrap();
        let binding = WalletBinding {
            metadata: ark30_keystore::VaultMetadata {
                wallet_id: [1; 16],
                identity: policy.manifest().identity_id.clone(),
                policy_id: *policy.policy_id(),
                network: "local".into(),
            },
            policy,
            chain_scope: ark30_chain::ChainScope::new("local", "snapshot-topic").unwrap(),
        };
        let provider = RustCryptoProvider::new();
        let current = KeySet::generate(&provider, Profile::Root).unwrap();
        let state = IdentityState {
            identity_id: binding.metadata.identity.clone(),
            policy_id: binding.metadata.policy_id,
            current_epoch: 0,
            next_sequence: 0,
            recovery_epoch: 0,
            current_commitment: current.commitment(0, &binding.policy).unwrap(),
        };
        (
            binding,
            Record {
                state,
                active: true,
                registration: None,
                current,
                staged: None,
                pending: None,
                checkpoints: vec![],
                execution: None,
                execution_history: vec![],
            },
            provider,
        )
    }
    #[test]
    fn legacy_v1_import_preserves_keys_state_and_upgrades_without_ignoring_trailing_bytes() {
        let (binding, record, provider) = fixture();
        let current = encode(&record, &binding, &provider).unwrap();
        current.with_bytes(|bytes| {
            assert_eq!(&bytes[bytes.len() - 16..], &[0; 16]);
            let mut legacy = Zeroizing::new(bytes[..bytes.len() - 16].to_vec());
            legacy[..MAGIC.len()].copy_from_slice(LEGACY_MAGIC);
            let legacy = SecretBytes::new(legacy).unwrap();
            let imported_provider = RustCryptoProvider::new();
            let imported = decode(&legacy, &binding, &imported_provider).unwrap();
            assert_eq!(imported.state, record.state);
            assert!(imported.current.bundle == record.current.bundle);
            assert!(imported.execution.is_none());
            assert!(imported.execution_history.is_empty());
            let upgraded = encode(&imported, &binding, &imported_provider).unwrap();
            upgraded.with_bytes(|upgraded| assert_eq!(upgraded, bytes));
            let mut trailing = Zeroizing::new(bytes.to_vec());
            trailing[..MAGIC.len()].copy_from_slice(LEGACY_MAGIC);
            let trailing = SecretBytes::new(trailing).unwrap();
            assert!(decode(&trailing, &binding, &RustCryptoProvider::new()).is_err());
        });
    }
    #[test]
    fn authenticated_snapshot_cannot_hide_inconsistent_keys_or_trust_flags() {
        let (binding, mut record, provider) = fixture();
        let good = encode(&record, &binding, &provider).unwrap();
        assert!(decode(&good, &binding, &RustCryptoProvider::new()).is_ok());
        record.active = false;
        assert!(matches!(
            validate(&record, &binding, &provider),
            Err(Error::InvalidSnapshot)
        ));
        record.active = true;
        record.current.salt[0] ^= 1;
        let bad = encode(&record, &binding, &provider).unwrap();
        assert!(decode(&bad, &binding, &RustCryptoProvider::new()).is_err());
        record.current.salt[0] ^= 1;
        record.staged = Some(KeySet::generate(&provider, Profile::Root).unwrap());
        assert!(matches!(
            validate(&record, &binding, &provider),
            Err(Error::InvalidSnapshot)
        ));
    }
    #[test]
    fn prepared_journal_id_commitment_and_exact_state_bindings_reject_corruption() {
        let (binding, mut record, provider) = fixture();
        let staged = KeySet::generate(&provider, Profile::Root).unwrap();
        let mut env = AuthorizationEnvelope {
            protocol_version: 1,
            domain: binding.policy.manifest().domain.clone(),
            network_id: "local".into(),
            purpose: "audit".into(),
            identity_id: record.state.identity_id.clone(),
            policy_id: record.state.policy_id,
            key_epoch: 0,
            sequence_number: 0,
            nonce: [3; 32],
            issued_at: 10_000,
            expires_at: 10_600,
            operation: vec![0xa0],
            operation_context: vec![],
            current_key_commitment: record.state.current_commitment,
            next_key_commitment: staged.commitment(1, &binding.policy).unwrap(),
            mandatory_algorithms: Profile::Root.algorithms().to_vec(),
            recovery_epoch: 0,
        };
        record.staged = Some(staged);
        record.pending = Some(Pending::Prepared {
            id: env.authorization_id().unwrap(),
            envelope: env.encode().unwrap(),
        });
        let good = encode(&record, &binding, &provider).unwrap();
        assert!(decode(&good, &binding, &RustCryptoProvider::new()).is_ok());
        record.pending = Some(Pending::Prepared {
            id: [9; 64],
            envelope: env.encode().unwrap(),
        });
        assert!(matches!(
            validate(&record, &binding, &provider),
            Err(Error::InvalidSnapshot)
        ));
        env.next_key_commitment[0] ^= 1;
        record.pending = Some(Pending::Prepared {
            id: env.authorization_id().unwrap(),
            envelope: env.encode().unwrap(),
        });
        assert!(matches!(
            validate(&record, &binding, &provider),
            Err(Error::InvalidSnapshot)
        ));
        env.next_key_commitment[0] ^= 1;
        env.sequence_number = 1;
        record.pending = Some(Pending::Prepared {
            id: env.authorization_id().unwrap(),
            envelope: env.encode().unwrap(),
        });
        assert!(matches!(
            validate(&record, &binding, &provider),
            Err(Error::InvalidSnapshot)
        ));
    }
    #[test]
    fn snapshot_trailing_bytes_wrong_scope_and_truncation_reject() {
        let (binding, record, provider) = fixture();
        let good = encode(&record, &binding, &provider).unwrap();
        good.with_bytes(|bytes| {
            let mut extended = Zeroizing::new(Vec::with_capacity(ark30_keystore::MAX_PLAINTEXT));
            extended.extend_from_slice(bytes);
            extended.push(0);
            let extended = SecretBytes::new(extended).unwrap();
            assert!(decode(&extended, &binding, &RustCryptoProvider::new()).is_err());
            for length in [0, 1, MAGIC.len() - 1, MAGIC.len(), bytes.len() - 1] {
                let truncated = SecretBytes::new(Zeroizing::new(bytes[..length].to_vec())).unwrap();
                assert!(decode(&truncated, &binding, &RustCryptoProvider::new()).is_err());
            }
        });
        let mut other = binding.clone();
        other.chain_scope = ark30_chain::ChainScope::new("local", "wrong-topic").unwrap();
        assert!(decode(&good, &other, &RustCryptoProvider::new()).is_err());
    }
}
