//! Encrypted single-outstanding-request issuer. The request, public proof and
//! promoted private inventory are sealed and CAS-written together.
use super::{Error, Result, UnixSeconds, checked, invoice::label};
use crate::{Anchor, Checkpoint, Issuer, Profile, Proof};
use ark30_crypto::hash_parts;
use ark30_keystore::{
    KdfParameters, MAX_PLAINTEXT, SecretBytes, SecretReader, SecretWriter, SnapshotStore, Vault,
    VaultMetadata,
};

const MAGIC: &[u8] = b"ARK-30/ISSUER-JOURNAL/1";

/// A password-protected issuer for one enrollment and custody role.
pub struct DurableIssuer<S: SnapshotStore> {
    vault: Vault<S>,
    root: bool,
}

fn metadata(anchor: &Anchor, root: bool) -> Result<VaultMetadata> {
    let pin = anchor.fingerprint().map_err(|_| Error::Rejected)?;
    Ok(VaultMetadata {
        wallet_id: anchor.enrollment,
        identity: anchor.config.identity.clone(),
        policy_id: hash_parts(&[MAGIC, &[u8::from(root)], &pin]),
        network: anchor.config.network.clone(),
    })
}

fn pack(issuer: &Issuer, request: &str, proof: Option<&Proof>) -> Result<SecretBytes> {
    let mut out = SecretWriter::new();
    out.fixed(MAGIC)?;
    issuer
        .snapshot()
        .map_err(|_| Error::RecoveryRequired)?
        .with_bytes(|data| out.blob(data))?;
    out.blob(request.as_bytes())?;
    if let Some(proof) = proof {
        out.blob(&serde_json::to_vec(proof).map_err(|_| Error::Rejected)?)?;
    }
    Ok(out.finish())
}

fn unpack(
    anchor: &Anchor,
    root: bool,
    data: &SecretBytes,
) -> Result<(Issuer, String, Option<Proof>)> {
    data.with_bytes(|bytes| {
        let mut reader = SecretReader::new(bytes)?;
        if reader.fixed(MAGIC.len())? != MAGIC {
            return Err(Error::RecoveryRequired);
        }
        let mut snapshot = SecretWriter::new();
        let inventory = reader.blob(MAX_PLAINTEXT)?;
        // The pinned ARKADP01 decoder authenticates the anchor and accepts
        // distinct enrolled profiles in order, including a strict subset.
        // A complete role therefore requires both the count and Root presence.
        let mut header = SecretReader::new(inventory)?;
        let expected = anchor
            .genesis
            .iter()
            .filter(|h| (h.profile == Profile::Root) == root)
            .count();
        if header.fixed(8)? != b"ARKADP01" || expected == 0 {
            return Err(Error::RecoveryRequired);
        }
        header.fixed(64)?;
        if header.u64()? != expected as u64 {
            return Err(Error::RecoveryRequired);
        }
        snapshot.fixed(inventory)?;
        let mut issuer =
            Issuer::restore(anchor, &snapshot.finish()).map_err(|_| Error::RecoveryRequired)?;
        let issuer = match (root, issuer.separate_root()) {
            (true, Some(offline)) => offline,
            (false, None) => issuer,
            _ => return Err(Error::RecoveryRequired),
        };
        let request = std::str::from_utf8(reader.blob(64)?)
            .map_err(|_| Error::RecoveryRequired)?
            .to_owned();
        let proof = if request.is_empty() {
            None
        } else {
            Some(checked::proof(reader.blob(MAX_PLAINTEXT)?).map_err(|_| Error::RecoveryRequired)?)
        };
        reader.finish()?;
        Ok((issuer, request, proof))
    })
}

impl<S: SnapshotStore> DurableIssuer<S> {
    /// Split Root before creating the operational store. The offline path
    /// extracts only Root keys. Retain the source until both saves succeed.
    pub fn create(
        store: S,
        anchor: &Anchor,
        source: &Issuer,
        root: bool,
        password: &[u8],
    ) -> Result<Self> {
        if password.is_empty()
            || !anchor
                .genesis
                .iter()
                .any(|h| (h.profile == Profile::Root) == root)
        {
            return Err(Error::Rejected);
        }
        let mut issuer = Issuer::restore(anchor, &source.snapshot().map_err(|_| Error::Rejected)?)
            .map_err(|_| Error::Rejected)?;
        let separate = issuer.separate_root();
        let selected = match (root, separate) {
            (true, Some(offline)) => offline,
            (false, None) => issuer,
            _ => return Err(Error::Rejected),
        };
        let initial = pack(&selected, "", None)?;
        unpack(anchor, root, &initial).map_err(|_| Error::Rejected)?;
        let vault = Vault::create_password(
            store,
            metadata(anchor, root)?,
            password,
            KdfParameters::default(),
            &initial,
        )?;
        Ok(Self { vault, root })
    }

    /// Authenticate the whole inventory and durably reseal it before release.
    /// This is a write. A visible replacement may still lack directory sync.
    pub fn open(store: S, anchor: &Anchor, root: bool, password: &[u8]) -> Result<Self> {
        let mut vault = Vault::open(store, &metadata(anchor, root)?)?;
        let plaintext = vault.unlock_password(password)?;
        unpack(anchor, root, &plaintext)?;
        vault.save(&plaintext)?;
        Ok(Self { vault, root })
    }

    /// Retrieve the last released proof for reconciliation, including after expiry.
    /// The host must still require a fresh authorization for any new decision.
    pub fn lookup(&mut self, anchor: &Anchor, request: &str) -> Result<Option<Proof>> {
        let (_, id, proof) = unpack(anchor, self.root, &self.vault.read_plaintext()?)?;
        Ok(proof.filter(|_| id == request))
    }

    /// Prepare or recover an exact request. A different live request cannot
    /// replace it at this sequence. Never expose staged signatures on save error.
    pub fn prepare(
        &mut self,
        state: &Checkpoint,
        request: &str,
        operation: &str,
        payload: &[u8],
        profile: Profile,
        now: UnixSeconds,
    ) -> Result<Proof> {
        label(request)?;
        checked::validate(state).map_err(|_| Error::RecoveryRequired)?;
        if profile.pq().is_empty()
            || (profile == Profile::Root) != self.root
            || metadata(state.anchor(), self.root)? != *self.vault.metadata()
        {
            return Err(Error::Rejected);
        }
        state
            .anchor()
            .config
            .select(operation, Some(profile))
            .map_err(|_| Error::Rejected)?;
        if payload.len() > crate::MAX_PAYLOAD {
            return Err(Error::Capacity);
        }
        let (mut issuer, last, pending) =
            unpack(state.anchor(), self.root, &self.vault.read_plaintext()?)?;
        if let Some(proof) = pending {
            if proof.sequence > state.sequence() {
                return Err(Error::RecoveryRequired);
            }
            if last == request {
                if proof.sequence != state.sequence()
                    || proof.operation != operation
                    || proof.profile != profile
                    || proof.payload != payload
                {
                    return Err(Error::Conflict);
                }
                if now.0 >= proof.expires_at {
                    return Err(Error::Expired);
                }
                state
                    .signing_message(&proof, operation, payload, now.0)
                    .map_err(|_| Error::Rejected)?;
                return Ok(proof);
            }
            if proof.sequence == state.sequence() && proof.expires_at > now.0 {
                return Err(Error::Busy);
            }
        }
        let (proof, _) = state
            .prepare(operation, payload, Some(profile), now.0, Some(&mut issuer))
            .map_err(|_| Error::RecoveryRequired)?;
        self.vault.save(&pack(&issuer, request, Some(&proof))?)?;
        Ok(proof)
    }
}
