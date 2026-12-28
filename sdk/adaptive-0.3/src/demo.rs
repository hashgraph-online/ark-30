use anyhow::{Result, anyhow, ensure};
use ark30_adaptive::{Anchor, Checkpoint, Classical, Config, Issuer, Profile, Proof, UPGRADE};
use ark30_crypto::random_array;
use ed25519_dalek::Signer;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey, SignOnly};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::io::Write;
use zeroize::Zeroizing;

// Only the disposable demo owns an account secret. CLI enrollment and the issuer accept public keys.
enum Account {
    Ed(ed25519_dalek::SigningKey),
    Ec(Secp256k1<SignOnly>, SecretKey),
}
impl Account {
    fn generate(algorithm: Classical) -> Result<Self> {
        match algorithm {
            Classical::Ed25519 => Ok(Self::Ed(ed25519_dalek::SigningKey::from_bytes(
                &Zeroizing::new(random_array()?),
            ))),
            Classical::Secp256k1 => loop {
                let bytes = Zeroizing::new(random_array::<32>()?);
                if let Ok(key) = SecretKey::from_byte_array(*bytes) {
                    let mut ctx = Secp256k1::signing_only();
                    ctx.seeded_randomize(&Zeroizing::new(random_array()?));
                    return Ok(Self::Ec(ctx, key));
                }
            },
        }
    }
    fn public(&self) -> Vec<u8> {
        match self {
            Self::Ed(k) => k.verifying_key().to_bytes().to_vec(),
            Self::Ec(ctx, k) => PublicKey::from_secret_key(ctx, k).serialize().to_vec(),
        }
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Ed(k) => Ok(k.sign(message).to_bytes().to_vec()),
            Self::Ec(ctx, k) => {
                let digest = Message::from_digest(Keccak256::digest(message).into());
                Ok(ctx.sign_ecdsa(digest, k).serialize_compact().to_vec())
            }
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        if let Self::Ec(_, key) = self {
            key.non_secure_erase();
        }
    }
}

type Wallets = BTreeMap<Classical, Account>;

fn enroll(config: Config, wallets: &Wallets) -> Result<(Anchor, Issuer)> {
    let Some(primary) = config.classical_algorithm else {
        return Issuer::enroll(config, vec![]);
    };
    let additional = if config.needs_additional_key() {
        wallets[&primary.other()].public()
    } else {
        vec![]
    };
    Issuer::enroll_accounts(config, wallets[&primary].public(), additional)
}

fn signed(
    state: &Checkpoint,
    issuer: &mut Issuer,
    wallets: &Wallets,
    op: &str,
    payload: &[u8],
    choice: Option<Profile>,
) -> Result<Proof> {
    let (mut proof, message) =
        state.prepare(op, payload, choice, crate::cli_store::now()?, Some(issuer))?;
    for algorithm in state.anchor().config.accounts_for(op, proof.profile) {
        let signature = wallets[&algorithm].sign(&message)?;
        if Some(algorithm) == state.anchor().config.classical_algorithm {
            proof.account_signature = signature;
        } else {
            proof.additional_signature = signature;
        }
    }
    Ok(proof)
}

fn report(proof: &Proof, out: &mut dyn Write) -> Result<()> {
    let signature_bytes = proof
        .profile
        .pq()
        .iter()
        .map(|a| a.signature_len())
        .sum::<usize>()
        + proof.account_signature.len()
        + proof.additional_signature.len();
    writeln!(
        out,
        "{:>3}  {:<21} {:<18} {:>8} B",
        proof.sequence,
        proof.operation,
        clap::ValueEnum::to_possible_value(&proof.profile)
            .expect("named profile")
            .get_name(),
        signature_bytes
    )?;
    Ok(())
}

fn upgrade(
    state: &Checkpoint,
    issuer: &mut Issuer,
    account: &Wallets,
    next: Anchor,
    out: &mut dyn Write,
) -> Result<Checkpoint> {
    let pin = next.fingerprint()?;
    let proof = signed(state, issuer, account, UPGRADE, &pin, None)?;
    let after = state.upgrade(&proof, next, &pin, crate::cli_store::now()?)?;
    report(&proof, out)?;
    writeln!(
        out,
        "     Installed policy revision {}",
        after.anchor().config.version
    )?;
    Ok(after)
}

pub fn run(
    mut config: Config,
    mut from: Option<Config>,
    algorithm: Option<Classical>,
    out: &mut dyn Write,
) -> Result<u64> {
    let mut account = Wallets::new();
    for policy in std::iter::once(&mut config).chain(from.as_mut()) {
        if let Some(primary) = policy.classical_algorithm {
            let selected = algorithm.unwrap_or(primary);
            policy.classical_algorithm = Some(selected);
            for signer in std::iter::once(selected)
                .chain(policy.needs_additional_key().then(|| selected.other()))
            {
                if let std::collections::btree_map::Entry::Vacant(entry) = account.entry(signer) {
                    entry.insert(Account::generate(signer)?);
                }
            }
        }
    }
    let (anchor, mut issuer) = enroll(config.clone(), &account)?;
    if let Some(primary) = config.classical_algorithm {
        writeln!(
            out,
            "Disposable {primary:?} account  {}",
            hex::encode(&anchor.account_key)
        )?;
        if !anchor.additional_key.is_empty() {
            writeln!(
                out,
                "Additional {:?} account  {}",
                primary.other(),
                hex::encode(&anchor.additional_key)
            )?;
        }
    }
    writeln!(
        out,
        "Seq  Operation             Profile             Signatures"
    )?;
    let mut state = if let Some(old) = from {
        let (initial, mut old_issuer) = enroll(old, &account)?;
        let initial_pin = initial.fingerprint()?;
        let mut state = Checkpoint::install(initial, &initial_pin)?;
        if let Some(rule) = state
            .anchor()
            .config
            .operations
            .iter()
            .find(|r| r.operation != UPGRADE)
        {
            let proof = signed(
                &state,
                &mut old_issuer,
                &account,
                &rule.operation,
                b"before migration",
                None,
            )?;
            state = state.verify(
                &proof,
                &rule.operation,
                b"before migration",
                crate::cli_store::now()?,
            )?;
            report(&proof, out)?;
        }
        upgrade(&state, &mut old_issuer, &account, anchor, out)?
    } else {
        let pin = anchor.fingerprint()?;
        Checkpoint::install(anchor, &pin)?
    };
    for rule in config.operations.iter().filter(|r| r.operation != UPGRADE) {
        for profile in std::iter::once(rule.profile).chain(rule.step_up.iter().copied()) {
            let payload = format!("example request {}", state.sequence());
            let proof = signed(
                &state,
                &mut issuer,
                &account,
                &rule.operation,
                payload.as_bytes(),
                Some(profile),
            )?;
            let now = crate::cli_store::now()?;
            if !profile.pq().is_empty() {
                let mut stripped = proof.clone();
                stripped.pq = None;
                ensure!(
                    state
                        .verify(&stripped, &rule.operation, payload.as_bytes(), now)
                        .is_err(),
                    "missing PQ signature accepted"
                );
            }
            state = state.verify(&proof, &rule.operation, payload.as_bytes(), now)?;
            ensure!(
                state
                    .verify(&proof, &rule.operation, payload.as_bytes(), now)
                    .is_err(),
                "replay accepted"
            );
            report(&proof, out)?;
        }
    }
    if config.operations.iter().any(|r| r.operation == UPGRADE) {
        config.version = config
            .version
            .checked_add(1)
            .ok_or_else(|| anyhow!("revision exhausted"))?;
        let (successor, _keys) = enroll(config, &account)?;
        state = upgrade(&state, &mut issuer, &account, successor, out)?;
    }
    writeln!(out, "Final checkpoint sequence {}", state.sequence())?;
    Ok(state.sequence())
}
