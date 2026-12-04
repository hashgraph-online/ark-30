use anyhow::{Context, Result, ensure};
use ark30_adaptive::{Anchor, Checkpoint, Config, Issuer, Profile};
use ark30_keystore::{FileStore, KdfParameters, SnapshotStore, Vault, VaultMetadata};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const MAX_JSON: usize = 256 * 1024;

pub fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "file exceeds the allowed size");
    Ok(bytes)
}

pub fn json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read(path, MAX_JSON)?)?)
}

pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("create new file {}", path.display()))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_new(path, &serde_json::to_vec_pretty(value)?)
}

pub fn store(path: &Path) -> Result<FileStore> {
    Ok(FileStore::open(Path::new(".").join(path))?)
}

pub fn load(store: &FileStore) -> Result<(Checkpoint, [u8; 64])> {
    let bytes = store
        .read()?
        .context("verifier checkpoint missing; install the independently pinned anchor first")?;
    Ok((
        serde_json::from_slice(&bytes)?,
        FileStore::record_fingerprint(&bytes),
    ))
}

pub fn save(store: &mut FileStore, expected: Option<[u8; 64]>, state: &Checkpoint) -> Result<()> {
    Ok(store.commit(expected, &serde_json::to_vec(state)?, &mut |_| false)?)
}

fn metadata(anchor: &Anchor) -> Result<VaultMetadata> {
    Ok(VaultMetadata {
        wallet_id: anchor.enrollment,
        identity: anchor.config.identity.clone(),
        policy_id: anchor.fingerprint()?,
        network: anchor.config.network.clone(),
    })
}

fn new_password(prompt: &str) -> Result<Zeroizing<String>> {
    let first = Zeroizing::new(rpassword::prompt_password(prompt)?);
    ensure!(
        !first.is_empty() && first.len() <= 1024,
        "invalid passphrase length"
    );
    let second = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
    ensure!(first.as_bytes() == second.as_bytes(), "passphrases differ");
    Ok(first)
}

pub fn enroll(
    config: Config,
    account_key: Vec<u8>,
    additional_key: Vec<u8>,
    dir: &Path,
) -> Result<()> {
    let (anchor, mut issuer) = Issuer::enroll_accounts(config, account_key, additional_key)?;
    let root = issuer.separate_root();
    let has_operational = anchor.genesis.iter().any(|h| h.profile != Profile::Root);
    let password = has_operational
        .then(|| new_password("New operational PQ passphrase: "))
        .transpose()?;
    let root_password = root
        .as_ref()
        .map(|_| new_password("New offline Root passphrase: "))
        .transpose()?;
    ensure!(
        password.is_none() || password != root_password,
        "use a separate passphrase for Root custody"
    );
    let mut dir_builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder
        .create(dir)
        .context("enrollment requires a new directory")?;
    if let Some(password) = password {
        Vault::create_password(
            store(&dir.join("pq.vault"))?,
            metadata(&anchor)?,
            password.as_bytes(),
            KdfParameters::default(),
            &issuer.snapshot()?,
        )?;
    }
    if let (Some(root), Some(password)) = (root, root_password) {
        Vault::create_password(
            store(&dir.join("root.vault"))?,
            metadata(&anchor)?,
            password.as_bytes(),
            KdfParameters::default(),
            &root.snapshot()?,
        )?;
    }
    write_json(&dir.join("anchor.json"), &anchor)?;
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()?;
    println!(
        "Enrollment fingerprint {}",
        hex::encode(anchor.fingerprint()?)
    );
    Ok(())
}

pub fn unlock(anchor: &Anchor, path: &Path) -> Result<(Vault<FileStore>, Issuer)> {
    let mut vault = Vault::open(store(path)?, &metadata(anchor)?)?;
    let password = Zeroizing::new(rpassword::prompt_password("PQ vault passphrase: ")?);
    let plaintext = vault.unlock_password(password.as_bytes())?;
    Ok((vault, Issuer::restore(anchor, &plaintext)?))
}
