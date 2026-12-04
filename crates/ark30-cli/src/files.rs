use crate::Error;
use ark30_codec::Value;
use ark30_core::ArkPolicy;
use ark30_keystore::{FileStore, SnapshotStore, VaultMetadata};
use ark30_wallet::WalletBinding;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub(crate) fn wallet_dir(data: &Path, name: &str, create: bool) -> Result<PathBuf, Error> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::Arguments);
    }
    if create {
        make_dir(data)?;
    }
    check_dir(data)?;
    let wallet = data.join(name);
    if create {
        make_dir(&wallet)?;
    }
    check_dir(&wallet)?;
    Ok(wallet)
}
pub(crate) fn make_dir(path: &Path) -> Result<(), Error> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(Error::Filesystem),
    }
    check_dir(path)
}
fn check_dir(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Filesystem)?;
    if !metadata.is_dir() {
        return Err(Error::Filesystem);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(Error::Filesystem);
        }
    }
    Ok(())
}
pub(crate) fn read(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(|_| Error::Filesystem)?;
    let metadata = file.metadata().map_err(|_| Error::Filesystem)?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(Error::Limit);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    (&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Filesystem)?;
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
pub(crate) fn check_new(path: &Path) -> Result<(), Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    check_dir(parent)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Error::AlreadyExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::Filesystem),
    }
}
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    check_dir(parent)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::AlreadyExists
        } else {
            Error::Filesystem
        }
    })?;
    file.write_all(bytes).map_err(|_| Error::Filesystem)?;
    file.sync_all().map_err(|_| Error::Filesystem)?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Filesystem)
}
pub(crate) fn backup_binding(path: &Path) -> Result<PathBuf, Error> {
    let name = path.file_name().ok_or(Error::Arguments)?;
    let mut name = name.to_os_string();
    name.push(".binding.cbor");
    Ok(path.with_file_name(name))
}
pub(crate) struct Control {
    pub binding: WalletBinding,
    pub password: bool,
}
// Caller holds the vault writer lock and has established that custody is absent.
// A surviving binding is never silently replaced, including its unlock mode.
pub(crate) fn initialize_control(
    path: &Path,
    proposed: Control,
    resume: bool,
) -> Result<Control, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            if !resume {
                return Err(Error::AlreadyExists);
            }
            let saved = Control::decode(&read(path, 8192)?)?;
            if saved.password != proposed.password
                || saved.binding.policy != proposed.binding.policy
                || saved.binding.chain_scope != proposed.binding.chain_scope
            {
                return Err(Error::InvalidInput);
            }
            Ok(saved)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if resume {
                return Err(Error::Prerequisite);
            }
            write_new(path, &proposed.encode()?)?;
            Ok(proposed)
        }
        Err(_) => Err(Error::Filesystem),
    }
}

impl Control {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.binding.metadata.wallet_id.to_vec())),
            (3, Value::Bytes(self.binding.policy.encode()?)),
            (4, Value::Text(self.binding.chain_scope.topic().into())),
            (5, Value::Unsigned(if self.password { 1 } else { 2 })),
        ]))?)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let fields = fields(bytes, 5)?;
        if number(&fields[0].1)? != 1 {
            return Err(Error::InvalidInput);
        }
        let wallet_id = blob(&fields[1].1)?
            .try_into()
            .map_err(|_| Error::InvalidInput)?;
        let policy = ArkPolicy::decode(blob(&fields[2].1)?)?;
        let manifest = policy.manifest();
        let scope = ark30_chain::ChainScope::new(&manifest.network_id, text(&fields[3].1)?)?;
        let password = match number(&fields[4].1)? {
            1 => true,
            2 => false,
            _ => return Err(Error::InvalidInput),
        };
        let binding = WalletBinding {
            metadata: VaultMetadata {
                wallet_id,
                identity: manifest.identity_id.clone(),
                network: manifest.network_id.clone(),
                policy_id: *policy.policy_id(),
            },
            policy,
            chain_scope: scope,
        };
        binding.validate()?;
        let control = Self { binding, password };
        if control.encode()?.as_slice() != bytes {
            return Err(Error::InvalidInput);
        }
        Ok(control)
    }
}
#[derive(Clone)]
pub(crate) struct ChainConfig {
    pub network: String,
    pub topic: Option<String>,
    pub catalogue_topic: Option<String>,
    pub operator: Option<ark30_chain::NumericAccountId>,
    pub fee: ark30_chain::Tinybars,
}
// Public chain configuration uses the same stable writer lock and atomic CAS
// backend as opaque records. Its bytes remain public canonical CBOR, not a vault.
pub(crate) fn write_chain_config(path: &Path, bytes: &[u8], replace: bool) -> Result<(), Error> {
    ChainConfig::decode(bytes)?;
    let mut store = FileStore::open(path)?;
    let previous = store.read()?;
    if replace && previous.is_none() {
        return Err(Error::Filesystem);
    }
    if previous.is_some() && !replace {
        return Err(Error::AlreadyExists);
    }
    let expected = previous.as_deref().map(FileStore::record_fingerprint);
    store.commit(expected, bytes, &mut |_| false)?;
    Ok(())
}
pub(crate) fn configure_created_topic(
    path: &Path,
    expected: &[u8],
    topic: &str,
) -> Result<(), Error> {
    configure_created(path, expected, topic, false)
}
pub(crate) fn configure_created_catalogue(
    path: &Path,
    expected: &[u8],
    topic: &str,
) -> Result<(), Error> {
    configure_created(path, expected, topic, true)
}
fn configure_created(
    path: &Path,
    expected: &[u8],
    topic: &str,
    catalogue: bool,
) -> Result<(), Error> {
    let topic = topic.parse::<ark30_chain::NumericAccountId>()?.to_string();
    let mut updated = ChainConfig::decode(expected)?;
    let selected = if catalogue {
        &mut updated.catalogue_topic
    } else {
        &mut updated.topic
    };
    if selected.as_ref().is_some_and(|existing| existing != &topic) {
        return Err(Error::InvalidInput);
    }
    *selected = Some(topic);
    let next = updated.encode()?;
    let mut store = FileStore::open(path)?;
    let previous = store.read()?.ok_or(Error::Prerequisite)?;
    if previous == next {
        return Ok(());
    }
    if ChainConfig::decode(&previous)?.encode()? != ChainConfig::decode(expected)?.encode()? {
        return Err(Error::InvalidInput);
    }
    store.commit(
        Some(FileStore::record_fingerprint(&previous)),
        &next,
        &mut |_| false,
    )?;
    Ok(())
}
impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            network: "hedera:local".into(),
            topic: None,
            catalogue_topic: None,
            operator: None,
            fee: ark30_chain::Tinybars::new(100_000_000).expect("constant"),
        }
    }
}
impl ChainConfig {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.encode_version(2)
    }
    fn encode_version(&self, version: u64) -> Result<Vec<u8>, Error> {
        if let Some(catalogue) = &self.catalogue_topic {
            let parsed = catalogue.parse::<ark30_chain::NumericAccountId>()?;
            if parsed.to_string() != *catalogue
                || self.topic.as_ref() == Some(catalogue)
                || version != 2
            {
                return Err(Error::InvalidInput);
            }
        }
        let mut fields = vec![
            (1, Value::Unsigned(version)),
            (2, Value::Text(self.network.clone())),
            (3, Value::Text(self.topic.clone().unwrap_or_default())),
            (
                4,
                Value::Text(self.operator.map(|id| id.to_string()).unwrap_or_default()),
            ),
            (5, Value::Unsigned(self.fee.value())),
        ];
        if version == 2 {
            fields.push((
                6,
                Value::Text(self.catalogue_topic.clone().unwrap_or_default()),
            ));
        }
        Ok(ark30_codec::encode(&Value::Map(fields))?)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(raw) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidInput);
        };
        let version = raw
            .first()
            .filter(|(key, _)| *key == 1)
            .map(|(_, v)| number(v))
            .transpose()?
            .ok_or(Error::InvalidInput)?;
        let count = match version {
            1 => 5,
            2 => 6,
            _ => return Err(Error::InvalidInput),
        };
        let fields = fields(bytes, count)?;
        let network = text(&fields[1].1)?.to_string();
        if !matches!(
            network.as_str(),
            "hedera:local" | "hedera:testnet" | "hedera:mainnet"
        ) {
            return Err(Error::InvalidInput);
        }
        let topic = text(&fields[2].1)?;
        if !topic.is_empty() {
            let parsed = topic.parse::<ark30_chain::NumericAccountId>()?;
            if parsed.to_string() != topic {
                return Err(Error::InvalidInput);
            }
        }
        let operator = text(&fields[3].1)?;
        let catalogue = if version == 2 {
            text(&fields[5].1)?
        } else {
            ""
        };
        let config = Self {
            network,
            topic: if topic.is_empty() {
                None
            } else {
                Some(topic.into())
            },
            catalogue_topic: if catalogue.is_empty() {
                None
            } else {
                Some(catalogue.into())
            },
            operator: if operator.is_empty() {
                None
            } else {
                Some(operator.parse()?)
            },
            fee: ark30_chain::Tinybars::new(number(&fields[4].1)?)?,
        };
        if config.encode_version(version)?.as_slice() != bytes {
            return Err(Error::InvalidInput);
        }
        Ok(config)
    }
}

fn fields(bytes: &[u8], count: usize) -> Result<Vec<(u64, Value)>, Error> {
    let Value::Map(fields) = ark30_codec::decode(bytes)? else {
        return Err(Error::InvalidInput);
    };
    if fields.len() != count
        || fields
            .iter()
            .enumerate()
            .any(|(i, (key, _))| *key != i as u64 + 1)
    {
        return Err(Error::InvalidInput);
    }
    Ok(fields)
}
fn number(value: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(n) = value {
        Ok(*n)
    } else {
        Err(Error::InvalidInput)
    }
}
fn text(value: &Value) -> Result<&str, Error> {
    if let Value::Text(t) = value {
        if t.chars().any(char::is_control) {
            return Err(Error::InvalidInput);
        }
        Ok(t)
    } else {
        Err(Error::InvalidInput)
    }
}
fn blob(value: &Value) -> Result<&[u8], Error> {
    if let Value::Bytes(b) = value {
        Ok(b)
    } else {
        Err(Error::InvalidInput)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalogue_configuration_migrates_independent_v1_bytes_and_preserves_concurrent_updates() {
        fn unhex(text: &str) -> Vec<u8> {
            text.trim()
                .as_bytes()
                .chunks_exact(2)
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect()
        }
        let v1 = unhex(include_str!(
            "../../../vectors/ark30/chain-configuration-v1.hex"
        ));
        let v2 = unhex(include_str!(
            "../../../vectors/ark30/chain-configuration-v2.hex"
        ));
        let root = std::env::temp_dir().join(format!(
            "ark30-catalogue-config-{}",
            crate::output::hex(&ark30_crypto::random_array::<16>().unwrap())
        ));
        make_dir(&root).unwrap();
        let path = root.join("chain.cbor");
        let original = ChainConfig::decode(&v1).unwrap();
        assert!(original.catalogue_topic.is_none());
        write_chain_config(&path, &v1, false).unwrap();
        // The in-memory normalized expectation can atomically migrate v1.
        configure_created_catalogue(&path, &original.encode().unwrap(), "0.0.222").unwrap();
        assert_eq!(read(&path, 4096).unwrap(), v2);
        let current = ChainConfig::decode(&v2).unwrap();
        assert_eq!(current.encode().unwrap(), v2);
        assert_eq!(current.topic.as_deref(), Some("0.0.111"));
        assert_eq!(current.catalogue_topic.as_deref(), Some("0.0.222"));
        assert!(configure_created_topic(&path, &v1, "0.0.111").is_err());
        assert!(configure_created_catalogue(&path, &v1, "0.0.333").is_err());
        assert!(configure_created_catalogue(&path, &v2, "0.0.111").is_err());
        assert_eq!(read(&path, 4096).unwrap(), v2);
        let mut changed = current.clone();
        changed.catalogue_topic = Some("0.0.111".into());
        assert!(changed.encode().is_err());
        for (key, value) in [
            (1, Value::Unsigned(3)),
            (6, Value::Text("0.0.111".into())),
            (6, Value::Unsigned(222)),
        ] {
            let Value::Map(mut fields) = ark30_codec::decode(&v2).unwrap() else {
                unreachable!()
            };
            fields[key as usize - 1].1 = value;
            assert!(
                ChainConfig::decode(&ark30_codec::encode(&Value::Map(fields)).unwrap()).is_err()
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn delayed_topic_result_preserves_changed_configuration_and_serializes_writers() {
        let root = std::env::temp_dir().join(format!(
            "ark30-config-cas-{}",
            crate::output::hex(&ark30_crypto::random_array::<16>().unwrap())
        ));
        make_dir(&root).unwrap();
        let path = root.join("chain.cbor");
        let initial = ChainConfig {
            operator: Some("0.0.2".parse().unwrap()),
            ..ChainConfig::default()
        };
        let stale = initial.encode().unwrap();
        write_chain_config(&path, &stale, false).unwrap();
        assert!(matches!(
            write_chain_config(&path, &stale, false),
            Err(Error::AlreadyExists)
        ));
        let mut changed = initial.clone();
        changed.operator = Some("0.0.4".parse().unwrap());
        changed.fee = ark30_chain::Tinybars::new(200_000_000).unwrap();
        let current = changed.encode().unwrap();
        write_chain_config(&path, &current, true).unwrap();
        assert!(matches!(
            configure_created_topic(&path, &stale, "0.0.111"),
            Err(Error::InvalidInput)
        ));
        assert_eq!(read(&path, 4096).unwrap(), current);
        let locked = FileStore::open(&path).unwrap();
        assert!(write_chain_config(&path, &current, true).is_err());
        assert!(configure_created_topic(&path, &current, "0.0.111").is_err());
        drop(locked);
        configure_created_topic(&path, &current, "0.0.111").unwrap();
        let final_bytes = read(&path, 4096).unwrap();
        let final_config = ChainConfig::decode(&final_bytes).unwrap();
        assert_eq!(final_config.topic.as_deref(), Some("0.0.111"));
        assert_eq!(final_config.operator, changed.operator);
        assert_eq!(final_config.fee, changed.fee);
        configure_created_topic(&path, &current, "0.0.111").unwrap();
        assert_eq!(read(&path, 4096).unwrap(), final_bytes);
        assert!(configure_created_topic(&path, &final_bytes, "0.0.112").is_err());
        assert_eq!(read(&path, 4096).unwrap(), final_bytes);
        std::fs::remove_dir_all(root).unwrap();
    }
    fn control(id: u8, password: bool, topic: &str) -> Control {
        let policy = ArkPolicy::new(ark30_core::PolicyManifest {
            profile: ark30_core::Profile::Standard,
            domain: "HOL-ARK-30".into(),
            network_id: "hedera:local".into(),
            identity_id: "hol:ark:local:wallet".into(),
            allowed_purposes: vec!["audit".into(), "rotate".into(), "transfer".into()],
            root_authority: [1; 64],
            max_lifetime_secs: 600,
        })
        .unwrap();
        Control {
            binding: WalletBinding {
                metadata: VaultMetadata {
                    wallet_id: [id; 16],
                    identity: policy.manifest().identity_id.clone(),
                    policy_id: *policy.policy_id(),
                    network: "hedera:local".into(),
                },
                policy,
                chain_scope: ark30_chain::ChainScope::new("hedera:local", topic).unwrap(),
            },
            password,
        }
    }
    #[test]
    fn incomplete_initialization_requires_exact_explicit_resume_and_preserves_uuid() {
        let root = std::env::temp_dir().join(format!(
            "ark30-init-test-{}",
            crate::output::hex(&ark30_crypto::random_array::<16>().unwrap())
        ));
        make_dir(&root).unwrap();
        let path = root.join("binding.cbor");
        assert!(matches!(
            initialize_control(&path, control(1, true, "0.0.111"), true),
            Err(Error::Prerequisite)
        ));
        initialize_control(&path, control(1, true, "0.0.111"), false).unwrap();
        let original = read(&path, 8192).unwrap();
        assert!(matches!(
            initialize_control(&path, control(2, true, "0.0.111"), false),
            Err(Error::AlreadyExists)
        ));
        for proposed in [control(2, false, "0.0.111"), control(2, true, "0.0.112")] {
            assert!(matches!(
                initialize_control(&path, proposed, true),
                Err(Error::InvalidInput)
            ));
            assert_eq!(read(&path, 8192).unwrap(), original);
        }
        let saved = initialize_control(&path, control(2, true, "0.0.111"), true).unwrap();
        assert_eq!(saved.binding.metadata.wallet_id, [1; 16]);
        assert_eq!(read(&path, 8192).unwrap(), original);
        #[cfg(unix)]
        {
            let link = root.join("linked.cbor");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(initialize_control(&link, control(2, true, "0.0.111"), true).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
