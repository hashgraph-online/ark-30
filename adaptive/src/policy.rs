use crate::Classical;
use anyhow::{Context, Result, ensure};
use ark30_codec::Value;
use ark30_core::v2;
use ark30_crypto::AlgorithmId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Experimental adaptive wire and setup grammar.
pub const PROTOCOL: &str = "ARK-30/ADAPTIVE/1";
/// Reserved action that installs new public policy and initial commitments.
pub const UPGRADE: &str = "policy.upgrade";

/// The three PQ suites retain the exact ARK-30/2 algorithm sets.
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Only the enrolled account key.
    Classical,
    /// Account and ML-DSA-65.
    HybridStandard,
    /// Account, ML-DSA-87 and SLH-DSA-SHA2-192s.
    HybridProtected,
    /// ML-DSA-65.
    Standard,
    /// ML-DSA-87 and SLH-DSA-SHA2-192s.
    Protected,
    /// Governance with ML-DSA-87 and SLH-DSA-SHA2-256s.
    Root,
}

impl Profile {
    pub(crate) const fn id(self) -> u64 {
        match self {
            Self::Classical => 1,
            Self::HybridStandard => 2,
            Self::HybridProtected => 3,
            Self::Standard => 4,
            Self::Protected => 5,
            Self::Root => 6,
        }
    }
    /// Whether the account signature must be present.
    pub fn has_classical(self) -> bool {
        matches!(
            self,
            Self::Classical | Self::HybridStandard | Self::HybridProtected
        )
    }
    /// Ordered mandatory post-quantum algorithms.
    pub fn pq(self) -> &'static [AlgorithmId] {
        match self {
            Self::Classical => &[],
            Self::HybridStandard | Self::Standard => v2::Profile::Standard.algorithms(),
            Self::HybridProtected | Self::Protected => v2::Profile::Protected.algorithms(),
            Self::Root => v2::Profile::Root.algorithms(),
        }
    }
    fn pq_level(self) -> u8 {
        match self {
            Self::Classical => 0,
            Self::HybridStandard | Self::Standard => 1,
            Self::HybridProtected | Self::Protected => 2,
            Self::Root => 3,
        }
    }
    fn covers(self, floor: Self) -> bool {
        self.pq_level() >= floor.pq_level() && (!floor.has_classical() || self.has_classical())
    }
}

/// One operation's default suite and explicitly permitted stronger choices.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Operation name supplied independently by the relying application.
    pub operation: String,
    /// Default and minimum signing profile.
    pub profile: Profile,
    /// Opt-in choices retaining at least the minimum assurance and required account signer.
    #[serde(default)]
    pub step_up: Vec<Profile>,
}

/// Explicit account signature requirements for a classical-bearing profile.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRequirement {
    /// A classical-bearing profile in this deployment.
    pub profile: Profile,
    /// Every named account signs. Ed25519 and ECDSA each identify a distinct enrolled key.
    pub require: Vec<Classical>,
}

/// Public, versioned description of a deployment.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Must match the adaptive protocol identifier.
    pub protocol: String,
    /// Relying application, network and stable account identity.
    pub domain: String,
    /// Network namespace.
    pub network: String,
    /// Stable identity within the domain and network.
    pub identity: String,
    /// Positive policy revision, incremented once per upgrade.
    pub version: u64,
    /// Primary classical key type, if enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_algorithm: Option<Classical>,
    /// Optional per-profile account choices. Omitted profiles use the primary account.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_requirements: Vec<AccountRequirement>,
    /// Operation-specific classical signers. Each named route requires that exact enrolled key.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operation_accounts: BTreeMap<String, Classical>,
    /// Maximum permitted action lifetime.
    pub max_age_seconds: u64,
    /// Closed set of recognized operations.
    pub operations: Vec<Rule>,
}

fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/@".contains(&b))
}

impl Config {
    /// Profile-level requirements in wire order. Use `accounts_for` when signing an operation.
    pub fn accounts(&self, profile: Profile) -> Vec<Classical> {
        if !profile.has_classical() {
            return vec![];
        }
        let mut required = self
            .account_requirements
            .iter()
            .find(|r| r.profile == profile)
            .map_or_else(
                || self.classical_algorithm.into_iter().collect(),
                |r| r.require.clone(),
            );
        required.sort_unstable();
        required
    }

    /// Exact classical signers for an operation and policy-selected profile.
    pub fn accounts_for(&self, operation: &str, profile: Profile) -> Vec<Classical> {
        if profile.has_classical()
            && let Some(&algorithm) = self.operation_accounts.get(operation)
        {
            return vec![algorithm];
        }
        self.accounts(profile)
    }

    /// Whether enrollment needs the second public account key.
    pub fn needs_additional_key(&self) -> bool {
        self.classical_algorithm.is_some_and(|primary| {
            self.account_requirements
                .iter()
                .any(|r| r.require.contains(&primary.other()))
                || self.operation_accounts.values().any(|&a| a != primary)
        })
    }

    fn retains_accounts(&self, op: &str, profile: Profile, old: &Config, floor: Profile) -> bool {
        let required = self.accounts_for(op, profile);
        old.accounts_for(op, floor)
            .iter()
            .all(|a| required.contains(a))
    }
    /// Reject ambiguous routes, unsupported transitions and unsafe governance.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.protocol == PROTOCOL, "unknown configuration protocol");
        ensure!(
            self.version > 0 && (1..=600).contains(&self.max_age_seconds),
            "invalid revision or lifetime"
        );
        ensure!(
            [&self.domain, &self.network, &self.identity]
                .into_iter()
                .all(|s| label(s)),
            "invalid scope label"
        );
        ensure!(
            (1..=32).contains(&self.operations.len()),
            "expected 1–32 operation rules"
        );
        let mut names = BTreeSet::new();
        let enabled: BTreeSet<_> = self
            .operations
            .iter()
            .flat_map(|r| std::iter::once(r.profile).chain(r.step_up.iter().copied()))
            .collect();
        let mut configured = BTreeSet::new();
        if self
            .identity
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ark30:v1:"))
        {
            self.identity.parse::<crate::Ark30Id>()?;
        }
        ensure!(
            self.classical_algorithm.is_some() || !enabled.iter().any(|p| p.has_classical()),
            "a classical or hybrid profile requires an enrolled classical key"
        );
        for r in &self.account_requirements {
            ensure!(
                configured.insert(r.profile)
                    && enabled.contains(&r.profile)
                    && r.profile.has_classical()
                    && (1..=2).contains(&r.require.len())
                    && r.require.iter().collect::<BTreeSet<_>>().len() == r.require.len(),
                "invalid or duplicate profile account requirements"
            );
        }
        for op in self.operation_accounts.keys() {
            let rule = self
                .operations
                .iter()
                .find(|r| r.operation == *op)
                .context("account signer references an unknown operation")?;
            ensure!(
                std::iter::once(&rule.profile)
                    .chain(&rule.step_up)
                    .all(|p| p.has_classical() && !configured.contains(p)),
                "operation signer conflicts with profile requirements"
            );
        }
        for rule in &self.operations {
            ensure!(
                label(&rule.operation) && names.insert(&rule.operation),
                "invalid or duplicate operation"
            );
            let mut alternatives = BTreeSet::new();
            for &p in &rule.step_up {
                ensure!(
                    p != Profile::Root
                        && p != rule.profile
                        && p.covers(rule.profile)
                        && self.retains_accounts(&rule.operation, p, self, rule.profile)
                        && alternatives.insert(p),
                    "invalid step-up for {}",
                    rule.operation
                );
            }
        }
        if let Some(rule) = self.operations.iter().find(|r| r.operation == UPGRADE) {
            let authority = if self.pq_profiles().is_empty() {
                Profile::Classical
            } else {
                Profile::Root
            };
            ensure!(
                rule.profile == authority && rule.step_up.is_empty(),
                "policy.upgrade requires the exact governance profile"
            );
        }
        Ok(())
    }

    /// Resolve an operation using local policy. Missing keys never enter this decision.
    pub fn select(&self, operation: &str, requested: Option<Profile>) -> Result<Profile> {
        let rule = self
            .operations
            .iter()
            .find(|r| r.operation == operation)
            .context("operation absent from policy")?;
        let p = requested.unwrap_or(rule.profile);
        ensure!(
            p == rule.profile || rule.step_up.contains(&p),
            "profile disallowed for this operation"
        );
        Ok(p)
    }

    pub(crate) fn pq_profiles(&self) -> BTreeSet<Profile> {
        self.operations
            .iter()
            .flat_map(|r| std::iter::once(r.profile).chain(r.step_up.iter().copied()))
            .filter(|p| !p.pq().is_empty())
            .collect()
    }

    pub(crate) fn value(&self) -> Value {
        let mut rules = self.operations.iter().collect::<Vec<_>>();
        rules.sort_by_key(|r| &r.operation);
        let rules = rules
            .into_iter()
            .map(|r| {
                let mut alternatives = r.step_up.iter().map(|p| p.id()).collect::<Vec<_>>();
                alternatives.sort_unstable();
                Value::Array(vec![
                    Value::Text(r.operation.clone()),
                    Value::Unsigned(r.profile.id()),
                    Value::Array(alternatives.into_iter().map(Value::Unsigned).collect()),
                ])
            })
            .collect();
        let mut accounts = self.account_requirements.iter().collect::<Vec<_>>();
        accounts.sort_by_key(|r| r.profile.id());
        let accounts = accounts
            .into_iter()
            .map(|r| {
                Value::Array(vec![
                    Value::Unsigned(r.profile.id()),
                    Value::Array(
                        self.accounts(r.profile)
                            .into_iter()
                            .map(|a| Value::Unsigned(a.id().into()))
                            .collect(),
                    ),
                ])
            })
            .collect();
        let mut fields = vec![
            Value::Text(self.protocol.clone()),
            Value::Text(self.domain.clone()),
            Value::Text(self.network.clone()),
            Value::Text(self.identity.clone()),
            Value::Unsigned(self.version),
            Value::Unsigned(self.classical_algorithm.map_or(0, |a| a.id().into())),
            Value::Unsigned(self.max_age_seconds),
            Value::Array(rules),
            Value::Array(accounts),
        ];
        if !self.operation_accounts.is_empty() {
            fields.push(Value::Array(
                self.operation_accounts
                    .iter()
                    .map(|(op, a)| {
                        Value::Array(vec![
                            Value::Text(op.clone()),
                            Value::Unsigned(a.id().into()),
                        ])
                    })
                    .collect(),
            ));
        }
        Value::Array(fields)
    }

    pub(crate) fn check_successor(&self, next: &Self) -> Result<()> {
        ensure!(
            self.version.checked_add(1) == Some(next.version)
                && self.domain == next.domain
                && self.network == next.network
                && self.identity == next.identity
                && (self.classical_algorithm.is_none()
                    || self.classical_algorithm == next.classical_algorithm),
            "successor revision or scope mismatch"
        );
        for old in &self.operations {
            let rule = next
                .operations
                .iter()
                .find(|r| r.operation == old.operation)
                .context("successor removes an existing operation")?;
            // The first enrollment moves governance from the account to the independent PQ Root.
            let bootstrap = rule.operation == UPGRADE
                && old.profile == Profile::Classical
                && rule.profile == Profile::Root;
            ensure!(
                bootstrap
                    || (rule.profile.covers(old.profile)
                        && next.retains_accounts(&old.operation, rule.profile, self, old.profile)),
                "successor lowers an existing operation floor"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_routes_keep_existing_signer_requirements() {
        let original: Config =
            serde_json::from_str(include_str!("../config/starter.json")).unwrap();
        let mut successor = original.clone();
        successor.version += 1;
        successor
            .operation_accounts
            .insert("invoice.approve".into(), Classical::Secp256k1);
        successor.validate().unwrap();
        assert!(original.check_successor(&successor).is_err());
        successor.operation_accounts.clear();
        successor
            .operation_accounts
            .insert("unknown.operation".into(), Classical::Secp256k1);
        assert!(successor.validate().is_err());

        let mut both: Config =
            serde_json::from_str(include_str!("../config/two-wallets.json")).unwrap();
        both.operation_accounts
            .insert("beneficiary.change".into(), Classical::Ed25519);
        assert!(both.validate().is_err());
        both.operation_accounts.clear();
        both.operation_accounts
            .insert(UPGRADE.into(), Classical::Secp256k1);
        assert!(both.validate().is_err());
        let mut missing = original;
        missing.classical_algorithm = None;
        assert!(missing.validate().is_err());
    }
}
