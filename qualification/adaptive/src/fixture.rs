//! Synthetic configuration and test data. The deployment boundary authenticates
//! the caller before provisioning these capabilities.
use super::database::{Grant, Role};
use anyhow::Result;
use ark30_adaptive::{
    Anchor, Config, Issuer, PROTOCOL, Profile, Rule,
    host::invoice::{Invoice, OPERATION},
};

pub const NOW: u64 = 1_800_000_000;
pub const PASSWORD: &[u8] = b"synthetic-qualification-only";

pub fn setup() -> Result<(Anchor, Issuer)> {
    Issuer::enroll(
        Config {
            protocol: PROTOCOL.into(),
            domain: "billing.example".into(),
            network: "local".into(),
            identity: "ap".into(),
            version: 1,
            classical_algorithm: None,
            account_requirements: vec![],
            operation_accounts: Default::default(),
            max_age_seconds: 300,
            operations: vec![Rule {
                operation: OPERATION.into(),
                profile: Profile::Standard,
                step_up: vec![],
            }],
        },
        vec![],
    )
}

pub struct Workers {
    pub ops: Grant,
    pub reg: Grant,
    pub approve: Grant,
    pub deliver: Grant,
}
impl Workers {
    pub fn new(tenant: &str, anchor: &Anchor) -> Result<Self> {
        let pin = anchor.fingerprint()?;
        let grant = |role| Grant::provision(tenant, anchor, pin, role);
        Ok(Self {
            ops: grant(Role::Operations)?,
            reg: grant(Role::Accounting)?,
            approve: grant(Role::Approver)?,
            deliver: grant(Role::Delivery)?,
        })
    }
}

pub fn terms(tenant: &str, index: usize) -> Invoice {
    Invoice {
        tenant: tenant.into(),
        invoice: format!("inv-{index}"),
        revision: 1,
        beneficiary: "vendor7".into(),
        currency: "EUR".into(),
        amount_minor: 7500,
        effect: format!("approve-{index}"),
        profile: Profile::Standard,
    }
}
