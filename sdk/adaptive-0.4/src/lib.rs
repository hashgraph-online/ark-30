//! Portable ARK-30 Adaptive/1 public verification.
//!
//! A verifier needs an independently trusted current checkpoint and expected
//! action. Historical evidence confirms a receipt and cannot authorize an effect.
#![forbid(unsafe_code)]

pub mod app;
#[rustfmt::skip]
#[path = "../../adaptive-0.3/src/checked.rs"]
pub mod checked;
mod classical;
pub mod host;
#[rustfmt::skip]
#[path = "../../adaptive-0.3/src/policy.rs"]
mod policy;

pub use ark30_core::Ark30Id;
pub use classical::Classical;
pub use policy::{AccountRequirement, Config, PROTOCOL, Profile, Rule, UPGRADE};

include!(concat!(env!("OUT_DIR"), "/adaptive.rs"));
