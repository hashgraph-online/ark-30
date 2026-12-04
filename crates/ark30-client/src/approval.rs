use crate::Error;
use ark30_chain::{ChainScope, TransferIntent};
use ark30_core::{AuthorizationEnvelope, PolicyRegistration, Profile};
use ark30_wallet::WalletBinding;

/// Explicit automation permissions. All critical permissions default to false;
/// flags are trusted service configuration, never input from an operation body.
#[derive(Clone, Copy, Debug, Default)]
pub struct AutomationPolicy {
    /// Permit unattended Root signing, including both mandatory algorithms.
    pub root: bool,
    /// Permit unattended policy registration/update purposes.
    pub policy_changes: bool,
    /// Permit unattended recovery purposes (no recovery execution is implied).
    pub recovery: bool,
    /// Permit unattended purposes outside audit/transfer/rotate and critical sets.
    pub other_purposes: bool,
}
/// Whether the application obtained a live human decision or runs unattended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalMode {
    /// Caller presented the complete semantic inspection to its human approver.
    Interactive,
    /// Unattended signing subject to configured automation permissions.
    NonInteractive,
}
/// Explicit caller decision; no preselected choice is treated as consent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalDecision {
    /// Approver accepted the exact inspected action.
    Approve,
    /// Approver declined; no signing capability is minted.
    Deny,
}
/// Immutable public semantics of an exact prepared action. There are no secret
/// keys, revealed public bundles, salts or signatures in this view. Applications
/// must show all envelope bindings/context and the decoded transfer before asking
/// for an interactive decision; a hash alone is not a semantic approval prompt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedInspection {
    pub(crate) wallet_id: [u8; 16],
    pub(crate) scope: ChainScope,
    pub(crate) profile: Profile,
    pub(crate) envelope: AuthorizationEnvelope,
    pub(crate) bytes: Vec<u8>,
    pub(crate) action_id: [u8; 64],
    pub(crate) transfer: Option<TransferIntent>,
    pub(crate) registration: Option<PolicyRegistration>,
}
impl PreparedInspection {
    pub(crate) fn new(
        binding: &WalletBinding,
        envelope: AuthorizationEnvelope,
    ) -> Result<Self, Error> {
        validate_rotation(
            &envelope.purpose,
            &envelope.operation,
            &envelope.operation_context,
        )?;
        let transfer = if envelope.purpose == "transfer" {
            if !envelope.operation_context.is_empty() {
                return Err(Error::Chain(ark30_chain::Error::OperationRejected));
            }
            Some(TransferIntent::decode(&envelope.operation)?)
        } else {
            None
        };
        let registration = if envelope.purpose == "register-policy" {
            if binding.policy.manifest().profile != Profile::Root
                || !envelope.operation_context.is_empty()
            {
                return Err(Error::Chain(ark30_chain::Error::OperationRejected));
            }
            let registration = PolicyRegistration::decode(&envelope.operation)
                .map_err(ark30_wallet::Error::from)?;
            let manifest = registration.policy.manifest();
            if manifest.root_authority != envelope.current_key_commitment
                || manifest.identity_id != envelope.identity_id
                || manifest.domain != envelope.domain
                || manifest.network_id != envelope.network_id
            {
                return Err(Error::Chain(ark30_chain::Error::OperationRejected));
            }
            Some(registration)
        } else {
            None
        };
        let bytes = envelope.encode().map_err(ark30_wallet::Error::from)?;
        let action_id = ark30_crypto::hash_parts(&[ark30_core::AUTH_DOMAIN, &bytes]);
        Ok(Self {
            wallet_id: binding.metadata.wallet_id,
            scope: binding.chain_scope.clone(),
            profile: binding.policy.manifest().profile,
            envelope,
            bytes,
            action_id,
            transfer,
            registration,
        })
    }
    /// Exact signed semantic envelope, including purpose, operation/context,
    /// identity/network, current/next commitments, epochs, algorithms and expiry.
    pub fn envelope(&self) -> &AuthorizationEnvelope {
        &self.envelope
    }
    /// Trusted profile selected by the wallet binding.
    pub fn profile(&self) -> Profile {
        self.profile
    }
    /// Explicit configured network/topic, including the topic outside the envelope.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
    /// Stable domain-prefixed action identifier for this exact envelope.
    pub fn authorization_id(&self) -> &[u8; 64] {
        &self.action_id
    }
    /// Exact decoded amount, destination, payer, memo, fee cap and execution mode.
    pub fn transfer(&self) -> Option<&TransferIntent> {
        self.transfer.as_ref()
    }
    /// Exact operational profile/manifest/Root linkage and initial commitment,
    /// decoded for semantic registration approval. It establishes no trust alone.
    pub fn registration(&self) -> Option<&PolicyRegistration> {
        self.registration.as_ref()
    }
}
pub(crate) fn validate_rotation(
    purpose: &str,
    operation: &[u8],
    context: &[u8],
) -> Result<(), Error> {
    if purpose == "rotate" {
        let expected = ark30_codec::Value::Map(vec![
            (1, ark30_codec::Value::Unsigned(1)),
            (2, ark30_codec::Value::Text("ark30:rotate".into())),
        ]);
        if !context.is_empty()
            || ark30_codec::decode(operation).map_err(ark30_wallet::Error::from)? != expected
        {
            return Err(Error::Chain(ark30_chain::Error::OperationRejected));
        }
    }
    Ok(())
}
/// Opaque single-consumption signing permission for an exact inspection. It has
/// no serialization, Clone or Debug implementation and is rechecked on signing.
///
/// ```compile_fail
/// use ark30_client::ApprovalTicket;
/// let ticket = ApprovalTicket {};
/// ```
pub struct ApprovalTicket {
    pub(crate) inspection: PreparedInspection,
    pub(crate) mode: ApprovalMode,
}
pub(crate) fn permitted(
    policy: AutomationPolicy,
    view: &PreparedInspection,
    mode: ApprovalMode,
) -> bool {
    if mode == ApprovalMode::Interactive {
        return true;
    }
    if view.profile == Profile::Root && !policy.root {
        return false;
    }
    let purpose = view.envelope.purpose.as_str();
    if purpose == "register-policy"
        || purpose.starts_with("policy-")
        || purpose.starts_with("register-")
    {
        return policy.policy_changes;
    }
    if purpose == "recover"
        || purpose == "recovery"
        || purpose.starts_with("recover-")
        || purpose.starts_with("recovery-")
    {
        return policy.recovery;
    }
    matches!(purpose, "audit" | "transfer" | "rotate") || policy.other_purposes
}
