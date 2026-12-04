//! Application semantics for the disposable teaching sandbox, not a normative
//! delegation/credential registry. All effects and authority remain in memory.
use super::*;
use serde::Deserialize;

/// Strict bounded commands from a disposable dashboard, never production custody.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemoRequest {
    /// prepare, approve, deny, sign, verify, execute, cancel or test-rejections.
    pub command: String,
    /// Pinned human profile; cannot change an existing session.
    pub profile: String,
    /// Catalog operation, only for prepare.
    pub operation: Option<String>,
    /// Whole simulated units, only for payment operations.
    pub amount: Option<u64>,
    /// Bounded synthetic recipient, document, credential or resource label.
    pub target: Option<String>,
    /// Exact prepared request ID for all lifecycle decisions.
    pub request_id: Option<String>,
    /// Exact semantic confirmation for a human approval.
    pub confirmation: Option<String>,
}

const OPERATIONS: &[(&str, &str, &str)] = &[
    (
        "human.transfer",
        "Send a payment",
        "Move simulated units after an exact human approval.",
    ),
    (
        "human.document-sign",
        "Sign a document",
        "Bind a document digest to the human identity and current keys.",
    ),
    (
        "human.credential-issue",
        "Issue a credential",
        "Create a signed application credential record.",
    ),
    (
        "human.credential-revoke",
        "Revoke a credential",
        "Make a previously issued credential inactive.",
    ),
    (
        "human.access-grant",
        "Grant access",
        "Authorize access to a named application resource.",
    ),
    (
        "human.access-revoke",
        "Revoke access",
        "Remove a previously granted permission.",
    ),
    (
        "human.agent-delegate",
        "Delegate to an agent",
        "Sign a limited, expiring permission for a distinct agent identity.",
    ),
    (
        "human.agent-revoke",
        "Revoke the agent",
        "Cancel the agent's permission; its signatures alone are insufficient.",
    ),
    (
        "human.key-rotate",
        "Rotate signing keys",
        "Advance the key checkpoint without a payment.",
    ),
    (
        "human.policy-tighten",
        "Tighten application policy",
        "Lower the payment limit and invalidate previous agent grants.",
    ),
    (
        "human.pause",
        "Pause agent activity",
        "Stop delegated activity without weakening signature requirements.",
    ),
    (
        "human.resume",
        "Resume agent activity",
        "Allow an otherwise valid delegation to be used again.",
    ),
    (
        "agent.transfer",
        "Agent payment",
        "The agent signs with its own keys within the human's scope and budget.",
    ),
    (
        "agent.tool-call",
        "Agent tool request",
        "Run a fixed local report simulation under a signed delegation.",
    ),
];

struct Agent {
    provider: RustCryptoProvider,
    keys: Keys,
    trust: Trust,
    state: State,
}
struct Pending {
    operation: String,
    amount: u64,
    target: String,
    envelope: Authorization,
    next: Keys,
    before: State,
    trust: Trust,
    phase: &'static str,
    confirmation: String,
    approval_until_ms: u64,
    approval_deadline: Instant,
    signed: Option<v2::Signed>,
    started: Instant,
}
#[derive(Clone)]
struct Grant {
    artifact: v2::Signed,
    trust: Trust,
    before: State,
    expires_at_ms: u64,
    revision: u64,
    remaining: u64,
    tool_calls: u64,
    revoked: bool,
}
#[derive(Clone)]
struct Business {
    balance: u64,
    received: u64,
    documents: BTreeSet<String>,
    credentials: BTreeMap<String, bool>,
    access: BTreeMap<String, bool>,
    grant: Option<Grant>,
    paused: bool,
    revision: u64,
    payment_limit: u64,
    reports: u64,
}

/// Shared human authority, separate agent authority and optional DeRec path.
/// Public outputs contain only generated application data and public digests.
pub struct Demo {
    owner: Prototype,
    agent: Agent,
    business: Business,
    pending: Option<Pending>,
    receipts: Vec<Value>,
    events: Vec<Value>,
    rejection_checks: Vec<Value>,
    last: Option<(v2::Signed, Trust, State)>,
}
impl Demo {
    /// Generate disposable identities; agent uses single-family Standard with
    /// explicit human-signed host policy, never a claim of two-family actions.
    pub fn new(profile: v2::Profile) -> Result<Self, Error> {
        let mut owner = Prototype::new(profile)?;
        owner.trust.purpose = "application-action".into();
        let provider = RustCryptoProvider::new();
        let agent_keys = keys(&provider, v2::Profile::Standard)?;
        let identity = format!("ark30:demo:agent:{}", hex(&random_array::<8>()?)).into_bytes();
        let policy_id = hash_parts(&[
            b"ARK30/DEMO/AGENT-POLICY/v1",
            &owner.trust.policy_id,
            &identity,
        ]);
        let trust = Trust {
            domain: owner.trust.domain.clone(),
            network: owner.trust.network.clone(),
            purpose: "agent-action".into(),
            identity,
            policy_id,
            profile: v2::Profile::Standard,
            policy_version: 1,
            recovery_binding: None,
        };
        let state = State {
            key_epoch: 0,
            sequence: 0,
            recovery_epoch: 0,
            commitment: v2::commitment(&agent_keys.public, &agent_keys.salt, 0, &policy_id)?,
        };
        Ok(Self {
            owner,
            agent: Agent {
                provider,
                keys: agent_keys,
                trust,
                state,
            },
            business: Business {
                balance: 1000,
                received: 0,
                documents: BTreeSet::new(),
                credentials: BTreeMap::new(),
                access: BTreeMap::new(),
                grant: None,
                paused: false,
                revision: 1,
                payment_limit: 500,
                reports: 0,
            },
            pending: None,
            receipts: vec![],
            events: vec![],
            rejection_checks: vec![],
            last: None,
        })
    }
    /// Existing recovery path uses the same human commitment as transactions.
    pub async fn step(&mut self, action: Action) -> Result<Value, Error> {
        if self.pending.is_some() {
            return Err(Error::Phase);
        }
        if action == Action::Protect && self.owner.phase == Phase::Paired {
            self.owner.capsule = Some(self.owner.capsule.as_ref().ok_or(Error::Phase)?.renewed(
                self.owner.state.recovery_epoch,
                self.owner.state.key_epoch,
                ms()?,
            )?);
        }
        self.owner.step(action).await?;
        if matches!(action, Action::LoseDevice | Action::RotateAfterRecovery) {
            if let Some(grant) = &mut self.business.grant {
                grant.revoked = true;
            }
        }
        self.event(
            action.name(),
            "DeRec path completed on the shared human identity.",
        )?;
        Ok(self.status())
    }
    fn business_status(&self) -> Value {
        let b = &self.business;
        json!({"balance":b.balance,"recipient_balance":b.received,"documents":b.documents,
            "credentials":b.credentials,"access":b.access,"paused":b.paused,"policy_revision":b.revision,
            "payment_limit":b.payment_limit,"reports_created":b.reports,
            "delegation":b.grant.as_ref().map(|g|json!({"active":!g.revoked && !b.paused && g.expires_at_ms > ms().unwrap_or(u64::MAX),
                "revoked":g.revoked,"expires_at_ms":g.expires_at_ms,"remaining_budget":g.remaining,"per_payment_limit":100,
                "remaining_tool_calls":g.tool_calls,"recipient":"demo-recipient","tool":"demo-report",
                "policy_revision":g.revision,"grant_id":Authorization::decode(&g.artifact.envelope).ok().and_then(|a|a.id().ok()).map(|id|hex(&id))}))})
    }
    /// Snapshot is explanatory only; no raw signatures, salts or custody values.
    pub fn status(&self) -> Value {
        let mut value = self.owner.status();
        if !self.receipts.is_empty() {
            value["ledger"]["offchain_verified"] = json!(true);
        }
        let pending = self.pending.as_ref().map(|p| {
            json!({"request_id":p.envelope.id().ok().map(|id|hex(&id)),"phase":p.phase,"operation":p.operation,
                "actor":if p.operation.starts_with("agent.") {"agent"} else {"human"},"amount":p.amount,"target":p.target,
                "confirmation":p.confirmation,"approval_until_ms":p.approval_until_ms,"expires_at_ms":p.envelope.expires_at_ms,
                "action_binding":hex(&p.envelope.action_binding.0),"policy_id":hex(&p.trust.policy_id),"identity":String::from_utf8_lossy(&p.trust.identity),
                "key_epoch":p.before.key_epoch,"sequence":p.before.sequence,"recovery_epoch":p.before.recovery_epoch,
                "current_commitment":hex(&p.before.commitment),"next_commitment":hex(&p.envelope.next_commitment),
                "domain":p.envelope.domain,"network":p.envelope.network,"purpose":p.envelope.purpose,
                "canonical_action_hex":hex(&p.envelope.operation_context),"canonical_envelope_bytes":p.envelope.encode().ok().map(|e|e.len()),
                "signature_bytes":p.signed.as_ref().map(|s|s.signatures.entries.iter().map(|e|e.signature.len()).sum::<usize>()),
                "algorithms":p.envelope.algorithms.iter().map(|a|a.wire_id()).collect::<Vec<_>>()})
        });
        value["demo"] = json!({"schema":"ark30.application-demo/v1","human_authority_available":self.owner.current_keys.is_some(),
            "agent":{"identity":String::from_utf8_lossy(&self.agent.trust.identity),"profile":"Standard","key_epoch":self.agent.state.key_epoch,
                "sequence":self.agent.state.sequence,"commitment":hex(&self.agent.state.commitment),"single_family":true},
            "business":self.business_status(),"pending":pending,"receipts":self.receipts,"events":self.events,"rejection_checks":self.rejection_checks,
            "catalog":OPERATIONS.iter().map(|(id,title,explanation)|json!({"id":id,"title":title,"explanation":explanation})).collect::<Vec<_>>(),
            "host":"simulated atomic in-memory application","normative_application_schema":false,"human_authentication":"typed demo decision, not proof of human presence",
            "available_commands":if self.pending.is_some() {vec!["approve","deny","sign","verify","execute","cancel"]} else {vec!["prepare","test-rejections"]}});
        value
    }
    fn event(&mut self, stage: &str, explanation: &str) -> Result<(), Error> {
        if self.events.len() == 96 {
            self.events.remove(0);
        }
        self.events
            .push(json!({"stage":stage,"explanation":explanation,"completed_at_ms":ms()?}));
        Ok(())
    }
    fn is_agent(p: &Pending) -> bool {
        p.operation.starts_with("agent.")
    }
    fn context(&self, agent: bool) -> Result<(&RustCryptoProvider, &Keys, &Trust, &State), Error> {
        if agent {
            Ok((
                &self.agent.provider,
                &self.agent.keys,
                &self.agent.trust,
                &self.agent.state,
            ))
        } else {
            Ok((
                &self.owner.provider,
                self.owner.current_keys.as_ref().ok_or(Error::Phase)?,
                &self.owner.trust,
                &self.owner.state,
            ))
        }
    }
    fn clear_pending(&mut self) -> Result<(), Error> {
        if let Some(p) = self.pending.take() {
            let provider = if Self::is_agent(&p) {
                &self.agent.provider
            } else {
                &self.owner.provider
            };
            for h in &p.next.handles {
                provider.retire(h)?;
            }
        }
        Ok(())
    }
    fn permission_explanation(&self, p: &Pending, now: u64) -> &'static str {
        if self.owner.current_keys.is_none() {
            return "The human's signing authority is unavailable. Recover and establish fresh authority before acting.";
        }
        let Some(g) = &self.business.grant else {
            return "No human-signed delegation exists for this agent. Create a delegation before requesting permission.";
        };
        if g.revoked {
            return "The human revoked this delegation. Valid agent signatures cannot restore a revoked permission.";
        }
        if self.business.paused {
            return "The human paused agent activity. Resume activity before using a current delegation.";
        }
        if now >= g.expires_at_ms {
            return "The delegation expired. The human must approve a new delegation.";
        }
        if g.revision != self.business.revision {
            return "The delegation belongs to an older application policy revision. A new delegation is required.";
        }
        if p.operation == "agent.transfer" {
            if p.target != "demo-recipient" {
                return "The recipient is outside the delegation. Only demo-recipient is permitted.";
            }
            if p.amount > 100 {
                return "The payment exceeds the delegation's 100-unit per-payment limit.";
            }
            if p.amount > g.remaining {
                return "The payment exceeds the delegation's remaining total budget.";
            }
            if p.amount > self.business.balance {
                return "The simulated balance is insufficient for this payment.";
            }
            if p.amount > self.business.payment_limit {
                return "The payment exceeds the current application policy limit.";
            }
        }
        if p.operation == "agent.tool-call" {
            if p.target != "demo-report" {
                return "The requested tool is outside the delegation. Only demo-report is permitted.";
            }
            if g.tool_calls == 0 {
                return "The delegation's three tool calls have been used. A new delegation is required.";
            }
        }
        "Permission verification rejected this request. No signature or business effect was produced."
    }
    fn permitted(&self, p: &Pending, now: u64) -> Result<(), Error> {
        self.permitted_current(p, now)?;
        if Self::is_agent(p) {
            let g = self.business.grant.as_ref().ok_or(Error::Authorization)?;
            // Verify the actual historical grant at its pinned acceptance
            // checkpoint once. Current permission remains a separate check.
            let envelope = Authorization::decode(&g.artifact.envelope)?;
            v2::verify(
                &g.artifact,
                &g.trust,
                &g.before,
                envelope.issued_at_ms,
                &RustCryptoProvider::new(),
            )?;
        }
        Ok(())
    }
    fn permitted_current(&self, p: &Pending, now: u64) -> Result<(), Error> {
        if !Self::is_agent(p) {
            if self.owner.current_keys.is_none() {
                return Err(Error::Phase);
            }
            if p.operation == "human.transfer"
                && (p.amount > self.business.payment_limit || p.amount > self.business.balance)
            {
                return Err(Error::Authorization);
            }
            if p.operation == "human.credential-revoke"
                && self.business.credentials.get(&p.target) != Some(&true)
            {
                return Err(Error::Authorization);
            }
            if p.operation == "human.access-revoke"
                && self.business.access.get(&p.target) != Some(&true)
            {
                return Err(Error::Authorization);
            }
            return Ok(());
        }
        let g = self.business.grant.as_ref().ok_or(Error::Authorization)?;
        if g.revoked
            || self.business.paused
            || now >= g.expires_at_ms
            || g.revision != self.business.revision
            || self.owner.current_keys.is_none()
        {
            return Err(Error::Authorization);
        }
        if p.operation == "agent.transfer"
            && (p.target != "demo-recipient"
                || p.amount > 100
                || p.amount > g.remaining
                || p.amount > self.business.balance
                || p.amount > self.business.payment_limit)
        {
            return Err(Error::Authorization);
        }
        if p.operation == "agent.tool-call" && (p.target != "demo-report" || g.tool_calls == 0) {
            return Err(Error::Authorization);
        }
        Ok(())
    }
    fn prepare(&mut self, r: &DemoRequest) -> Result<(), Error> {
        if self.pending.is_some() || self.receipts.len() >= 48 {
            return Err(Error::Phase);
        }
        let operation = r.operation.as_deref().ok_or(Error::Phase)?;
        if !OPERATIONS.iter().any(|(id, _, _)| *id == operation) {
            return Err(Error::Phase);
        }
        let payment = operation.ends_with(".transfer");
        let amount = if payment {
            r.amount
                .filter(|v| *v > 0 && *v <= 1000)
                .ok_or(Error::Authorization)?
        } else {
            0
        };
        if !payment && r.amount.is_some_and(|v| v != 0) {
            return Err(Error::Authorization);
        }
        let target = r.target.as_deref().unwrap_or("demo-recipient");
        if target.is_empty()
            || target.len() > 96
            || !target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        {
            return Err(Error::Authorization);
        }
        let agent = operation.starts_with("agent.");
        let (provider, _, trust, state) = self.context(agent)?;
        let now = ms()?;
        let mut payload = vec![
            (0, Cbor::Text("ARK30/DEMO/ACTION/v1".into())),
            (1, Cbor::Text(operation.into())),
            (2, Cbor::Unsigned(amount)),
            (3, Cbor::Text(target.into())),
            (4, Cbor::Unsigned(self.business.revision)),
            (5, Cbor::Text(if agent { "agent" } else { "human" }.into())),
        ];
        if operation == "human.agent-delegate" {
            payload.push((6, Cbor::Bytes(self.agent.trust.identity.clone())));
            payload.push((7, Cbor::Bytes(self.agent.trust.policy_id.to_vec())));
            payload.push((8, Cbor::Bytes(self.agent.state.commitment.to_vec())));
            payload.push((9, Cbor::Unsigned(now + 300_000)));
            payload.push((10, Cbor::Unsigned(200)));
            payload.push((11, Cbor::Unsigned(100)));
            payload.push((12, Cbor::Text("demo-recipient".into())));
            payload.push((13, Cbor::Text("demo-report".into())));
            payload.push((14, Cbor::Unsigned(3)));
        } else if operation == "human.document-sign" {
            payload.push((
                6,
                Cbor::Bytes(hash_parts(&[b"ARK30/DEMO/DOCUMENT/v1", target.as_bytes()]).to_vec()),
            ));
        } else if operation == "human.policy-tighten" {
            payload.push((6, Cbor::Unsigned(150)));
            payload.push((7, Cbor::Unsigned(self.business.revision + 1)));
        }
        let action = ark30_codec::encode(&Cbor::Map(payload)).map_err(|_| Error::Authorization)?;
        let next = keys(provider, trust.profile)?;
        let mut extensions = BTreeMap::new();
        extensions.insert(
            v2::POLICY_EXTENSION.into(),
            Extension {
                mandatory: true,
                bytes: ark30_codec::encode(&Cbor::Unsigned(trust.policy_version))
                    .map_err(|_| Error::Authorization)?,
            },
        );
        if let Some(binding) = &trust.recovery_binding {
            extensions.insert(
                v2::RECOVERY_EXTENSION.into(),
                Extension {
                    mandatory: true,
                    bytes: binding.encode()?,
                },
            );
        }
        let envelope = Authorization {
            domain: trust.domain.clone(),
            network: trust.network.clone(),
            purpose: trust.purpose.clone(),
            identity: trust.identity.clone(),
            policy_id: trust.policy_id,
            key_epoch: state.key_epoch,
            sequence: state.sequence,
            nonce: random_array()?,
            issued_at_ms: now,
            expires_at_ms: now + 600_000,
            operation: operation.into(),
            operation_context: action.clone(),
            action_binding: ActionBinding::for_action(&action),
            current_commitment: state.commitment,
            next_commitment: v2::commitment(
                &next.public,
                &next.salt,
                state.key_epoch + 1,
                &trust.policy_id,
            )?,
            algorithms: trust.profile.algorithms().to_vec(),
            recovery_epoch: state.recovery_epoch,
            extensions,
        };
        let confirmation = format!(
            "APPROVE {} {} {}",
            operation.to_uppercase(),
            if payment {
                amount.to_string()
            } else {
                "REQUEST".into()
            },
            target
        );
        let p = Pending {
            operation: operation.into(),
            amount,
            target: target.into(),
            envelope,
            next,
            before: state.clone(),
            trust: trust.clone(),
            phase: "prepared",
            confirmation,
            approval_until_ms: now + 120_000,
            approval_deadline: Instant::now() + std::time::Duration::from_secs(120),
            signed: None,
            started: Instant::now(),
        };
        // Show disallowed agent proposals in the UI, then reject them at the
        // explicit policy decision. Human preparations must obey business limits.
        if !agent && self.permitted(&p, now).is_err() {
            for h in &p.next.handles {
                provider.retire(h)?;
            }
            return Err(Error::Authorization);
        }
        self.pending = Some(p);
        self.event("prepare","Exact action, actor, current state and next commitment prepared. Nothing has been signed or executed.")
    }
    /// Execute one explicit lifecycle command under the caller's single job lock.
    pub fn transaction(&mut self, r: DemoRequest) -> Result<Value, Error> {
        if r.profile != self.owner.profile.name() {
            return Err(Error::Phase);
        }
        match r.command.as_str() {
            "prepare" => {
                if r.request_id.is_some() || r.confirmation.is_some() {
                    return Err(Error::Phase);
                }
                self.prepare(&r)?;
            }
            "test-rejections" => {
                if self.pending.is_some()
                    || r.operation.is_some()
                    || r.amount.is_some()
                    || r.target.is_some()
                    || r.request_id.is_some()
                    || r.confirmation.is_some()
                {
                    return Err(Error::Phase);
                }
                self.test_rejections()?;
            }
            command => {
                if r.operation.is_some() || r.amount.is_some() || r.target.is_some() {
                    return Err(Error::Phase);
                }
                let id = r.request_id.as_deref().ok_or(Error::Phase)?;
                if command != "approve" && r.confirmation.is_some() {
                    return Err(Error::Phase);
                }
                if command == "execute"
                    && self.pending.is_none()
                    && self
                        .receipts
                        .iter()
                        .any(|v| v["request_id"].as_str() == Some(id))
                {
                    // Idempotent observation of the original accepted effect.
                    return Ok(self.status());
                }
                let p = self.pending.as_ref().ok_or(Error::Phase)?;
                if hex(&p.envelope.id()?) != id {
                    return Err(Error::Phase);
                }
                match command {
                    "cancel" | "deny" => {
                        self.clear_pending()?;
                        self.event(
                            command,
                            "Request discarded. No action accepted and no key checkpoint advanced.",
                        )?;
                    }
                    "approve" => {
                        if p.phase != "prepared" {
                            return Err(Error::Phase);
                        }
                        let now = ms()?;
                        if Instant::now() >= p.approval_deadline
                            || now >= p.approval_until_ms
                            || (!Self::is_agent(p)
                                && r.confirmation.as_deref() != Some(&p.confirmation))
                        {
                            return Err(Error::Authorization);
                        }
                        if self.permitted(p, now).is_err() {
                            let explanation = self.permission_explanation(p, now);
                            self.event("policy-blocked", explanation)?;
                            return Err(Error::Authorization);
                        }
                        self.pending.as_mut().ok_or(Error::Phase)?.phase = "approved";
                        self.event("approve","Exact human decision or current delegated policy accepted for this request only.")?;
                    }
                    "sign" => {
                        if p.phase != "approved"
                            || Instant::now() >= p.approval_deadline
                            || ms()? >= p.approval_until_ms
                        {
                            return Err(Error::Phase);
                        }
                        self.permitted(p, ms()?)?;
                        let (provider, current, _, state) = self.context(Self::is_agent(p))?;
                        if *state != p.before {
                            return Err(Error::Phase);
                        }
                        let signed = v2::Signed {
                            envelope: p.envelope.encode()?,
                            public_keys: current.public.clone(),
                            salt: current.salt,
                            signatures: sign(provider, current, &p.envelope.signing_bytes()?)?,
                        };
                        let p = self.pending.as_mut().ok_or(Error::Phase)?;
                        p.signed = Some(signed);
                        p.phase = "signed";
                        self.event("sign","All required algorithms signed identical canonical bytes with actual generated PQ keys.")?;
                    }
                    "verify" => {
                        if p.phase != "signed" {
                            return Err(Error::Phase);
                        }
                        let (_, _, trust, state) = self.context(Self::is_agent(p))?;
                        v2::verify(
                            p.signed.as_ref().ok_or(Error::Phase)?,
                            trust,
                            state,
                            ms()?,
                            &RustCryptoProvider::new(),
                        )?;
                        self.permitted(p, ms()?)?;
                        self.pending.as_mut().ok_or(Error::Phase)?.phase = "verified";
                        self.event("verify","Independent verifier checked canonical bytes, exact scope, every mandatory signature, expiry and current checkpoint.")?;
                    }
                    "execute" => {
                        if p.phase != "verified" {
                            return Err(Error::Phase);
                        }
                        self.execute()?;
                    }
                    _ => return Err(Error::Phase),
                }
            }
        }
        Ok(self.status())
    }
    fn execute(&mut self) -> Result<(), Error> {
        self.execute_with_clock(ms)
    }
    // Only internal tests substitute the trusted clock. Commands never accept
    // a caller-supplied timestamp or skip current permission verification.
    fn execute_with_clock(
        &mut self,
        mut clock: impl FnMut() -> Result<u64, Error>,
    ) -> Result<(), Error> {
        let p = self.pending.as_ref().ok_or(Error::Phase)?;
        self.permitted(p, clock()?)?;
        let agent = Self::is_agent(p);
        let (_, _, trust, state) = self.context(agent)?;
        let signed = p.signed.as_ref().ok_or(Error::Phase)?;
        // Do not trust the previous verification result: expiry/current state
        // and current application permission are rechecked at acceptance.
        let verified = v2::verify(signed, trust, state, clock()?, &RustCryptoProvider::new())?;
        let validity = (
            verified.envelope().issued_at_ms,
            verified.envelope().expires_at_ms,
        );
        let mut after = self.business.clone();
        match p.operation.as_str() {
            "human.transfer" | "agent.transfer" => {
                after.balance = after
                    .balance
                    .checked_sub(p.amount)
                    .ok_or(Error::Authorization)?;
                after.received = after
                    .received
                    .checked_add(p.amount)
                    .ok_or(Error::Authorization)?;
                if agent {
                    after.grant.as_mut().ok_or(Error::Authorization)?.remaining -= p.amount;
                }
            }
            "human.document-sign" => {
                after.documents.insert(p.target.clone());
            }
            "human.credential-issue" => {
                after.credentials.insert(p.target.clone(), true);
            }
            "human.credential-revoke" => {
                after.credentials.insert(p.target.clone(), false);
            }
            "human.access-grant" => {
                after.access.insert(p.target.clone(), true);
            }
            "human.access-revoke" => {
                after.access.insert(p.target.clone(), false);
            }
            "human.agent-delegate" => {
                after.grant = Some(Grant {
                    artifact: signed.clone(),
                    trust: p.trust.clone(),
                    before: p.before.clone(),
                    expires_at_ms: p.envelope.issued_at_ms + 300_000,
                    revision: after.revision,
                    remaining: 200,
                    tool_calls: 3,
                    revoked: false,
                });
            }
            "human.agent-revoke" => {
                if let Some(g) = &mut after.grant {
                    g.revoked = true;
                }
            }
            "human.policy-tighten" => {
                after.payment_limit = 150;
                after.revision += 1;
                if let Some(g) = &mut after.grant {
                    g.revoked = true;
                }
            }
            "human.pause" => after.paused = true,
            "human.resume" => after.paused = false,
            "human.key-rotate" => {}
            "agent.tool-call" => {
                after.reports += 1;
                after.grant.as_mut().ok_or(Error::Authorization)?.tool_calls -= 1;
            }
            _ => return Err(Error::Phase),
        }
        let before_business = self.business_status();
        let artifact = signed.clone();
        let artifact_bytes = artifact.encode()?;
        let request_id = hex(&p.envelope.id()?);
        let mut after_state = state.clone();
        verified.apply(&mut after_state)?;
        let signature_sizes = artifact
            .signatures
            .entries
            .iter()
            .map(|s| json!({"algorithm_id":s.algorithm.wire_id(),"bytes":s.signature.len()}))
            .collect::<Vec<_>>();
        // Stage every fallible validation/encoding before changing the business
        // checkpoint. Provider retirement failure leaves no accepted effect.
        let (provider, current, _, _) = self.context(agent)?;
        // Verification and staging can cross an expiry boundary. Establish the
        // logical acceptance time after that work and recheck live permission
        // without repeating either PQ signature verification.
        let accepted_at = clock()?;
        if accepted_at < validity.0 || accepted_at >= validity.1 {
            return Err(Error::Authorization);
        }
        self.permitted_current(p, accepted_at)?;
        for handle in &current.handles {
            provider.retire(handle)?;
        }
        let p = self.pending.take().ok_or(Error::Phase)?;
        // Exclusive Demo ownership supplies the simulated host's atomic
        // acceptance boundary. No external adapter or network call occurs here.
        if agent {
            self.agent.state = after_state;
            self.agent.keys = p.next;
        } else {
            self.owner.state = after_state;
            self.owner.current_keys = Some(p.next);
            self.owner.backup_degraded = true;
            self.owner.last_artifact = Some(artifact.clone());
        }
        self.business = after;
        self.receipts.push(json!({"request_id":request_id,"operation":p.operation,"actor":if agent {"agent"} else {"human"},
            "amount":p.amount,"target":p.target,"accepted_at_ms":accepted_at,"duration_ms":p.started.elapsed().as_millis() as u64,
            "before_key_epoch":p.before.key_epoch,"after_key_epoch":if agent {self.agent.state.key_epoch} else {self.owner.state.key_epoch},
            "action_binding":hex(&p.envelope.action_binding.0),"artifact_digest":hex(&hash_parts(&[&artifact_bytes])),"artifact_bytes":artifact_bytes.len(),
            "signature_sizes":signature_sizes,"before":before_business,"after":self.business_status(),"offchain_verified":true,
            "application_accepted":true,"chain_enforced":false,"native_asset_transfer":false}));
        self.last = Some((artifact, p.trust, p.before));
        if self.events.len() == 96 {
            self.events.remove(0);
        }
        self.events.push(json!({"stage":"execute","completed_at_ms":accepted_at,
            "explanation":"Simulated host accepted the business effect and key checkpoint together. Old keys retired; replay cannot repeat the effect."}));
        Ok(())
    }
    fn test_rejections(&mut self) -> Result<(), Error> {
        let (signed, trust, before) = self.last.as_ref().ok_or(Error::Phase)?;
        let e = Authorization::decode(&signed.envelope)?;
        let verifier = RustCryptoProvider::new();
        let mut checks = vec![];
        let mut record = |name: &str, passed: bool, explanation: &str| {
            checks.push(json!({"name":name,"passed":passed,"explanation":explanation}))
        };
        record(
            "original-at-historical-checkpoint",
            v2::verify(signed, trust, before, e.issued_at_ms, &verifier).is_ok(),
            "An original receipt still verifies at its recorded historical checkpoint.",
        );
        let mut changed = signed.clone();
        let mut changed_e = e.clone();
        changed_e.operation_context.push(0);
        changed_e.action_binding = ActionBinding::for_action(&changed_e.operation_context);
        changed.envelope = changed_e.encode()?;
        record(
            "changed-action",
            v2::verify(&changed, trust, before, e.issued_at_ms, &verifier).is_err(),
            "Changed action bytes cannot borrow the original signatures.",
        );
        let mut stripped = signed.clone();
        stripped.signatures.entries.pop();
        record(
            "missing-signature",
            v2::verify(&stripped, trust, before, e.issued_at_ms, &verifier).is_err(),
            "Every mandatory signature is required, including Standard's sole signature.",
        );
        let mut scope = trust.clone();
        scope.network = "simulated:other".into();
        record(
            "wrong-network",
            v2::verify(signed, &scope, before, e.issued_at_ms, &verifier).is_err(),
            "A valid request for another network is rejected.",
        );
        let mut identity = trust.clone();
        identity.identity = b"other-identity".to_vec();
        record(
            "wrong-identity",
            v2::verify(signed, &identity, before, e.issued_at_ms, &verifier).is_err(),
            "A human signature cannot be presented as an agent's identity.",
        );
        let mut policy = trust.clone();
        policy.policy_version += 1;
        record(
            "policy-rollback",
            v2::verify(signed, &policy, before, e.issued_at_ms, &verifier).is_err(),
            "The policy version must match the verifier's pinned trust.",
        );
        record(
            "expired-request",
            v2::verify(signed, trust, before, e.expires_at_ms, &verifier).is_err(),
            "A correctly signed request expires at the end of its validity window.",
        );
        let state = if e.operation.starts_with("agent.") {
            &self.agent.state
        } else {
            &self.owner.state
        };
        record(
            "replay",
            v2::verify(signed, trust, state, e.issued_at_ms, &verifier).is_err(),
            "The already accepted request cannot advance the current checkpoint twice.",
        );
        let mut advanced = before.clone();
        advanced.sequence += 1;
        if let Ok(v) = v2::verify(signed, trust, before, e.issued_at_ms, &verifier) {
            record(
                "stale-acceptance",
                v.apply(&mut advanced).is_err(),
                "A verified transition cannot apply to a different state.",
            );
        }
        self.rejection_checks = checks;
        self.event("test-rejections","Ran real verifier and compare-and-swap rejection checks against the last accepted artifact; no business state changed.")
    }
}
impl Drop for Demo {
    fn drop(&mut self) {
        let _ = self.clear_pending();
    }
}

#[cfg(test)]
mod acceptance_tests {
    use super::*;
    fn command(d: &mut Demo, command: &str, operation: Option<&str>) -> Result<Value, Error> {
        let p = d.status()["demo"]["pending"].clone();
        d.transaction(DemoRequest {
            command: command.into(),
            profile: "Standard".into(),
            operation: operation.map(str::to_owned),
            amount: operation.map(|op| if op.ends_with(".transfer") { 25 } else { 0 }),
            target: operation.map(|_| "demo-recipient".into()),
            request_id: if operation.is_none() {
                p["request_id"].as_str().map(str::to_owned)
            } else {
                None
            },
            confirmation: if command == "approve" && p["actor"] == "human" {
                p["confirmation"].as_str().map(str::to_owned)
            } else {
                None
            },
        })
    }
    fn delegate(d: &mut Demo) {
        command(d, "prepare", Some("human.agent-delegate")).unwrap();
        for step in ["approve", "sign", "verify", "execute"] {
            command(d, step, None).unwrap();
        }
    }
    fn verified_request(d: &mut Demo, operation: &str) {
        command(d, "prepare", Some(operation)).unwrap();
        for step in ["approve", "sign", "verify"] {
            command(d, step, None).unwrap();
        }
    }
    fn current_keys_remain_usable(provider: &RustCryptoProvider, keys: &Keys) {
        let message = b"ARK30/DEMO/REFUSED-ACCEPTANCE-KEY-CHECK";
        let signatures = sign(provider, keys, message).unwrap();
        let verifier = RustCryptoProvider::new();
        for (public, signature) in keys.public.entries.iter().zip(&signatures.entries) {
            verifier
                .verify(
                    public.algorithm,
                    &public.public_key,
                    message,
                    &signature.signature,
                )
                .unwrap();
        }
    }
    fn reject_at_acceptance_without_effect(d: &mut Demo, times: [u64; 3]) {
        let owner_before = d.owner.state.clone();
        let agent_before = d.agent.state.clone();
        let business_before = d.business_status();
        let receipts_before = d.receipts.clone();
        let events_before = d.events.clone();
        let pending_before = d.status()["demo"]["pending"].clone();
        let mut clock = times.into_iter();
        assert!(matches!(
            d.execute_with_clock(|| Ok(clock.next().unwrap())),
            Err(Error::Authorization)
        ));
        assert!(
            clock.next().is_none(),
            "acceptance must use all three trusted timestamps"
        );
        assert_eq!(d.owner.state, owner_before);
        assert_eq!(d.agent.state, agent_before);
        assert_eq!(d.business_status(), business_before);
        assert_eq!(d.receipts, receipts_before);
        assert_eq!(d.events, events_before);
        assert_eq!(d.status()["demo"]["pending"], pending_before);
        assert_eq!(d.pending.as_ref().unwrap().phase, "verified");
        current_keys_remain_usable(&d.owner.provider, d.owner.current_keys.as_ref().unwrap());
        current_keys_remain_usable(&d.agent.provider, &d.agent.keys);
    }
    #[test]
    fn action_expiring_during_verification_and_staging_cannot_be_accepted() {
        let mut d = Demo::new(v2::Profile::Standard).unwrap();
        verified_request(&mut d, "human.transfer");
        let expiry = d.pending.as_ref().unwrap().envelope.expires_at_ms;
        // All initial checks are inside the interval; staging finishes exactly
        // at its exclusive end. No sleep or public clock control is involved.
        reject_at_acceptance_without_effect(&mut d, [expiry - 2, expiry - 1, expiry]);
    }
    #[test]
    fn delegation_expiring_during_staging_cannot_consume_agent_budget() {
        let mut d = Demo::new(v2::Profile::Standard).unwrap();
        delegate(&mut d);
        verified_request(&mut d, "agent.transfer");
        let expiry = d.business.grant.as_ref().unwrap().expires_at_ms;
        assert!(expiry < d.pending.as_ref().unwrap().envelope.expires_at_ms);
        reject_at_acceptance_without_effect(&mut d, [expiry - 2, expiry - 1, expiry]);
        assert_eq!(d.business.grant.as_ref().unwrap().remaining, 200);
        assert_eq!(d.business.grant.as_ref().unwrap().tool_calls, 3);
    }
    #[test]
    fn action_and_delegation_can_be_accepted_just_before_their_exclusive_expiry() {
        for agent in [false, true] {
            let mut d = Demo::new(v2::Profile::Standard).unwrap();
            if agent {
                delegate(&mut d);
            }
            verified_request(
                &mut d,
                if agent {
                    "agent.transfer"
                } else {
                    "human.transfer"
                },
            );
            let expiry = if agent {
                d.business.grant.as_ref().unwrap().expires_at_ms
            } else {
                d.pending.as_ref().unwrap().envelope.expires_at_ms
            };
            let owner_before = d.owner.state.key_epoch;
            let agent_before = d.agent.state.key_epoch;
            let receipts_before = d.receipts.len();
            let mut clock = [expiry - 3, expiry - 2, expiry - 1].into_iter();
            d.execute_with_clock(|| Ok(clock.next().unwrap())).unwrap();
            assert!(clock.next().is_none());
            assert_eq!(d.business.balance, 975);
            assert_eq!(d.business.received, 25);
            assert!(d.pending.is_none());
            assert_eq!(d.receipts.len(), receipts_before + 1);
            assert_eq!(d.receipts.last().unwrap()["accepted_at_ms"], expiry - 1);
            assert_eq!(d.owner.state.key_epoch, owner_before + u64::from(!agent));
            assert_eq!(d.agent.state.key_epoch, agent_before + u64::from(agent));
            if agent {
                assert_eq!(d.business.grant.as_ref().unwrap().remaining, 175);
                assert_eq!(d.business.grant.as_ref().unwrap().tool_calls, 3);
            }
        }
    }
    #[test]
    fn expired_approval_and_changed_permission_cannot_reach_acceptance() {
        let mut d = Demo::new(v2::Profile::Standard).unwrap();
        command(&mut d, "prepare", Some("human.transfer")).unwrap();
        d.pending.as_mut().unwrap().approval_deadline = Instant::now();
        assert!(command(&mut d, "approve", None).is_err());
        assert_eq!(d.owner.state.key_epoch, 0);
        command(&mut d, "cancel", None).unwrap();
        delegate(&mut d);
        command(&mut d, "prepare", Some("agent.transfer")).unwrap();
        command(&mut d, "approve", None).unwrap();
        d.business.grant.as_mut().unwrap().expires_at_ms = 0;
        assert!(command(&mut d, "sign", None).is_err());
        assert_eq!(d.business.balance, 1000);
        assert_eq!(d.agent.state.key_epoch, 0);
        command(&mut d, "cancel", None).unwrap();
        delegate(&mut d);
        command(&mut d, "prepare", Some("agent.transfer")).unwrap();
        for step in ["approve", "sign", "verify"] {
            command(&mut d, step, None).unwrap();
        }
        d.business.grant.as_mut().unwrap().revoked = true;
        assert!(command(&mut d, "execute", None).is_err());
        assert_eq!(d.business.balance, 1000);
        assert_eq!(d.agent.state.key_epoch, 0);
        assert_eq!(d.receipts.len(), 2);
    }
}
