//! Test real signatures and host effects, including permission/acceptance races.
use ark30_core::v2::Profile;
use ark30_derec::{Action, Demo, DemoRequest};
use serde_json::{Value, json};

fn command(d: &mut Demo, command: &str, extra: Value) -> Result<Value, ark30_derec::Error> {
    let status = d.status();
    let mut r = json!({"command":command,"profile":status["profile"]});
    if command != "prepare" && command != "test-rejections" {
        r["request_id"] = status["demo"]["pending"]["request_id"].clone();
    }
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    d.transaction(serde_json::from_value::<DemoRequest>(r).unwrap())
}
fn prepare(d: &mut Demo, operation: &str, amount: u64, target: &str) -> Value {
    command(
        d,
        "prepare",
        json!({"operation":operation,"amount":amount,"target":target}),
    )
    .unwrap()
}
fn finish(d: &mut Demo) {
    let pending = d.status()["demo"]["pending"].clone();
    let approval = if pending["actor"] == "human" {
        json!({"confirmation":pending["confirmation"]})
    } else {
        json!({})
    };
    command(d, "approve", approval).unwrap();
    for cmd in ["sign", "verify", "execute"] {
        command(d, cmd, json!({})).unwrap();
    }
}
fn action(d: &mut Demo, operation: &str, amount: u64, target: &str) {
    prepare(d, operation, amount, target);
    finish(d);
}

#[test]
fn fresh_accounts_are_distinct_and_cannot_approve_each_others_requests() {
    let mut first = Demo::new(Profile::Standard).unwrap();
    let mut second = Demo::new(Profile::Standard).unwrap();
    let first_identity = first.status()["identity"].clone();
    let second_identity = second.status()["identity"].clone();
    assert_ne!(first_identity, second_identity);
    let draft = prepare(&mut first, "human.transfer", 25, "demo-recipient");
    let first_request = draft["demo"]["pending"]["request_id"].clone();
    assert_eq!(draft["demo"]["pending"]["identity"], first_identity);
    finish(&mut first);
    assert_eq!(first.status()["identity"], first_identity);
    assert_eq!(second.status()["key_epoch"], 0);
    assert_eq!(second.status()["demo"]["business"]["balance"], 1000);
    assert!(
        second.status()["demo"]["receipts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let second_draft = prepare(&mut second, "human.transfer", 25, "demo-recipient");
    assert_eq!(second_draft["demo"]["pending"]["identity"], second_identity);
    assert!(command(&mut second, "approve", json!({"request_id":first_request,"confirmation":second_draft["demo"]["pending"]["confirmation"]})).is_err());
    assert_eq!(second.status()["demo"]["pending"]["phase"], "prepared");
    command(&mut second, "cancel", json!({})).unwrap();
    assert_eq!(second.status()["identity"], second_identity);
    assert_eq!(second.status()["demo"]["business"]["balance"], 1000);
}

#[test]
fn each_profile_uses_real_signatures_and_accepts_once() {
    for profile in [Profile::Standard, Profile::Protected, Profile::Root] {
        let mut d = Demo::new(profile).unwrap();
        let draft = prepare(&mut d, "human.transfer", 25, "demo-recipient");
        assert_eq!(draft["demo"]["business"]["balance"], 1000);
        assert!(command(&mut d, "sign", json!({})).is_err());
        assert!(command(&mut d, "approve", json!({"confirmation":"wrong"})).is_err());
        assert!(command(&mut d,"approve",json!({"request_id":"00".repeat(64),"confirmation":draft["demo"]["pending"]["confirmation"]})).is_err());
        let id = draft["demo"]["pending"]["request_id"].clone();
        finish(&mut d);
        let accepted = d.status();
        assert_eq!(accepted["demo"]["business"]["balance"], 975);
        assert_eq!(accepted["key_epoch"], 1);
        assert_eq!(accepted["ledger"]["offchain_verified"], true);
        assert_eq!(
            accepted["demo"]["receipts"][0]["signature_sizes"]
                .as_array()
                .unwrap()
                .len(),
            profile.algorithms().len()
        );
        let r = serde_json::from_value(
            json!({"command":"execute","profile":profile.name(),"request_id":id}),
        )
        .unwrap();
        assert_eq!(d.transaction(r).unwrap(), accepted);
        let tested = command(&mut d, "test-rejections", json!({})).unwrap();
        assert_eq!(tested["demo"]["business"], accepted["demo"]["business"]);
        let checks = tested["demo"]["rejection_checks"].as_array().unwrap();
        assert_eq!(checks.len(), 9);
        assert!(checks.iter().all(|c| c["passed"] == true));
    }
}
#[test]
fn agent_grants_scope_budget_revocation_pause_and_application_revision() {
    let mut d = Demo::new(Profile::Standard).unwrap();
    prepare(&mut d, "agent.transfer", 25, "demo-recipient");
    assert!(command(&mut d, "approve", json!({})).is_err());
    command(&mut d, "cancel", json!({})).unwrap();
    action(&mut d, "human.agent-delegate", 0, "demo-agent");
    for (amount, target) in [(101, "demo-recipient"), (25, "other-recipient")] {
        let draft = prepare(&mut d, "agent.transfer", amount, target);
        assert!(command(&mut d, "approve", json!({})).is_err());
        assert_eq!(d.status()["demo"]["business"], draft["demo"]["business"]);
        command(&mut d, "cancel", json!({})).unwrap();
    }
    let epoch = d.status()["key_epoch"].clone();
    action(&mut d, "agent.transfer", 100, "demo-recipient");
    assert_eq!(d.status()["key_epoch"], epoch);
    assert_eq!(d.status()["demo"]["agent"]["key_epoch"], 1);
    action(&mut d, "agent.transfer", 100, "demo-recipient");
    prepare(&mut d, "agent.transfer", 1, "demo-recipient");
    assert!(command(&mut d, "approve", json!({})).is_err());
    command(&mut d, "cancel", json!({})).unwrap();
    action(&mut d, "human.agent-delegate", 0, "demo-agent");
    prepare(&mut d, "agent.tool-call", 0, "other-tool");
    assert!(command(&mut d, "approve", json!({})).is_err());
    command(&mut d, "cancel", json!({})).unwrap();
    for _ in 0..3 {
        action(&mut d, "agent.tool-call", 0, "demo-report");
    }
    prepare(&mut d, "agent.tool-call", 0, "demo-report");
    assert!(command(&mut d, "approve", json!({})).is_err());
    command(&mut d, "cancel", json!({})).unwrap();
    action(&mut d, "human.pause", 0, "demo-agent");
    prepare(&mut d, "agent.transfer", 25, "demo-recipient");
    assert!(command(&mut d, "approve", json!({})).is_err());
    command(&mut d, "cancel", json!({})).unwrap();
    action(&mut d, "human.resume", 0, "demo-agent");
    action(&mut d, "agent.transfer", 25, "demo-recipient");
    action(&mut d, "human.agent-revoke", 0, "demo-agent");
    prepare(&mut d, "agent.transfer", 25, "demo-recipient");
    assert!(command(&mut d, "approve", json!({})).is_err());
    command(&mut d, "cancel", json!({})).unwrap();
    action(&mut d, "human.agent-delegate", 0, "demo-agent");
    action(&mut d, "human.policy-tighten", 0, "demo-policy");
    assert_eq!(d.status()["demo"]["business"]["policy_revision"], 2);
    assert_eq!(d.status()["demo"]["business"]["payment_limit"], 150);
    assert!(
        command(
            &mut d,
            "prepare",
            json!({"operation":"human.transfer","amount":151,"target":"demo-recipient"})
        )
        .is_err()
    );
    prepare(&mut d, "agent.transfer", 25, "demo-recipient");
    assert!(command(&mut d, "approve", json!({})).is_err());
}
#[test]
fn application_records_and_denied_actions_have_real_effect_boundaries() {
    let mut d = Demo::new(Profile::Standard).unwrap();
    let initial = d.status();
    prepare(&mut d, "human.transfer", 25, "demo-recipient");
    command(&mut d, "deny", json!({})).unwrap();
    assert_eq!(d.status()["demo"]["business"], initial["demo"]["business"]);
    assert_eq!(d.status()["key_epoch"], 0);
    for operation in [
        "human.document-sign",
        "human.credential-issue",
        "human.access-grant",
        "human.credential-revoke",
        "human.access-revoke",
        "human.key-rotate",
    ] {
        action(&mut d, operation, 0, "demo-record");
    }
    let status = d.status();
    assert_eq!(status["demo"]["business"]["documents"][0], "demo-record");
    assert_eq!(
        status["demo"]["business"]["credentials"]["demo-record"],
        false
    );
    assert_eq!(status["demo"]["business"]["access"]["demo-record"], false);
    assert_eq!(status["key_epoch"], 6);
    assert_eq!(status["demo"]["business"]["balance"], 1000);
}

#[tokio::test]
async fn recovery_restores_same_human_identity_but_does_not_restore_agent_permission() {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let mut d = Demo::new(Profile::Standard).unwrap();
        action(&mut d, "human.agent-delegate", 0, "demo-agent");
        let identity = d.status()["identity"].clone();
        prepare(&mut d, "human.transfer", 25, "demo-recipient");
        assert!(handle.block_on(d.step(Action::Pair)).is_err());
        command(&mut d, "cancel", json!({})).unwrap();
        for a in [Action::Pair, Action::Protect, Action::LoseDevice] {
            handle.block_on(d.step(a)).unwrap();
        }
        assert!(
            command(
                &mut d,
                "prepare",
                json!({"operation":"human.transfer","amount":25,"target":"demo-recipient"})
            )
            .is_err()
        );
        prepare(&mut d, "agent.transfer", 25, "demo-recipient");
        assert!(command(&mut d, "approve", json!({})).is_err());
        command(&mut d, "cancel", json!({})).unwrap();
        handle.block_on(d.step(Action::Recover)).unwrap();
        assert_eq!(d.status()["demo"]["human_authority_available"], false);
        for a in [Action::RotateAfterRecovery, Action::Reprotect] {
            handle.block_on(d.step(a)).unwrap();
        }
        assert_eq!(d.status()["identity"], identity);
        assert_eq!(
            d.status()["demo"]["business"]["delegation"]["revoked"],
            true
        );
        action(&mut d, "human.transfer", 25, "demo-recipient");
        assert_eq!(d.status()["demo"]["business"]["balance"], 975);
        assert_eq!(d.status()["recovery_epoch"], 1);
    })
    .await
    .unwrap();
}

/// The HOL article's supplier-payment walkthrough, on one disposable account.
#[tokio::test]
async fn lost_device_and_agent_revocation() {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let mut demo = Demo::new(Profile::Root).unwrap();
        let initial = demo.status();
        let identity = initial["identity"].as_str().unwrap();
        assert_eq!(initial["demo"]["business"]["balance"], 1000);

        action(&mut demo, "human.agent-delegate", 0, "demo-agent");
        action(&mut demo, "agent.transfer", 60, "demo-recipient");
        let paid = demo.status();
        let business = &paid["demo"]["business"];
        assert_eq!(business["balance"], 940);
        assert_eq!(business["delegation"]["remaining_budget"], 140);
        assert_eq!(business["delegation"]["active"], true);
        println!(
            "Agent paid 60. Balance {}, grant allowance remaining {}.",
            business["balance"], business["delegation"]["remaining_budget"]
        );

        action(&mut demo, "human.agent-revoke", 0, "demo-agent");
        let revoked = demo.status();
        assert_eq!(revoked["demo"]["business"]["delegation"]["revoked"], true);
        let history = revoked["demo"]["receipts"].as_array().unwrap();
        assert_eq!(history.len(), 3);
        for step in [
            Action::Pair,
            Action::Protect,
            Action::VerifyShares,
            Action::LoseDevice,
        ] {
            handle.block_on(demo.step(step)).unwrap();
        }
        let one = handle
            .block_on(demo.step(Action::RecoverOneHelper))
            .unwrap();
        assert_eq!(one["assertions"]["one_helper_cannot_recover"], true);
        let two = handle.block_on(demo.step(Action::Recover)).unwrap();
        assert_eq!(
            two["assertions"]["two_helpers_recover_with_third_offline"],
            true
        );
        assert_eq!(two["demo"]["human_authority_available"], false);
        assert_eq!(
            command(
                &mut demo,
                "prepare",
                json!({
                    "operation": "human.transfer",
                    "amount": 25,
                    "target": "demo-recipient"
                })
            ),
            Err(ark30_derec::Error::Phase)
        );
        println!(
            "One helper fell short. Two recovered the credential. Human signing still unavailable."
        );

        let rotated = handle
            .block_on(demo.step(Action::RotateAfterRecovery))
            .unwrap();
        assert_eq!(
            rotated["assertions"]["missing_recovery_quorum_rejected"],
            true
        );
        assert_eq!(
            rotated["assertions"]["historical_authorization_rejected_after_recovery"],
            true
        );
        assert_ne!(rotated["commitment"], revoked["commitment"]);
        assert_eq!(rotated["recovery_epoch"], 1);
        handle.block_on(demo.step(Action::Reprotect)).unwrap();

        prepare(&mut demo, "agent.transfer", 60, "demo-recipient");
        assert_eq!(
            command(&mut demo, "approve", json!({})),
            Err(ark30_derec::Error::Authorization)
        );
        let denied = demo.status();
        assert_eq!(denied["demo"]["business"], revoked["demo"]["business"]);
        assert_eq!(denied["demo"]["agent"], revoked["demo"]["agent"]);
        assert_eq!(denied["demo"]["human_authority_available"], true);
        assert_eq!(denied["demo"]["receipts"].as_array().unwrap(), history);
        command(&mut demo, "cancel", json!({})).unwrap();
        println!(
            "Fresh keys installed at recovery epoch {}. Agent's next 60 denied. Balance {}.",
            rotated["recovery_epoch"], denied["demo"]["business"]["balance"]
        );

        action(&mut demo, "human.transfer", 25, "demo-recipient");
        let final_state = demo.status();
        let receipts = final_state["demo"]["receipts"].as_array().unwrap();
        assert_eq!(final_state["identity"], identity);
        assert_eq!(receipts.len(), history.len() + 1);
        assert_eq!(&receipts[..history.len()], history.as_slice());
        assert_eq!(receipts[history.len()]["operation"], "human.transfer");
        assert_eq!(final_state["demo"]["business"]["balance"], 915);
        println!(
            "Owner paid 25 on {identity}. Balance {}. Prior receipts retained: {}.",
            final_state["demo"]["business"]["balance"],
            history.len()
        );
    })
    .await
    .unwrap();
}
