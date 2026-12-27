//! All HTTP methods are thin translations of the embedded host.
use super::{APPROVER, Settings, TENANT, VERSION, now};
use anyhow::Result;
use ark30_adaptive::{Profile, app::*, checked};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write, sync::Arc};
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    operation: String,
    schema_version: u32,
    resource: String,
    revision: String,
    effect: String,
    fields: BTreeMap<String, String>,
}
impl Record {
    pub(super) fn terms(self) -> Result<Terms, Error> {
        let revision: u64 = self.revision.parse().map_err(|_| Error::Rejected)?;
        if revision.to_string() != self.revision {
            return Err(Error::Rejected);
        }
        Ok(Terms {
            operation: self.operation,
            schema_version: self.schema_version,
            resource: self.resource,
            revision,
            effect: self.effect,
            fields: self.fields,
            profile: Profile::Classical,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    effect: String,
    request: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    request: String,
    proof: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Find {
    request: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    effect: String,
    reference: String,
    position: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pause {
    paused: bool,
    position: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upgrade {
    position: String,
    proof: String,
    signature: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    checked::decode(bytes).map_err(|_| Error::Rejected)
}

fn run(service: &Service, actor: &Actor, path: &str, body: &[u8]) -> Result<Value, Error> {
    let host = &service.host;
    let settings = &service.settings;
    let encode =
        |value: Result<String, serde_json::Error>| value.map_err(|_| Error::CommitUncertain);
    Ok(match path {
        "capabilities" => {
            let _: Empty = parse(body)?;
            json!({"code":"Ready","version":VERSION,"protocol":ark30_adaptive::PROTOCOL,
                "mode":"sandbox","profile":"classical",
                "operations":settings.specs.iter().map(|s| &s.operation).collect::<Vec<_>>()})
        }
        "register" => {
            let record: Record = parse(body)?;
            let effect = host.register(actor, record.terms()?)?;
            json!({"code":"Registered","effect":effect})
        }
        "prepare" => {
            let input: Prepare = parse(body)?;
            let review = host.prepare(actor, &input.effect, &input.request, now())?;
            json!({"code":"Prepared","review":encode(serde_json::to_string(&review))?})
        }
        "observe" => {
            let input: Submit = parse(body)?;
            let proof = checked::proof(input.proof.as_bytes()).map_err(|_| Error::Rejected)?;
            let prior = host.observe(actor, &input.request, &proof, now)?;
            json!({"code":"Observed","prior":prior})
        }
        "accept" => {
            let input: Submit = parse(body)?;
            let proof = checked::proof(input.proof.as_bytes()).map_err(|_| Error::Rejected)?;
            let decision = host.accept(actor, &input.request, &proof, now)?;
            let code = match &decision {
                Outcome::Accepted(_) => "Accepted",
                Outcome::AlreadyAccepted(_) => "AlreadyAccepted",
            };
            json!({"code":code,"receipt":encode(serde_json::to_string(decision.receipt()))?})
        }
        "lookup" => {
            let input: Find = parse(body)?;
            let receipt = host
                .lookup(actor, &input.request)?
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|_| Error::Storage)?;
            json!({"code":"Lookup","receipt":receipt})
        }
        "evidence" => {
            let input: Find = parse(body)?;
            let evidence = host.evidence(actor, &input.request)?;
            let bytes = encode(serde_json::to_string(&evidence))?;
            if bytes.len() > checked::MAX_JSON / 3 {
                return Err(Error::Capacity);
            }
            json!({"code":"Exported","evidence":bytes})
        }
        "status" => {
            let _: Empty = parse(body)?;
            let position = host.position(actor)?;
            let stats = host.stats(actor)?;
            let checkpoint = host.checkpoint(actor)?;
            if host.position(actor)? != position {
                return Err(Error::Busy);
            }
            json!({"code":"Status","pending":stats.pending,"accepted":stats.accepted,
                "cancelled":stats.cancelled,"jobs":stats.jobs,"observed":stats.observed,
                "remaining_queue":stats.remaining_queue,"remaining_actions":stats.remaining_actions,
                "remaining_attempts":stats.remaining_attempts,"bytes_remaining":stats.bytes_remaining,
                "suspended":stats.suspended,"position":encode(serde_json::to_string(&position))?,
                "checkpoint":encode(serde_json::to_string(&checkpoint))?})
        }
        "preflight" => {
            let _: Empty = parse(body)?;
            let next = settings.successor.as_ref().ok_or(Error::Rejected)?;
            let report = host.preflight(actor, &next.anchor, next.pin)?;
            json!({"code":"Preflight","position":encode(serde_json::to_string(&report.position))?,
              "blockers":report.blockers,"pending":report.pending,"pin":hex::encode(report.pin)})
        }
        "upgrade" => {
            let input: Upgrade = parse(body)?;
            let next = settings.successor.as_ref().ok_or(Error::Rejected)?;
            let mut proof = checked::proof(input.proof.as_bytes()).map_err(|_| Error::Rejected)?;
            if !proof.account_signature.is_empty() || input.signature.len() != 128 {
                return Err(Error::Rejected);
            }
            proof.account_signature = hex::decode(input.signature).map_err(|_| Error::Rejected)?;
            host.upgrade(
                actor,
                next.anchor.clone(),
                next.pin,
                &proof,
                &parse(input.position.as_bytes())?,
                now,
            )?;
            json!({"code":"Upgraded"})
        }
        "cancel" => {
            let input: Cancel = parse(body)?;
            host.cancel(
                actor,
                &input.effect,
                &input.reference,
                &parse(input.position.as_bytes())?,
            )?;
            json!({"code":"Cancelled"})
        }
        "suspend" => {
            let input: Pause = parse(body)?;
            host.suspend(actor, input.paused, &parse(input.position.as_bytes())?)?;
            json!({"code":"Updated"})
        }
        _ => return Err(Error::Rejected),
    })
}

struct Service {
    settings: Settings,
    host: Host<Sqlite>,
    tokens: Vec<(String, Actor)>,
    permit: Arc<tokio::sync::Semaphore>,
}

fn failure(status: u16, code: &str) -> Response {
    (
        StatusCode::from_u16(status).expect("known status"),
        Json(json!({"code":code})),
    )
        .into_response()
}

async fn route(
    State(service): State<Arc<Service>>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut values = headers.get_all("authorization").iter();
    let Some(header) = values.next() else {
        return failure(401, "Unauthorized");
    };
    if values.next().is_some() || headers.contains_key("origin") {
        return failure(403, "Rejected");
    }
    let Some((_, actor)) = service
        .tokens
        .iter()
        .find(|(token, _)| bool::from(header.as_bytes().ct_eq(token.as_bytes())))
    else {
        return failure(401, "Unauthorized");
    };
    if headers
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.split(';').next())
        != Some("application/json")
    {
        return failure(415, "Rejected");
    }
    let actor = actor.clone();
    let Ok(permit) = service.permit.clone().try_acquire_owned() else {
        return failure(503, "Busy");
    };
    match tokio::task::spawn_blocking(move || {
        let _guard = permit;
        run(&service, &actor, &path, &body)
    })
    .await
    {
        Ok(Ok(value)) => ([("cache-control", "no-store")], Json(value)).into_response(),
        Ok(Err(error)) => {
            let status = match error {
                Error::Storage | Error::CommitUncertain | Error::RecoveryRequired | Error::Busy => {
                    503
                }
                Error::Conflict
                | Error::StaleCheckpoint
                | Error::Expired
                | Error::Cancelled
                | Error::Suspended
                | Error::Capacity
                | Error::UpgradeBlocked => 409,
                _ => 422,
            };
            failure(status, &error.to_string())
        }
        Err(_) => failure(503, "CommitUncertain"),
    }
}

pub(super) async fn serve(settings: Settings, host: Host<Sqlite>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let mut grants = Vec::new();
    let mut tokens = BTreeMap::new();
    for (name, principal, role) in [
        ("proposer", "agent-7", Role::Proposer),
        ("approver", APPROVER, Role::Approver),
        ("auditor", "audit", Role::Auditor),
        ("operator", "ops", Role::Operator),
        ("governor", "governor", Role::Governor),
    ] {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret)?;
        let token = hex::encode(secret);
        grants.push((
            format!("Bearer {token}"),
            Actor {
                tenant: TENANT.into(),
                principal: principal.into(),
                role,
            },
        ));
        tokens.insert(name, token);
    }
    let router = Router::new()
        .route("/app/v1/{method}", post(route))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(Arc::new(Service {
            settings,
            host,
            tokens: grants,
            permit: Arc::new(tokio::sync::Semaphore::new(2)),
        }));
    // Consumed over the starter's private pipe. Never log the startup line.
    println!(
        "{}",
        json!({"origin":format!("http://{}",listener.local_addr()?),"version":VERSION,"tokens":tokens})
    );
    std::io::stdout().flush()?;
    axum::serve(listener, router).await?;
    Ok(())
}
