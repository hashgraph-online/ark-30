//! Bounded single-process prototype stores. No network endpoints are dialed.
//! DeRec wire encryption, verification and sharing are provided by upstream.
use derec_library::protocol::{types::*, *};
use derec_library::types::ChannelId;
use derec_proto::TransportProtocol;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::{Arc, Mutex},
};
use zeroize::Zeroize;

const MAX_ROWS: usize = 256;
pub(crate) const MAX_WIRE: usize = 256 * 1024;
fn capacity() -> std::io::Error {
    std::io::Error::other("prototype store capacity")
}

#[derive(Default)]
pub(crate) struct Channels {
    helpers: BTreeMap<(u64, u64), HelperChannel>,
    replicas: BTreeMap<(u64, u64), ReplicaMember>,
    links: BTreeMap<(u64, u64), Vec<ChannelId>>,
}
impl DeRecChannelStore for Channels {
    fn load(&self, s: u64, q: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        let v = match q {
            ChannelQuery::Helper { channel_id } => self
                .helpers
                .get(&(s, channel_id.0))
                .cloned()
                .map(ChannelRecord::Helper),
            ChannelQuery::Replica { replica_id, .. } => self
                .replicas
                .get(&(s, replica_id.0))
                .cloned()
                .map(ChannelRecord::Replica),
        };
        Box::pin(async move { Ok(v) })
    }
    fn save(&mut self, s: u64, r: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        Box::pin(async move {
            let exists = match &r {
                ChannelRecord::Helper(h) => self.helpers.contains_key(&(s, h.channel_id.0)),
                ChannelRecord::Replica(r) => self.replicas.contains_key(&(s, r.replica_id.0)),
            };
            if !exists && self.helpers.len() + self.replicas.len() >= MAX_ROWS {
                return Err(ChannelStoreError::Backend(Box::new(capacity())));
            }
            match r {
                ChannelRecord::Helper(h) => {
                    self.helpers.insert((s, h.channel_id.0), h);
                }
                ChannelRecord::Replica(r) => {
                    self.replicas.insert((s, r.replica_id.0), r);
                }
            }
            Ok(())
        })
    }
    fn remove(&mut self, s: u64, q: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        Box::pin(async move {
            Ok(match q {
                ChannelQuery::Helper { channel_id } => {
                    self.helpers.remove(&(s, channel_id.0)).is_some()
                }
                ChannelQuery::Replica { replica_id, .. } => {
                    self.replicas.remove(&(s, replica_id.0)).is_some()
                }
            })
        })
    }
    fn helpers(&self, s: u64, f: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        Box::pin(async move {
            Ok(self
                .helpers
                .iter()
                .filter(|((sid, _), h)| {
                    *sid == s && f.matches(&h.channel_id, h.status, &h.peer_role)
                })
                .map(|(_, h)| h.clone())
                .collect())
        })
    }
    fn replicas(&self, s: u64, f: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        Box::pin(async move {
            Ok(self
                .replicas
                .iter()
                .filter(|((sid, _), r)| *sid == s && f.matches(&r.replica_id, r.status, &r.role))
                .map(|(_, r)| r.clone())
                .collect())
        })
    }
    fn link_channel(&mut self, s: u64, a: ChannelId, b: ChannelId) -> ChannelStoreFuture<'_, ()> {
        Box::pin(async move {
            // Both directions are one operation: admit all new distinct row
            // keys before changing either side, including the self-link case.
            let row_keys = BTreeSet::from([(s, a.0), (s, b.0)]);
            let added = row_keys
                .iter()
                .filter(|key| !self.links.contains_key(key))
                .count();
            if self.links.len() + added > MAX_ROWS {
                return Err(ChannelStoreError::Backend(Box::new(capacity())));
            }
            for (from, to) in [(a, b), (b, a)] {
                let edges = self.links.entry((s, from.0)).or_default();
                if !edges.contains(&to) {
                    edges.push(to);
                }
            }
            Ok(())
        })
    }
    fn linked_channels(&self, s: u64, c: ChannelId) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        Box::pin(async move {
            let mut found = vec![c];
            let mut i = 0;
            while i < found.len() {
                for next in self.links.get(&(s, found[i].0)).into_iter().flatten() {
                    if !found.contains(next) {
                        found.push(*next);
                    }
                }
                i += 1;
            }
            Ok(found)
        })
    }
}

#[derive(Default)]
pub(crate) struct Secrets(BTreeMap<(u64, u64, u8), SecretValue>);
impl DeRecSecretStore for Secrets {
    fn load(
        &self,
        s: u64,
        c: ChannelId,
        k: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>> {
        Box::pin(async move { Ok(self.0.get(&(s, c.0, k as u8)).cloned()) })
    }
    fn load_many(
        &self,
        s: u64,
        cs: &[ChannelId],
        k: SecretKind,
        p: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        let mut out = vec![];
        let mut missing = vec![];
        for c in cs {
            match self.0.get(&(s, c.0, k as u8)) {
                Some(v) => out.push((*c, v.clone())),
                None => missing.push(c.0),
            }
        }
        Box::pin(async move {
            if p == MissingPolicy::Fail && !missing.is_empty() {
                Err(SecretStoreError::MissingEntries {
                    kind: k,
                    channel_ids: missing,
                })
            } else {
                Ok(out)
            }
        })
    }
    fn save(&mut self, s: u64, c: ChannelId, mut v: SecretValue) -> SecretStoreFuture<'_, ()> {
        Box::pin(async move {
            let k = match &v {
                SecretValue::SharedKey(_) => SecretKind::SharedKey,
                SecretValue::PairingSecret(_) => SecretKind::PairingSecret,
                SecretValue::PairingContact(_) => SecretKind::PairingContact,
            };
            let key = (s, c.0, k as u8);
            if !self.0.contains_key(&key) && self.0.len() >= MAX_ROWS {
                wipe_secret(&mut v);
                return Err(SecretStoreError::Backend(Box::new(capacity())));
            }
            if let Some(mut old) = self.0.insert(key, v) {
                wipe_secret(&mut old);
            }
            Ok(())
        })
    }
    fn remove(&mut self, s: u64, c: ChannelId, k: SecretKind) -> SecretStoreFuture<'_, ()> {
        Box::pin(async move {
            if let Some(mut v) = self.0.remove(&(s, c.0, k as u8)) {
                wipe_secret(&mut v);
            }
            Ok(())
        })
    }
}
fn wipe_secret(value: &mut SecretValue) {
    if let SecretValue::SharedKey(k) = value {
        k.zeroize();
    }
}
impl Drop for Secrets {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            wipe_secret(v);
        }
    }
}

#[derive(Default)]
pub(crate) struct Shares(BTreeMap<(u64, u64, u32), Share>);
impl DeRecShareStore for Shares {
    fn load(&self, s: u64, c: ChannelId, vs: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
        self.load_many(s, &[c], vs)
    }
    fn load_many(&self, s: u64, cs: &[ChannelId], vs: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
        let v = self
            .0
            .iter()
            .filter(|((sid, c, ver), _)| {
                *sid == s && cs.contains(&ChannelId(*c)) && (vs.is_empty() || vs.contains(ver))
            })
            .map(|(_, v)| v.clone())
            .collect();
        Box::pin(async move { Ok(v) })
    }
    fn load_all(&self, s: u64, cs: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
        self.load_many(s, cs, &[])
    }
    fn latest_version(&self, s: u64) -> ShareStoreFuture<'_, Option<u32>> {
        let v = self
            .0
            .keys()
            .filter(|(sid, _, _)| *sid == s)
            .map(|(_, _, v)| *v)
            .max();
        Box::pin(async move { Ok(v) })
    }
    fn save(&mut self, s: u64, c: ChannelId, mut v: Share) -> ShareStoreFuture<'_, ()> {
        Box::pin(async move {
            let key = (s, c.0, v.version);
            if (!self.0.contains_key(&key) && self.0.len() >= MAX_ROWS) || v.bytes.len() > MAX_WIRE
            {
                wipe_share(&mut v);
                return Err(ShareStoreError::Backend(Box::new(capacity())));
            }
            if let Some(mut old) = self.0.insert(key, v) {
                wipe_share(&mut old);
            }
            Ok(())
        })
    }
    fn remove_channel(&mut self, s: u64, c: ChannelId) -> ShareStoreFuture<'_, ()> {
        Box::pin(async move {
            self.0.retain(|(sid, cid, _), share| {
                let keep = *sid != s || *cid != c.0;
                if !keep {
                    wipe_share(share);
                }
                keep
            });
            Ok(())
        })
    }
    fn remove_versions(&mut self, s: u64, c: ChannelId, vs: &[u32]) -> ShareStoreFuture<'_, ()> {
        let vs = vs.to_vec();
        Box::pin(async move {
            self.0.retain(|(sid, cid, ver), share| {
                let keep = *sid != s || *cid != c.0 || !vs.contains(ver);
                if !keep {
                    wipe_share(share);
                }
                keep
            });
            Ok(())
        })
    }
    fn keep_list(&self, _: u64, v: u32) -> ShareStoreFuture<'_, Option<Vec<u32>>> {
        Box::pin(async move { Ok(Some(vec![v])) })
    }
}
fn wipe_share(v: &mut Share) {
    v.bytes.zeroize();
}
impl Drop for Shares {
    fn drop(&mut self) {
        for share in self.0.values_mut() {
            wipe_share(share);
        }
    }
}

#[derive(Default)]
pub(crate) struct UserSecretsStore(BTreeMap<u64, UserSecrets>);
impl DeRecUserSecretStore for UserSecretsStore {
    fn load_latest(&self, s: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        let v = self.0.get(&s).cloned();
        Box::pin(async move { Ok(v) })
    }
    fn save_latest(&mut self, s: u64, mut v: UserSecrets) -> ShareStoreFuture<'_, ()> {
        Box::pin(async move {
            if !self.0.contains_key(&s) && self.0.len() >= MAX_ROWS {
                wipe_user(&mut v);
                return Err(ShareStoreError::Backend(Box::new(capacity())));
            }
            if let Some(mut old) = self.0.insert(s, v) {
                wipe_user(&mut old);
            }
            Ok(())
        })
    }
    fn remove(&mut self, s: u64) -> ShareStoreFuture<'_, ()> {
        Box::pin(async move {
            if let Some(mut v) = self.0.remove(&s) {
                wipe_user(&mut v);
            }
            Ok(())
        })
    }
}
fn wipe_user(v: &mut UserSecrets) {
    for s in &mut v.secrets {
        s.data.zeroize();
    }
}
impl Drop for UserSecretsStore {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            wipe_user(v);
        }
    }
}

#[derive(Default)]
pub(crate) struct States(HashMap<(u64, StateKey), StateItem>);
impl DeRecStateStore for States {
    fn save(&mut self, s: u64, mut v: StateItem) -> StateStoreFuture<'_, ()> {
        Box::pin(async move {
            let key = (s, v.key());
            if !self.0.contains_key(&key) && self.0.len() >= MAX_ROWS {
                wipe_state(&mut v);
                return Err(StateStoreError::Backend(Box::new(capacity())));
            }
            if let Some(mut old) = self.0.insert(key, v) {
                wipe_state(&mut old);
            }
            Ok(())
        })
    }
    fn load(&self, s: u64, k: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        let v = self.0.get(&(s, k)).cloned();
        Box::pin(async move { Ok(v) })
    }
    fn remove(&mut self, s: u64, k: StateKey) -> StateStoreFuture<'_, bool> {
        Box::pin(async move {
            if let Some(mut v) = self.0.remove(&(s, k)) {
                wipe_state(&mut v);
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }
    fn load_all(&self, s: u64, k: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
        let v = self
            .0
            .iter()
            .filter(|((sid, key), _)| *sid == s && key.kind() == k)
            .map(|(_, v)| v.clone())
            .collect();
        Box::pin(async move { Ok(v) })
    }
}
fn wipe_state(v: &mut StateItem) {
    if let StateItem::PendingRecovery { shares, .. } = v {
        for share in shares {
            share.response.committed_de_rec_share.zeroize();
        }
    }
}
impl Drop for States {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            wipe_state(value);
        }
    }
}

pub(crate) type Packet = (String, Vec<u8>);
pub(crate) type Mailbox = Arc<Mutex<VecDeque<Packet>>>;
#[derive(Clone)]
pub(crate) struct Transport(pub Mailbox);
impl DeRecTransport for Transport {
    fn send(&self, eps: &[TransportProtocol], msg: Vec<u8>) -> TransportFuture<'_> {
        let endpoint = eps.first().map(|e| e.uri.clone());
        Box::pin(async move {
            let Some(endpoint) = endpoint else {
                return Err(derec_library::Error::InvalidInput(
                    "missing prototype route",
                ));
            };
            if msg.len() > MAX_WIRE {
                return Err(derec_library::Error::InvalidInput("prototype wire bound"));
            }
            let mut q = self
                .0
                .lock()
                .map_err(|_| derec_library::Error::InvalidInput("prototype mailbox unavailable"))?;
            if q.len() >= MAX_ROWS {
                return Err(derec_library::Error::InvalidInput(
                    "prototype mailbox capacity",
                ));
            }
            q.push_back((endpoint, msg));
            Ok(())
        })
    }
}
pub(crate) type Protocol =
    DeRecProtocol<Channels, Shares, Secrets, UserSecretsStore, States, Transport>;
pub(crate) fn protocol(
    sid: u64,
    endpoint: &str,
    mailbox: Mailbox,
) -> derec_library::Result<Protocol> {
    DeRecProtocolBuilder::new(sid)
        .with_channel_store(Channels::default())
        .with_share_store(Shares::default())
        .with_secret_store(Secrets::default())
        .with_user_secret_store(UserSecretsStore::default())
        .with_state_store(States::default())
        .with_transport(Transport(mailbox))
        .with_own_transports([endpoint])
        .with_threshold(2)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use derec_library::types::ReplicaId;

    fn helper(id: u64, created_at: u64) -> ChannelRecord {
        ChannelRecord::Helper(HelperChannel {
            channel_id: ChannelId(id),
            transports: vec![],
            communication_info: Default::default(),
            peer_role: derec_proto::SenderKind::Helper,
            status: Default::default(),
            created_at,
        })
    }
    fn replica(id: u64, created_at: u64) -> ChannelRecord {
        ChannelRecord::Replica(ReplicaMember {
            channel_id: ChannelId(9000),
            replica_id: ReplicaId(id),
            transports: vec![],
            communication_info: Default::default(),
            role: ReplicaRole::Destination,
            status: Default::default(),
            created_at,
        })
    }
    fn share(version: u32, byte: u8) -> Share {
        Share {
            secret_id: 1,
            version,
            bytes: vec![byte; 32],
        }
    }
    fn user_secrets(version: u32) -> UserSecrets {
        UserSecrets {
            version,
            secrets: vec![UserSecret {
                id: b"synthetic".to_vec(),
                name: "Synthetic test secret".into(),
                data: vec![0x5a; 32],
            }],
            description: None,
            author_replica_id: None,
        }
    }
    fn recovery_state(secret_id: u64, byte: u8) -> StateItem {
        StateItem::PendingRecovery {
            secret_id,
            version: 1,
            shares: vec![CollectedShare {
                channel_id: ChannelId(1),
                response: derec_proto::GetShareResponseMessage {
                    committed_de_rec_share: vec![byte; 32],
                    ..Default::default()
                },
            }],
        }
    }

    #[tokio::test]
    async fn full_stores_accept_replacement_but_reject_growth_without_changing_rows() {
        let mut channels = Channels::default();
        let mut secrets = Secrets::default();
        let mut shares = Shares::default();
        let mut users = UserSecretsStore::default();
        let mut states = States::default();
        for i in 0..MAX_ROWS as u64 {
            channels
                .save(
                    1,
                    if i % 2 == 0 {
                        helper(i, 1)
                    } else {
                        replica(i, 1)
                    },
                )
                .await
                .unwrap();
            secrets
                .save(1, ChannelId(i), SecretValue::SharedKey([1; 32]))
                .await
                .unwrap();
            shares.save(1, ChannelId(i), share(1, 1)).await.unwrap();
            users.save_latest(i, user_secrets(1)).await.unwrap();
            states.save(1, recovery_state(i, 1)).await.unwrap();
        }
        channels.save(1, helper(0, 2)).await.unwrap();
        channels.save(1, replica(1, 2)).await.unwrap();
        secrets
            .save(1, ChannelId(0), SecretValue::SharedKey([2; 32]))
            .await
            .unwrap();
        shares.save(1, ChannelId(0), share(1, 2)).await.unwrap();
        users.save_latest(0, user_secrets(2)).await.unwrap();
        states.save(1, recovery_state(0, 2)).await.unwrap();

        assert!(channels.save(1, helper(MAX_ROWS as u64, 3)).await.is_err());
        assert!(
            channels
                .save(1, replica(MAX_ROWS as u64 + 1, 3))
                .await
                .is_err()
        );
        assert!(
            secrets
                .save(
                    1,
                    ChannelId(MAX_ROWS as u64),
                    SecretValue::SharedKey([3; 32])
                )
                .await
                .is_err()
        );
        assert!(
            shares
                .save(1, ChannelId(MAX_ROWS as u64), share(1, 3))
                .await
                .is_err()
        );
        assert!(
            users
                .save_latest(MAX_ROWS as u64, user_secrets(3))
                .await
                .is_err()
        );
        assert!(
            states
                .save(1, recovery_state(MAX_ROWS as u64, 3))
                .await
                .is_err()
        );
        assert_eq!(channels.helpers.len() + channels.replicas.len(), MAX_ROWS);
        assert_eq!(channels.helpers[&(1, 0)].created_at, 2);
        assert_eq!(channels.replicas[&(1, 1)].created_at, 2);
        assert_eq!(secrets.0.len(), MAX_ROWS);
        assert!(
            matches!(secrets.0.get(&(1, 0, SecretKind::SharedKey as u8)), Some(SecretValue::SharedKey(k)) if *k == [2; 32])
        );
        assert_eq!(shares.0.len(), MAX_ROWS);
        assert_eq!(shares.0[&(1, 0, 1)].bytes, vec![2; 32]);
        assert_eq!(users.0.len(), MAX_ROWS);
        assert_eq!(users.0[&0].version, 2);
        assert_eq!(states.0.len(), MAX_ROWS);
        let StateItem::PendingRecovery { shares, .. } = &states.0[&(
            1,
            StateKey::PendingRecovery {
                secret_id: 0,
                version: 1,
            },
        )] else {
            panic!("expected recovery state")
        };
        assert_eq!(shares[0].response.committed_de_rec_share, vec![2; 32]);
    }

    #[tokio::test]
    async fn linking_admits_both_directions_atomically_and_is_repeatable_at_capacity() {
        let mut channels = Channels::default();
        for i in 0..MAX_ROWS as u64 - 1 {
            channels
                .link_channel(1, ChannelId(i), ChannelId(i))
                .await
                .unwrap();
        }
        let before = channels.links.clone();
        assert!(
            channels
                .link_channel(1, ChannelId(1000), ChannelId(1001))
                .await
                .is_err()
        );
        assert_eq!(channels.links, before);
        channels
            .link_channel(1, ChannelId(0), ChannelId(1000))
            .await
            .unwrap();
        assert_eq!(channels.links.len(), MAX_ROWS);
        channels
            .link_channel(1, ChannelId(0), ChannelId(1000))
            .await
            .unwrap();
        channels
            .link_channel(1, ChannelId(1), ChannelId(2))
            .await
            .unwrap();
        assert_eq!(
            channels.links[&(1, 0)]
                .iter()
                .filter(|id| **id == ChannelId(1000))
                .count(),
            1
        );
        assert!(channels.links[&(1, 1000)].contains(&ChannelId(0)));
        let full = channels.links.clone();
        assert!(
            channels
                .link_channel(1, ChannelId(1001), ChannelId(1001))
                .await
                .is_err()
        );
        assert!(
            channels
                .link_channel(2, ChannelId(0), ChannelId(1))
                .await
                .is_err()
        );
        assert_eq!(channels.links, full);
    }

    #[tokio::test]
    async fn retiring_shares_and_recovery_rows_keeps_unrelated_entries() {
        let mut shares = Shares::default();
        shares.save(1, ChannelId(1), share(1, 1)).await.unwrap();
        shares.save(1, ChannelId(1), share(2, 2)).await.unwrap();
        shares.save(1, ChannelId(2), share(1, 3)).await.unwrap();
        let mut oversized = share(2, 4);
        oversized.bytes.resize(MAX_WIRE + 1, 4);
        assert!(shares.save(1, ChannelId(1), oversized).await.is_err());
        assert_eq!(shares.0[&(1, 1, 2)].bytes, vec![2; 32]);
        shares.remove_versions(1, ChannelId(1), &[1]).await.unwrap();
        assert!(!shares.0.contains_key(&(1, 1, 1)));
        assert_eq!(shares.0[&(1, 1, 2)].bytes, vec![2; 32]);
        shares.remove_channel(1, ChannelId(1)).await.unwrap();
        assert_eq!(shares.0.len(), 1);
        assert_eq!(shares.0[&(1, 2, 1)].bytes, vec![3; 32]);

        let mut states = States::default();
        states.save(1, recovery_state(1, 1)).await.unwrap();
        states.save(1, recovery_state(2, 2)).await.unwrap();
        let key = StateKey::PendingRecovery {
            secret_id: 1,
            version: 1,
        };
        assert!(states.remove(1, key.clone()).await.unwrap());
        assert!(!states.remove(1, key).await.unwrap());
        assert_eq!(states.0.len(), 1);
        assert!(states.0.contains_key(&(
            1,
            StateKey::PendingRecovery {
                secret_id: 2,
                version: 1
            }
        )));
    }

    #[test]
    fn retirement_helpers_clear_every_adapter_owned_secret_buffer() {
        let mut share = share(1, 0x5a);
        wipe_share(&mut share);
        assert!(share.bytes.is_empty());
        let mut state = recovery_state(1, 0x5a);
        if let StateItem::PendingRecovery { shares, .. } = &mut state {
            shares.push(CollectedShare {
                channel_id: ChannelId(2),
                response: derec_proto::GetShareResponseMessage {
                    committed_de_rec_share: vec![0x6b; 64],
                    ..Default::default()
                },
            });
        }
        wipe_state(&mut state);
        let StateItem::PendingRecovery { shares, .. } = state else {
            panic!("expected recovery state")
        };
        assert!(
            shares
                .iter()
                .all(|share| share.response.committed_de_rec_share.is_empty())
        );
        let mut secret = SecretValue::SharedKey([0x5a; 32]);
        wipe_secret(&mut secret);
        assert!(matches!(secret, SecretValue::SharedKey(k) if k == [0; 32]));
        let mut user = user_secrets(1);
        wipe_user(&mut user);
        assert!(user.secrets.iter().all(|secret| secret.data.is_empty()));
    }
}
