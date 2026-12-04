use super::{NODE, Result, from_signed};
use ark30_chain::ExecutionStatus;
use ark30_hedera::{
    MirrorClient, MirrorMessage, MirrorResponse, MirrorTransaction, Network, NetworkConfig,
    NetworkConfigInput, link_topic_transaction, parse_topic_message, parse_transactions,
    select_transaction,
};
use hiero_sdk::{
    AccountId, AnyTransaction, Client, Hbar, KeyList, PrivateKey, PublicKey,
    TopicCreateTransaction, TopicId, TransactionId,
};
use std::time::Duration;
use zeroize::Zeroizing;

pub(super) const MIRROR: &str = "https://testnet.mirrornode.hedera.com";

pub(super) fn operator() -> Result<(AccountId, PrivateKey)> {
    let payer = std::env::var("HEDERA_OPERATOR_ID")
        .map_err(|_| "set HEDERA_OPERATOR_ID")?
        .parse()?;
    let encoded = Zeroizing::new(
        std::env::var("HEDERA_OPERATOR_KEY").map_err(|_| "set HEDERA_OPERATOR_KEY")?,
    );
    let key = match std::env::var("HEDERA_OPERATOR_KEY_TYPE").as_deref() {
        Ok("ed25519") => PrivateKey::from_str_ed25519(&encoded),
        Ok("ecdsa") => PrivateKey::from_str_ecdsa(&encoded),
        _ => return Err("set HEDERA_OPERATOR_KEY_TYPE to ed25519 or ecdsa".into()),
    }
    .map_err(|_| "invalid testnet operator key for the selected algorithm")?;
    Ok((payer, key))
}

pub(super) struct Testnet {
    client: Client,
    config: NetworkConfig,
    mirror: MirrorClient,
}

impl Testnet {
    pub(super) fn new(payer: AccountId) -> Result<Self> {
        let config = NetworkConfig::new(NetworkConfigInput {
            network: Network::Testnet,
            operator: payer.to_string().parse()?,
            node: NODE.to_string().parse()?,
            consensus_endpoint: "0.testnet.hedera.com:50211".into(),
            mirror_endpoint: MIRROR.into(),
            maximum_fee: ark30_chain::Tinybars::new(100_000_000)?,
            allow_mainnet: false,
            timeout: Duration::from_secs(10),
        })?;
        let mirror = MirrorClient::for_network(config.clone())?;
        let client = Client::for_testnet();
        client.set_network_update_period(None);
        client.set_max_attempts(1);
        client.set_default_regenerate_transaction_id(false);
        Ok(Self {
            client,
            config,
            mirror,
        })
    }

    pub(super) async fn create_topic(
        &self,
        payer: AccountId,
        key: &PrivateKey,
        submit_keys: [PublicKey; 2],
    ) -> Result<TopicId> {
        let mut either = KeyList::from(submit_keys);
        either.threshold = Some(1);
        let id = TransactionId::generate(payer);
        let mut create = TopicCreateTransaction::new();
        create
            .transaction_id(id)
            .node_account_ids([NODE])
            .topic_memo("ARK-30 native signer example")
            .admin_key(key.public_key())
            .auto_renew_account_id(payer)
            .submit_key(either)
            .max_transaction_fee(Hbar::new(2))
            .freeze()?
            .sign(key.clone());
        let mut tx = from_signed(create.to_signed_transaction_bytes()?)?;
        key.public_key().verify_transaction(&mut tx)?;
        eprintln!("Creating testnet topic with transaction {id}");
        let record = self.submit_and_observe(&mut tx).await?;
        if record.kind != "CONSENSUSCREATETOPIC" {
            return Err("expected a topic creation in the mirror".into());
        }
        let topic = record.entity.ok_or("missing created topic ID")?;
        Ok(TopicId::new(topic.shard(), topic.realm(), topic.number()))
    }

    async fn submit_and_observe(&self, tx: &mut AnyTransaction) -> Result<MirrorTransaction> {
        let id = tx
            .get_transaction_id()
            .ok_or("missing frozen transaction ID")?
            .to_string();
        let hash = tx.get_transaction_hash()?.0;
        match tx
            .execute_with_timeout(&self.client, Duration::from_secs(20))
            .await
        {
            Ok(response)
                if response.transaction_id.to_string() != id
                    || response.transaction_hash.0 != hash =>
            {
                return Err("submission acknowledgment differs from signed transaction".into());
            }
            Ok(_) => {}
            Err(error) => eprintln!(
                "Submission of {id} returned {error}. Checking the original ID on the mirror."
            ),
        }
        let bytes = wait_for(|| self.mirror.transaction(&id)).await?;
        let record = select_transaction(&parse_transactions(&bytes)?, &id)?
            .ok_or("mirror response is missing the original transaction")?;
        if record.status != ExecutionStatus::Succeeded {
            return Err(format!("mirror reported {:?} for {id}", record.status).into());
        }
        if record.native_hash != hash
            || record.payer != self.config.operator()
            || record.node != self.config.node()
        {
            return Err("mirror hash, payer or node differs from the signed transaction".into());
        }
        Ok(record)
    }

    pub(super) async fn confirm(
        &self,
        tx: &mut AnyTransaction,
        topic: TopicId,
        expected: &[u8],
    ) -> Result<(MirrorTransaction, MirrorMessage)> {
        let record = self.submit_and_observe(tx).await?;
        let bytes = wait_for(|| self.mirror.message_at(&record.timestamp)).await?;
        let config = self.config.clone().with_topic(topic.to_string().parse()?)?;
        let message = parse_topic_message(&bytes, &config)?;
        link_topic_transaction(&message, std::slice::from_ref(&record), &config)?;
        if message.payload != expected {
            return Err("mirror message bytes differ from the verified ARK artifact digest".into());
        }
        Ok((record, message))
    }
}

async fn wait_for<F, Fut>(fetch: F) -> Result<Vec<u8>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = std::result::Result<MirrorResponse, ark30_hedera::Error>>,
{
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match fetch().await {
                Ok(MirrorResponse::Found(bytes)) => return Ok(bytes),
                Ok(MirrorResponse::NotObserved) | Err(ark30_hedera::Error::Unavailable) => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for the testnet mirror")?
}
