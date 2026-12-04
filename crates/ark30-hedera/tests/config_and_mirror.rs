//! Local HTTP fixtures test transport/parsing only; never ledger evidence.
use ark30_hedera::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};
fn input() -> ConfigInput {
    ConfigInput::local("0.0.111".parse().unwrap(), "0.0.2".parse().unwrap())
}
fn config() -> HederaConfig {
    HederaConfig::new(input()).unwrap()
}
fn message() -> serde_json::Value {
    json!({"topic_id":"0.0.111", "sequence_number":1, "consensus_timestamp":"1700000000.000000001",
        "payer_account_id":"0.0.2", "message":STANDARD.encode([0xa1,1,2]),
        "running_hash":STANDARD.encode([7;48]),"running_hash_version":3,"chunk_info":null})
}
fn page(message: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"messages":[message],"links":{"next":null}})).unwrap()
}
#[test]
fn native_connection_configuration_precedes_topic_and_keeps_network_gates() {
    let operator = "0.0.2".parse().unwrap();
    let connection = NetworkConfig::new(NetworkConfigInput::local(operator)).unwrap();
    assert_eq!(connection.network(), Network::Local);
    assert_eq!(connection.operator(), operator);
    assert_eq!(connection.maximum_fee().value(), 100_000_000);
    assert_eq!(connection.consensus_endpoint(), "127.0.0.1:50211");
    let scoped = connection.with_topic("0.0.111".parse().unwrap()).unwrap();
    assert_eq!(scoped.scope(), config().scope());
    assert_eq!(scoped.mirror_origin(), config().mirror_origin());
    let mut hostile = NetworkConfigInput::local(operator);
    hostile.consensus_endpoint = "user@127.0.0.1:50211".into();
    assert!(NetworkConfig::new(hostile).is_err());
    let mut hostile = NetworkConfigInput::local(operator);
    hostile.network = Network::Testnet;
    assert!(NetworkConfig::new(hostile).is_err());
    let mut mainnet = NetworkConfigInput::local(operator);
    mainnet.network = Network::Mainnet;
    mainnet.mirror_endpoint = "https://mainnet-public.mirrornode.hedera.com".into();
    assert!(NetworkConfig::new(mainnet).is_err());
    let mut permitted = NetworkConfigInput::local(operator);
    permitted.network = Network::Mainnet;
    permitted.allow_mainnet = true;
    permitted.mirror_endpoint = "https://mainnet-public.mirrornode.hedera.com".into();
    assert_eq!(
        NetworkConfig::new(permitted).is_ok(),
        cfg!(feature = "mainnet")
    );
}
#[test]
fn endpoints_are_explicit_loopback_or_public_https_and_mainnet_is_dual_gated() {
    let cfg = config();
    assert_eq!(cfg.network(), Network::Local);
    assert_eq!(cfg.scope().network(), "hedera:local");
    assert_eq!(cfg.scope().topic(), "0.0.111");
    for endpoint in [
        "localhost:50211",
        "192.168.1.2:50211",
        "example.com:50211",
        "127.0.0.1:50211/",
        "127.0.0.1:50211\n",
        "user@127.0.0.1:50211",
        "127.0.0.1:50211?x=1",
    ] {
        let mut cfg = input();
        cfg.consensus_endpoint = endpoint.into();
        assert!(HederaConfig::new(cfg).is_err(), "{endpoint}");
    }
    for endpoint in [
        "http://localhost:5551",
        "http://192.168.1.2:5551",
        "http://user:pass@127.0.0.1:5551",
        "http://127.0.0.1:5551/api/",
        "http://127.0.0.1:5551?key=secret",
        "http://127.0.0.1:5551/#x",
        "http://127.0.0.1:5551\n",
    ] {
        let mut cfg = input();
        cfg.mirror_endpoint = endpoint.into();
        assert!(HederaConfig::new(cfg).is_err(), "{endpoint}");
    }
    let mut cfg = input();
    cfg.consensus_endpoint = "[::1]:50211".into();
    cfg.mirror_endpoint = "http://[::1]:5551".into();
    assert!(HederaConfig::new(cfg).is_ok());
    for timeout in [Duration::ZERO, Duration::from_secs(121)] {
        let mut cfg = input();
        cfg.timeout = timeout;
        assert!(HederaConfig::new(cfg).is_err());
    }
    let mut cfg = input();
    cfg.network = Network::Testnet;
    cfg.mirror_endpoint = "https://testnet.mirrornode.hedera.com".into();
    assert!(HederaConfig::new(cfg).is_ok());
    let mut cfg = input();
    cfg.network = Network::Testnet;
    assert!(HederaConfig::new(cfg).is_err());
    let mut cfg = input();
    cfg.network = Network::Mainnet;
    cfg.mirror_endpoint = "https://mainnet-public.mirrornode.hedera.com".into();
    assert!(HederaConfig::new(cfg).is_err());
    let mut cfg = input();
    cfg.network = Network::Mainnet;
    cfg.allow_mainnet = true;
    cfg.mirror_endpoint = "https://mainnet-public.mirrornode.hedera.com".into();
    assert_eq!(HederaConfig::new(cfg).is_ok(), cfg!(feature = "mainnet"));
}
#[test]
fn integer_timestamp_and_topic_parser_reject_duplicates_normalization_and_wrong_scope() {
    let cfg = config();
    let good = parse_topic_page(&page(message()), &cfg).unwrap();
    assert_eq!(good.messages[0].time.nanos, 1);
    assert_eq!(good.messages[0].payload, [0xa1, 1, 2]);
    assert!(!good.messages[0].chunked);
    for timestamp in [
        "1.0",
        "1.0000000000",
        "01.000000000",
        "-1.000000000",
        "1.1000000000",
        "+1.000000000",
        "1e3.000000000",
        "9223372036854775808.000000000",
    ] {
        assert!(parse_timestamp(timestamp).is_err(), "{timestamp}");
    }
    assert_eq!(
        parse_timestamp("9223372036854775807.999999999")
            .unwrap()
            .seconds,
        i64::MAX
    );
    for (field, value) in [
        ("topic_id", json!("0.0.112")),
        ("sequence_number", json!(0)),
        ("sequence_number", json!(1.0)),
        ("sequence_number", json!(u64::MAX)),
        ("payer_account_id", json!("0.0.02")),
        ("message", json!("YQ")),
        ("running_hash", json!("YQ==")),
        ("running_hash_version", json!(4)),
    ] {
        let mut bad = message();
        bad[field] = value;
        assert!(parse_topic_page(&page(bad), &cfg).is_err(), "{field}");
    }
    let mut bad = message();
    bad.as_object_mut().unwrap().remove("payer_account_id");
    assert!(parse_topic_page(&page(bad), &cfg).is_err());
    let raw = String::from_utf8(page(message())).unwrap();
    for bad in [
        raw.replace(
            "\"sequence_number\":1",
            "\"sequence_number\":1,\"sequence_number\":2",
        ),
        raw.replace("\"next\":null", "\"next\":null,\"next\":null"),
        format!("{raw}{{}}"),
    ] {
        assert!(parse_topic_page(bad.as_bytes(), &cfg).is_err());
    }
    let huge =
        serde_json::to_vec(&json!({"messages":vec![message();101],"links":{"next":null}})).unwrap();
    assert!(parse_topic_page(&huge, &cfg).is_err());
    assert!(parse_topic_page(&vec![b' '; MAX_MIRROR_RESPONSE + 1], &cfg).is_err());
}
fn fixture(response: Vec<u8>) -> (MirrorClient, std::thread::JoinHandle<String>) {
    fixture_with_scope(response, true)
}
fn fixture_with_scope(
    response: Vec<u8>,
    scoped: bool,
) -> (MirrorClient, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cfg = input();
    cfg.mirror_endpoint = format!("http://{}", listener.local_addr().unwrap());
    cfg.timeout = Duration::from_secs(2);
    let task = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = [0u8; 4096];
        let count = stream.read(&mut bytes).unwrap();
        let request = String::from_utf8(bytes[..count].to_vec()).unwrap();
        stream.write_all(&response).unwrap();
        request
    });
    let config = HederaConfig::new(cfg).unwrap();
    let client = if scoped {
        MirrorClient::new(config)
    } else {
        MirrorClient::for_network(config.connection())
    }
    .unwrap();
    (client, task)
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
fn native_mirror_lookup_before_topic_creation_never_uses_a_placeholder_topic() {
    let (client, server) = fixture_with_scope(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        false,
    );
    let runtime = runtime();
    assert!(matches!(
        runtime.block_on(client.topic_page(None)),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        runtime
            .block_on(client.transaction("0.0.2@1700000000.1"))
            .unwrap(),
        MirrorResponse::NotObserved
    ));
    assert!(
        server
            .join()
            .unwrap()
            .starts_with("GET /api/v1/transactions/0.0.2-1700000000-000000001 ")
    );
}
#[test]
fn mirror_transport_bounds_responses_preserves_404_and_never_follows_redirect() {
    let body = page(message());
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    response.extend_from_slice(&body);
    let (client, server) = fixture(response);
    let actual = runtime().block_on(client.topic_page(None)).unwrap();
    assert!(matches!(actual, MirrorResponse::Found(ref bytes) if *bytes == body));
    assert!(
        server
            .join()
            .unwrap()
            .starts_with("GET /api/v1/topics/0.0.111/messages?order=asc&limit=100 ")
    );
    let (client, server) = fixture(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    );
    assert!(matches!(
        runtime().block_on(client.topic_page(None)).unwrap(),
        MirrorResponse::NotObserved
    ));
    server.join().unwrap();
    let (client,server) = fixture(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/credential\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
    assert!(matches!(
        runtime().block_on(client.topic_page(None)),
        Err(Error::Unavailable)
    ));
    server.join().unwrap();
    let (client,server) = fixture(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",MAX_MIRROR_RESPONSE+1).into_bytes());
    assert!(matches!(
        runtime().block_on(client.topic_page(None)),
        Err(Error::Limit)
    ));
    server.join().unwrap();
    // No Content-Length: enforce the same bound while streaming chunks.
    let mut response =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".to_vec();
    response.resize(response.len() + MAX_MIRROR_RESPONSE + 1, b' ');
    let (client, server) = fixture(response);
    assert!(matches!(
        runtime().block_on(client.topic_page(None)),
        Err(Error::Limit)
    ));
    server.join().unwrap();
}
#[test]
fn pagination_cannot_escape_topic_or_change_order_and_encoded_colon_is_supported() {
    let client = MirrorClient::new(config()).unwrap();
    for link in [
        "https://evil.example/api/v1/topics/0.0.111/messages?order=asc",
        "//evil.example/api/v1/topics/0.0.111/messages?order=asc",
        "/api/v1/topics/0.0.112/messages?order=asc",
        "/api/v1/topics/0.0.111/messages?order=desc",
        "/api/v1/topics/0.0.111/messages?order=asc&order=asc",
        "/api/v1/topics/0.0.111/messages?order=asc&limit=1000",
        "/api/v1/topics/0.0.111/messages?order=asc&secret=1",
        "/api/v1/topics/0.0.111/messages?order=asc&sequencenumber=gt:01",
    ] {
        assert!(
            matches!(
                runtime().block_on(client.topic_page(Some(link))),
                Err(Error::InvalidObservation)
            ),
            "{link}"
        );
    }
    let (client, server) = fixture(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    );
    assert!(matches!(
        runtime()
            .block_on(client.topic_page(Some(
                "/api/v1/topics/0.0.111/messages?order=asc&limit=100&sequencenumber=gt%3A100"
            )))
            .unwrap(),
        MirrorResponse::NotObserved
    ));
    assert!(server.join().unwrap().contains("sequencenumber=gt%3A100"));
    assert!(
        runtime()
            .block_on(client.transaction("0.0.2@1.1000000000"))
            .is_err()
    );
    assert!(runtime().block_on(client.message_at("1.0")).is_err());
}
