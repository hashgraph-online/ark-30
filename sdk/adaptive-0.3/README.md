# Adaptive 0.3 reference host

This isolated workspace supplies the native authority for the [0.4.0 portable verifier](../adaptive-0.4/README.md). Its base is [the public Adaptive implementation](../../adaptive/). The 0.3 changes add typed application terms, evidence, policy upgrades, replay handling, migration and a transactional delivery ledger. The existing root workspace and CLI keep their own releases.

The `app` feature enables the in-memory implementation. The `sqlite` feature adds persistence and needs Rust 1.89 and a C compiler. The [service](../../starters/adaptive-0.3/service/) uses this implementation on loopback with disposable data. Keep a single writer per authority. Historical approval and successful delivery are separate facts.

```sh
cargo +1.88.0 test --locked --release --no-default-features --features app --test application
cargo +1.89.0 test --locked --release --all-features
```

[Application tests](tests/application.rs) exercise authorization, races and recovery. The [preview starter](../../starters/adaptive-0.4/README.md) covers observation, acceptance, a lost response, retry and policy changes. These examples use synthetic inputs. A deployment needs independently authenticated roles, time, trusted checkpoints, immutable proposals or transactionally protected records and a separate key custody design.

This directory is included for compatibility and testing. Registry publication remains disabled. See the [license](../../LICENSE) and [notice](../../NOTICE).
