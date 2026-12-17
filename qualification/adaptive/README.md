# Invoice recovery and load qualification

This application exercises a new, fixed-policy, Standard-only deployment with disposable data. It runs locally against the exact beta archive. The [release checklist](../../docs/adaptive-release-gates.md) explains how to rebuild it. The [runner](../../scripts/qualify_adaptive.py) materializes Cargo.toml.in and the locked dependencies beside the extracted package in a temporary directory. This keeps the SQLite dependency and the test fixture out of both published SDK interfaces.

## Operating assumptions

The [fixture](src/fixture.rs) creates a fresh issuer, test pin, credential and synthetic clock. The tested operation is an approval of a €75 invoice. The service and the receiver are separate SQLite files on one host. Both use WAL, full synchronous writes, foreign keys and a ten-second busy timeout. There is no external network or settlement action. Signing state is in a password-protected DurableIssuer directory per worker. The test password is public.

Only a trusted service should have a database handle. Authenticate users outside this application and derive their tenant, permissions and independent enrollment pin on the server. A grant includes the tenant, domain, network, identity, pin and role. Accounting registers terms. An approver can accept a proof. Delivery forwards an outstanding receipt. Operations installs the anchor, suspends writes and inspects recovery state. All roles can read checkpoints and request receipts in their own scope. Anyone who controls this process or the database is trusted. The tests do not establish operating system, service identity or physical storage isolation.

[Acceptance](src/database.rs) checks the proof format before obtaining an immediate transaction. It reloads authoritative state and terms, reconstructs the expected action, verifies the profile and checks time through the last pre-commit read. A unique decision row contains the receipt and evidence and serves as the outbox entry. The checkpoint update compares the prior bytes. Both writes commit together. The receiver checks the evidence and durably remembers the result under scope and effect before the sender acknowledges delivery. A crash can cause another delivery attempt. A different result for the same effect stops the worker.

The [schema](src/schema.sql) reserves all request, invoice and effect identifiers within the applicable scope. The database grows with every retained decision. Triggers prevent ordinary updates and deletions of history. The database owner remains privileged. This fixed-policy experiment does not import file-host books or implement governance, rollover, pruning, encryption at rest or role revocation. The SDK reference book still stops at 64 registrations or 128 KiB. Plan archival and a reviewed handover before that limit. Never free a slot by deleting a historical entry.

## Writer admission and recovery

With the original separate connections, four workers completed 1,024 approvals apiece on one run. Raising the workload to 4,096 each produced SQLite error 5 during the concurrent phase. The single-worker case had already delivered every effect. The failure did not identify a specific SQL statement, so no completion count is claimed for that concurrent attempt.

The [application](src/main.rs) now shares a [first-in, first-out queue](src/writer.rs) across its threads. Each database write, including each individual delivery, gets a separate turn. A backlog cannot reserve the writer for an entire drain. Signing and read-only inspection stay outside the queue. The queue counts the active writer against its limit of one or four workers, rejects excess demand and times out waiters after ten seconds. The SQLite busy timeout remains independently set to ten seconds. Time spent waiting for admission counts toward the corresponding registration or decision. Before retrying a database error, reconcile the original request. No automatic retry of an uncertain commit is introduced.

This queue governs cooperating threads in a single process. It cannot fence a second process or prevent an operator with a database handle from writing. The original independent-connection race still exercises direct SQLite access without queueing. The [new tests](tests/capacity.rs) cover ordered admission, overload, expired waiters, failed transactions, writer lock contention, full databases at both ends, issuer reopening, and a standby with a stale acknowledgement at the same sequence. They use SQLite page limits to exercise SQLITE_FULL without filling the host disk. The fenced restore test compares both stores and rejects an acknowledged effect missing from the receiver.

## Test record

The [tests](tests/operations.rs) compare a receipt and checkpoint with the SDK reference host. Two tenants use identical invoice, request and effect IDs. Cross-tenant submissions and disallowed writes fail. Eight independent connections race two proofs. The result must be one acceptance, three exact retries and four rejections. Children exit before commit, after commit and after receiver commit before acknowledgement. Recovery returns the same decision after expiry and produces one receiver row. A snapshot from sequence 64 fails the external check at 100. A matching backup preserves receipt zero and advances to 101.

The [measurements](evidence/operations.json) used Rust 1.92.0 on macOS ARM64. The record identifies the beta archive, the runner, the executable and every application input by SHA-256. All ten operational tests passed. The load run took 361.15 seconds and the separate profile run took 1,327.38 seconds. Allow additional time to build the application.

| Workers | Decisions and matching receiver rows | Approvals/s | Decision p50 / p95 / p99 | Largest decision | Largest logical database |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 4,096 | 58.42 | 16.385 / 20.388 / 25.361 ms | 215.059 ms | 58,916,864 bytes |
| 4 | 16,384 | 80.87 | 45.786 / 65.564 / 164.583 ms | 742.345 ms | 235,491,328 bytes |

Decision time runs from registration through durable approval, including issuer preparation, serialization, writer wait, verification, evidence export and commit. The individual verification and write timers exclude evidence export. The throughput window includes one mid-run issuer restart per worker. Each worker checks history and drains the receiver after finishing its approvals. Other workers may still be approving requests then.

With four workers the wait to enter the acceptance transaction reached 23.548 ms at p99 and 303.503 ms at maximum. Peak process RSS across both load cases was 286,179,328 bytes. Logical pages exclude WAL, receiver, issuer and backup space. Repeat the test with representative traffic and storage before setting capacity, latency targets or timeouts.

Across five workers, vault provisioning took 165.286–182.668 ms. Reopening the issuer with key derivation and checking the pending proof took 158.270–170.039 ms. Reopening the database and checking 4,096 decisions per tenant took 2,047.111–2,673.868 ms. The latter excludes external restore and reconciliation.

The profile run used 101 observations at each of 64 and 4,096 payload bytes. Times are nearest-rank percentiles in milliseconds. Signing includes preparation and any Ed25519 signature. These in-memory operations omit the issuer journal and disk I/O. The 64-byte results follow. See the raw measurements for 4,096 bytes and maxima. Peak process RSS for this run was 5,586,944 bytes.

| Profile | Sign p50 / p95 / p99 | Verify p50 / p95 / p99 | Median JSON proof bytes |
| --- | ---: | ---: | ---: |
| Classical | 0.130 / 0.135 / 0.140 | 0.157 / 0.163 / 0.172 | 656 |
| Standard | 1.528 / 3.626 / 4.040 | 0.209 / 0.225 / 0.238 | 11,350 |
| Hybrid Standard | 1.585 / 3.555 / 4.252 | 0.367 / 0.397 / 0.420 | 11,485 |
| Protected | 1716.669 / 1980.050 / 2665.092 | 1.648 / 1.762 / 2.255 | 47,837 |
| Hybrid Protected | 2459.384 / 5212.545 / 47635.810 | 2.792 / 7.720 / 29.652 | 47,972 |
| Root | 1468.497 / 2686.060 / 3313.218 | 2.208 / 3.555 / 3.628 | 75,000 |

These observations are for the Apache-2.0 beta archive. Other builds shared this computer during qualification. The 64-byte Hybrid Protected case had a 47.636 s p99 and an 82.736 s maximum. The observations include scheduling delays. Repeat on an isolated host before attributing the outliers to the signing implementation or setting service limits.

## Recovery runbook

1. **Fence writes and delivery.** Stop ingress, issuers and all old writers before taking over. Suspend an affected scope when authority is suspect. This fixture has no automatic resume. Do not reset a checkpoint, replay enrollment or grant a different role to restore availability.
2. **Reconcile uncertain commits.** Query the original request and compare its proof and effect. Return the stored receipt for an exact match. Recover the issuer's saved preparation if the request is absent. Recheck the current checkpoint, validity and terms. An expired, conflicting or missing decision needs operator review. Never issue a replacement payment or invent a new effect ID to resolve ambiguity.
3. **Reconcile outbox entries.** Compare the receiver's stored bytes before retrying the same scoped effect. Acknowledgement loss permits retry. A conflicting receiver result, missing receiver state after acknowledgement or unexpected key change requires investigation. Stop the affected scope.
4. **Restore under a fence.** Retain a consistent SQLite backup including committed WAL data, the issuer journal, receiver records and independent trusted positions for every authority. Use the SQLite backup API or a consistent export as demonstrated by the test. Check database integrity and foreign keys, call confirm_restore for every scope against the latest independent position and reconcile receiver receipts and pending issuer state. Comparing a backup to a position restored from that same backup cannot detect rollback. The fixture uses a value in memory. An external monotonic store and enforced startup fencing remain deployment responsibilities.
5. **Validate the standby.** Require one writer, an authenticated clock, an audited reconciliation and sign-off before allowing traffic. Confirm the first new sequence, preserve historical receipts and monitor lag. For file-host rollback keep a reader compatible with the latest book format. The first cancellation requires v2. A binary rollback never justifies an older book or issuer snapshot.
6. **Monitor and escalate.** Collect approvals, pending deliveries, oldest pending age, suspension, disk and WAL usage, lock timeouts, issuer reopen failures, rejected proofs and verification latency. Inspect recovery positions offline. Page on any unexpected position, duplicate effect, clock regression or contradictory receipt. Alert on growing age, queue or disk consumption against the deployment's approved limits. Exclude secrets, raw proofs and identifying invoice details from logs. Document detection time, last trusted position, actions, data loss and measured recovery time. A real operator must set retention, alert thresholds and recovery objectives and test key compromise, retirement, disk exhaustion and independent failover.
