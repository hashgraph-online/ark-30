# Adaptive 0.4.0 qualification

**27 December 2026.** The Apache-2.0 candidate passed local qualification, all 15 compatibility sessions and two paired performance runs. Chromium on a Linux ARM64 VM showed variable round-trip latency. Keep the package in evaluation pending [release review](../../docs/adaptive-0.4.0.md#release-controls). The evidence makes no production, hosted CI or registry claim.

## Check the evidence offline

From the repository root with Python 3.13+, Node 24 and npm 11, run the following commands. They use the repository files and npm's bundled semver library. No npm install, browser, container or archive is required.

```sh
python3 -B qualification/adaptive-0.4/verify.py
python3 -B qualification/adaptive-0.4/test_review.py -v
```

[The checker](verify.py) verifies the release inputs, package metadata, tests, command results, lockfiles and worker records. It recomputes [individual request percentiles](summarize.py) and [paired benchmark decisions](replay.mjs) from raw measurements. [Six tests](test_review.py) cover sample counts, nearest ranks, changed package and platform labels, host metadata, rejected inputs and advisory bounds. These checks establish internal consistency. Authenticate the commit and package separately.

## Package and workflow

| Evidence | Finding |
| --- | --- |
| [Archive and member hashes](evidence/artifact.json) | `@hashgraphonline/ark30@0.4.0`, 399,040 bytes, SHA-256 `36a22ce0762511fa2116ae1e677e5966ea3076da1b5b891d1661c88c0b9c5b3b`. Nine members including Apache-2.0, NOTICE, types and third-party notices. The three files under `dist/` match the prior candidate. |
| [Inputs](evidence/source.json) · [Commands](evidence/commands.json) · [Test names](evidence/tests.json) | 118 tracked inputs. Two isolated builds produced identical npm bytes. All 31 commands passed, including 21 Rust test executions across overlapping suites and seven Node groups. A separate [14-test kit check](../../scripts/test_adaptive_040.py) rejected archive, workflow, source and timing inconsistencies. |
| [Runtime checks](evidence/package-review.json) · [Checker](package-review.mjs) | One WebAssembly instance served 32 concurrent first requests. The installed package loaded two JS files, had zero runtime dependencies, install hooks or WebAssembly imports and made zero observed fetch calls. WebAssembly measured 857,327 bytes and 271,192 bytes gzipped. |
| [Qualification](evidence/qualification.json) · [Preview](../../starters/adaptive-0.4/preview.mjs) | The reference host recovered one job after a lost response, rejected changed content, verified the original receipt after a policy upgrade and preserved `9007199254740993` as text. A historical receipt leaves delivery unknown. |
| [Dependency findings](evidence/dependencies.json) | Cargo Audit 0.22.2 checked five Cargo locks against 1,695 advisories at [RustSec revision a2b2d22](https://github.com/RustSec/advisory-db/tree/a2b2d223778c83426a56eee2f20ae3eb3127c50e) with warnings denied. No findings. |

The [all-features 0.3 host run](evidence/host-tests.json) separately passed 68 tests under Rust 1.89, including SQLite, recovery and CLI tests. This run overlaps the host subset in the qualification commands.

The local npm review matched the [OSV npm export](https://google.github.io/osv.dev/data/#per-ecosystem-downloads), generation `1798354136303875`, against all 234,871 records. The lock contains Playwright and playwright-core 1.66.0 and TypeScript 5.9.3. The only package match, [GHSA-7mvr-c777-76hp](https://github.com/advisories/GHSA-7mvr-c777-76hp), concerns Playwright before 1.55.1. No affected or unresolved versions remained. This is a snapshot. A [live npm registry audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/#audit-endpoints) was not run for this archive. The root workspace has a [separate security scope](../../SECURITY.md).

## Compatibility

[Installed-package worker suite](evidence/workers-conformance.json) · [15 session results](evidence/matrix.json) · [Raw sessions](evidence/sessions/)

| Test environment | Runtimes | Passed |
| --- | --- | ---: |
| macOS ARM64 | Node 24, Chromium 160, Chrome 159, Firefox 162, WebKit 27.2 | 5/5 |
| Linux ARM64 VM | Node 24 and 26, Chromium 160, Firefox 162, WebKit 27.2 | 5/5 |
| Linux x64 emulation | Node 24 and 26, Chromium 160, Firefox 162, WebKit 27.2 | 5/5 |

Each Node session checked the main thread and a worker. Each worker checked six profiles, both wallet orders, the 0.1.0 and 0.1.1 CLI transcripts, 86 rejection cases, 27 further stress rejections, 48 mixed operations and 24 messages. Checks included transferred buffers, the 8 MiB boundary, missing WebAssembly, fallback and restart. Browsers went offline before verification. Emulation provides compatibility evidence only. Playwright WebKit does not cover every Safari device.

## Paired worker measurements

The [first run](evidence/workers-final.json) and [repeat](evidence/workers-repeat.json) used the same baseline and candidate digests. The [benchmark method](../../sdk/portable-0.4/BENCHMARKS.md) alternates package order for eight pairs per engine per run. It records 96 fresh workers and 71,040 timed warm operations across both runs. The table sums import, initialization and first receipt per worker, excluding process launch and worker creation. Reductions are medians of within-pair percentages.

| Worker | Original median (ms) | Candidate median (ms) | Paired reduction | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Node | 54.96 | 10.42 | 81.0% | 16/16 |
| Chromium | 53.60 | 22.90 | 57.2% | 16/16 |
| WebKit | 42.00 | 30.00 | 27.9% | 16/16 |

The candidate adds 22,356 bytes over the 376,684-byte baseline, about 5.94%. Both runs passed the [predefined size and paired-median thresholds](../../sdk/portable-0.4/npm/test/statistics.mjs). The warm samples are batch means. Network download time and external signing latency are excluded.

### Individual requests

The [sampler](sample.mjs) alternates cloned and transferred buffers with one request in flight. Each of 18 sessions ran eight pairs. Each worker handled 24 warm-ups and 128 timed calls per buffer mode. The [worker](actor.mjs) measures verification separately. Round trips include buffer preparation, messages and response. Each percentile uses 1,024 measurements per package and mode. Timer resolution varies by engine.

| Metric over [73,728 requests](evidence/matrix.json) | Faster | Tied | Slower |
| --- | ---: | ---: | ---: |
| Worker p95 | 19 | 13 | 4 |
| Round trip p95 | 20 | 10 | 6 |
| Round trip p99 | 22 | 7 | 7 |

All six slower round-trip p95 comparisons were in Chromium on the Linux ARM64 VM. The largest observed candidate round trip was 111.8 ms, including 14.7 ms inside the worker. A [separate repeat](evidence/followup.json) measured 12,288 additional requests. It retained the same CPU assignments, archives and sampling method. The maximum candidate round trip was 5.2 ms in the repeat. Both datasets are retained. The cause of the variation remains open.

| Chromium CPU allowance | Initial copy p95 (ms) | Initial transfer p95 (ms) | Repeat copy p95 (ms) | Repeat transfer p95 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 2 | 3.1 → 3.4 | 3.0 → 3.4 | 1.7 → 1.8 | 1.8 → 1.8 |
| 2, second session | 2.7 → 2.9 | 2.7 → 3.0 | 1.8 → 1.8 | 1.8 → 1.8 |
| 8 | 2.1 → 2.5 | 2.1 → 2.5 | 1.4 → 1.3 | 1.4 → 1.3 |

[Repeat samples](evidence/followup/) show lower worker p95 in all six comparisons. CPU affinity does not reserve physical cores. Run on dedicated native hardware at application concurrency before setting a latency target. Keep the worker warm where possible. Only transfer a buffer when the sender can relinquish it.

## Earlier experiments

The original archive (SHA-256 starting `d3faaafe`) remains the comparison baseline. [Direct decoding and signing changes](evidence/prior/workers-loader.json) reduced startup cost. [Optimizing the whole module for speed](evidence/prior/workers-speed.json) grew the archive to 487,314 bytes, beyond the size budget. [Selective optimization](evidence/prior/workers-selective.json), [a second selection](evidence/prior/workers-mix.json) and the [finalist comparison](evidence/prior/workers-comparison.json) led to the [current Rust profile](../../sdk/portable-0.4/Cargo.toml).

The prior candidate (`4e44d09c`) had different packaging. Its [compatibility check](evidence/prior/workers-conformance.json), [paired run](evidence/prior/workers-final.json), [repeat](evidence/prior/workers-repeat.json) and [separate 73,728-call matrix](evidence/prior/matrix.json) remain replayable with the [earlier samples](evidence/prior/sessions/). Those counts are excluded from the current candidate totals. Only synthetic public fixtures and measurement records are included. The earlier tarballs are excluded.

## Reproduce on fresh inputs

Follow the [build guide](../../docs/adaptive-0.4.0.md) to populate caches and build the kit. For the package review, install the checked tarball in a disposable copy of the kit at `target/consumer/ark30-0.4.0` using the [offline installation steps](../../starters/adaptive-0.4/README.md). The runtime check verifies the pinned files before importing them. For the advisory check, provide a clean checkout of the cited RustSec revision and the OSV ZIP matching the recorded digest. Use the actual generation when refreshing.

```sh
node --permission --allow-fs-read=. qualification/adaptive-0.4/package-review.mjs target/consumer/ark30-0.4.0
python3 -B qualification/adaptive-0.4/dependencies.py target/advisory-db target/npm-osv.zip 1798354136303875 target/review.json
python3 -B qualification/adaptive-0.4/run.py mac-nodeWorker-check target/new/sessions
```

[The runner](run.py) accepts only pinned archives. Use `--help` for the complete session list. The full matrix needs local browsers, Chrome, cached Docker images at the listed digests, suitable CPU affinity and an independently obtained baseline. Containers run without networking and use read-only inputs. The following commands expect a fresh directory and `BASELINE` set to the absolute path of the original archive.

```sh
python3 -B qualification/adaptive-0.4/run.py all target/repeat/sessions --baseline "$BASELINE"
python3 -B qualification/adaptive-0.4/summarize.py target/repeat --write
```

For a new build with different bytes use the [standalone worker suite](../../sdk/portable-0.4/BENCHMARKS.md). A fresh candidate needs new evidence. Keep the existing records and assess any changes to timings and coverage separately.
