# Testing the ARK-30 0.4.0 package in workers

Use the source tree with Node 24 and the locked Rust 1.88.0 WebAssembly toolchain. The [CI workflow](../../.github/workflows/adaptive-040.yml) shows how to populate the dependency caches and install the locked Playwright browsers. These commands run from `sdk/portable-0.4/npm`. Use a new output path for each report. The suite needs permission to start local browser processes. It uses synthetic public fixtures throughout.

```sh
npm ci --offline --ignore-scripts --no-fund --no-audit
npm run build
npm test
npm run test:workers
npm run bench:workers -- --quick
```

The worker commands pack the current build, install it offline with lifecycle scripts disabled in a disposable consumer, then load only installed code. Rebuild after source changes. To test a prebuilt archive instead, supply both `--candidate` and `--candidate-sha256`. Use an independently trusted checksum. The runner executes the package being tested.

## Comparing a change

Keep the machine on stable power. Close other intensive workloads. Avoid compiling or running multiple benchmarks concurrently. Use one invocation for both versions. To compare against the original build, set BASELINE to an independently obtained copy of the archive. For other baselines replace the digest as well. The published evidence can be replayed without either tarball.

```sh
npm run bench:workers -- --baseline "$BASELINE" --baseline-sha256 d3faaafeaf7ea42e40e2fd8ddcb6294cc67c52b0ff6b8bb869b83108df0d4ad5 --out worker-comparison.json
```

If working with extracted archives, point the baseline and candidate options at those tarballs and supply each corresponding digest. A baseline is optional for characterization. The quick mode runs two fresh workers per package per engine with one batch each. Only the full paired mode makes a regression decision. A failed check raises an error. A regression writes the report and returns exit code 2. Preserve the JSON alongside both tarballs.

## What the tests cover

- Node imports the package by name through its exports in a module worker. Chromium and WebKit run module workers against the installed ESM files on an intercepted HTTPS origin. Only the controller, test modules and installed runtime are served. The context goes offline after imports and before WebAssembly initialization. Each trial uses a new worker. Browser trials also use a new browser context.
- All three run identical proof, historical approval, signing, cancellation, stale input and altered input checks. Worker tests exercise transferred and copied buffers, mixed requests, caller mutation, exact size limits, malformed inputs, recovery, a concurrent attempt to sign twice, and invalid or expired signatures in either slot. A separate worker must fail when WebAssembly is unavailable. A fresh worker must then succeed with the portable Base64 fallback.
- The complete release qualification also starts the reference host and verifies receipts from both sides of a real local policy change. A standalone worker test uses fixed public records and needs no host.

## How to read the numbers

Each full comparison runs eight paired rounds per engine. The two versions alternate which runs first. They share fixture bytes, batch sizes and workload order within a pair. Trials run serially. Each package sees eight fresh worker instances and five timed batches per warm workload per worker. Workloads rotate through the first position. Three warm-up calls precede the in-worker batches. Message tests have one warm-up round trip each. Every timed operation checks its result.

- `importMs` measures dynamic package import, including synthetic routing in browsers. `initMs` covers two simultaneous callers sharing initialization. `firstMs` covers the first receipt. `initAndFirst` is their last two phases combined. These exclude launching a process, creating the worker and importing the package. Engine or OS caches can survive worker termination.
- The six proof profiles use frozen reference inputs. `receiptText` and `receiptBytes` vary the representation of the same historical evidence. `receipt1MiB` pads that evidence with legal trailing whitespace to measure copying and parsing. It does not simulate an additional megabyte of signatures.
- `reviewAndAttach` reconstructs a hybrid review, confirms it, attaches two fixture signatures and checks the proof. Human interaction, key generation and external provider latency are excluded. `rpcClone` and `rpcTransfer` time sequential round trips including the sender's buffer copy, messaging, verification and reply. The page measures browser round trips without the Playwright control channel.
- Raw warm samples are elapsed milliseconds divided by the number of calls in each batch. The JSON includes the median, nearest-rank p95 and median absolute deviation across batch means. These p95 values do not measure individual request tails. Cold samples are per worker. With eight observations the startup p95 is the maximum.
- The paired percentage is the median of eight within-round percentage changes using the worker medians. A negative number means less elapsed time. Where the clock rounds a baseline to zero the percentage is unavailable.

The [default policy](npm/test/statistics.mjs) flags an archive over 10% larger, or a median paired slowdown over 15% with at least six slower pairs and a median increase over 0.15 ms for warm work or 3 ms for initialization plus the first receipt. Separate import and first-call times are diagnostic. These are engineering review thresholds. Reproduce suspicious differences on an idle runner and require correctness independently of timing. The sample size supports tuning on one machine. It cannot establish a service-level guarantee.

The [report checker](npm/test/verify-benchmark.mjs) reads a full paired JSON report followed by the baseline and candidate tarballs. It recomputes the digests, statistics and decision without importing the tarballs. Independently authenticate the files before relying on them. Repeating timings on a different machine requires a fresh paired run.
