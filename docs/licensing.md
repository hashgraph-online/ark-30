# ARK-30 licensing and redistribution

HOL licenses its ARK-30 Rust SDK, including Adaptive, under the [Apache License, Version 2.0](../LICENSE). The license text matches [HOL Guard](https://github.com/hashgraph-online/hol-guard/blob/main/LICENSE). ARK-30 retains its own [copyright and attribution notice](../NOTICE).

You can use, modify and redistribute the SDK in source or binary form, including in commercial software. Follow [section 4](https://www.apache.org/licenses/LICENSE-2.0#redistribution) when redistributing it. Give recipients a copy of the license, identify files you changed, preserve applicable notices and include the relevant NOTICE attributions in a permitted location. Section 6 addresses trademarks. The project’s publication checks govern releases by HOL to its registry accounts.

## Third-party materials

The project license covers HOL's work. Keep the original licenses and notices for third-party materials. An isolated Adaptive source archive declares its dependencies in Cargo.toml. An offline bundle also contains their source files. Binary distributors should account for every component they ship, including native libraries.

| Material | Terms and packaging |
| --- | --- |
| RustCrypto signature and SLH-DSA sources | Both keep their upstream Apache-2.0 OR MIT terms and license files. See the [metadata changes and provenance](../vendor/README.md). |
| NIST fixtures | Acknowledge NIST, keep its [entire notice](../vectors/NIST-NOTICE.txt) and document changes to the test material. |
| Registry dependencies | The [inventory](../qualification/adaptive/evidence/licenses.json) groups each locked package by its declared expression. Preserve applicable license, attribution and disclaimer text, including MIT and BSD notices. |
| Unicode data and tables | Retain the [Unicode notice](https://www.unicode.org/license.txt). Both locked versions of `unicode-ident` combine this with a choice of MIT or Apache-2.0 for code. |
| Bundled native code | Keep the upstream MIT notice in `secp256k1-sys/depend/secp256k1/COPYING` in addition to the Rust wrapper's CC0 terms. `zstd-sys` declares both BSD-3-Clause and BSD-2-Clause. The qualification fixture uses [SQLite](https://sqlite.org/copyright.html) through MIT-licensed bindings. |
| Workspace-only materials | Preserve the separate D-Bus COPYING files in the `libdbus-sys` source bundle. The optional Linux keyring uses the system library through pkg-config. The [Graphosaurus artwork](https://docs.rs/crate/petgraph/0.8.3/source/assets/images/LICENSE.md) in both `petgraph` versions retains [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Keep attribution and license adaptations of the artwork on those terms. Neither dependency appears in the isolated Adaptive packages. |

An [SPDX expression](https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/) with `OR` allows a choice. `AND` requires both sets of terms. For example, `r-efi` 5.3.0 and 6.0.0 offer MIT or Apache-2.0 as alternatives to LGPL-2.1-or-later. The inventory preserves the original expressions, including Cargo's older slash notation.

## Reproduce the review

The four lockfiles contain 508 distinct registry package versions. The workspace references 467, each isolated candidate references 110 and the qualification application references 124. Counts overlap. The inventory records all four lockfile digests. It covers declared Cargo licenses across targets. Check native components, platform libraries and the actual notices in a final binary or installer separately.

Run the first two commands from the repository root. For the third, populate Cargo's registry cache for all four locks with the release workflow or the fetch steps in the [qualification guide](adaptive-release-gates.md).

```sh
python3 -B scripts/check_vendor.py
python3 -B scripts/check_licenses.py
python3 -B scripts/check_licenses.py --cache "${CARGO_HOME:-$HOME/.cargo}/registry/cache"
```

The cache check compares each archive against its lockfile checksum before reading its Cargo manifest. It also records the paths and digests of nested files with conventional license and notice names. It cannot identify every term embedded in source comments. To review a dependency change, pass `--output` with a new file path alongside `--cache`. Review the resulting changes and upstream notices before updating the recorded inventory.
