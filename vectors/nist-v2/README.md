# Additional SHA2 SLH-DSA cases

76 cases add SHA2-192s and SHA2-256s coverage: 20 key generation, 28 pure
signature generation and 28 external-interface signature verification cases.
The retained v1 corpus has 216 cases and remains unchanged.

`provenance.json` records the public NIST ACVP-Server revision, exact upstream
URLs, upstream SHA-256 hashes and subset hashes. `scripts/import_acvp_v2.py`
reconstructs this subset into a previously absent directory without overwrite.
`ark30-crypto/tests/nist.rs` executes all retained cases with the actual pinned
provider algorithms. Passing these examples is not ACVP certification or an
independent implementation audit.

The public fixtures are selections from the National Institute of Standards and Technology ACVP-Server corpus. [Original NIST notice](../NIST-NOTICE.txt)
