# Public synthetic TLS fixtures

Every file in this directory is test-only. `TEST-ONLY-leaf-key.der` is a deliberately
public Ed25519 private key for a synthetic certificate. Never use this key, CA or
certificate for a deployed service. No production/onion hosting key is included.

`root.der` and `other-root.der` are independent Ed25519 test CAs. `leaf.der` is a
directly issued Ed25519 server certificate for the synthetic onion identity encoding
the public Ed25519 base point (scalar 1); it is not a trusted deployment address.
The valid fixtures were issued 2026-11-06 with a 3650-day test validity. `expired.der`
uses the same leaf key and SAN but expired 2025-01-02. Their keys and names are
unrelated to the ignored live onion qualification service.

Generated with Git for Windows' OpenSSL 3.5.4 using `genpkey -algorithm ED25519`,
`req -new -x509` for CA certificates, `x509 -req` for the leaf, and `ca -startdate
20250101000000Z -enddate 20250102000000Z` for the expired leaf. DER export uses
`x509 -outform DER` and `pkcs8 -topk8 -nocrypt -outform DER`. Leaf extensions are
CA:FALSE, digitalSignature, serverAuth, and the exact synthetic DNS SAN. Both CAs
use critical CA:TRUE/pathlen:0 and keyCertSign/cRLSign extensions.

The test-only CA private keys were generated under ignored `.validation/a2-tls/`
and are not required to run these tests. Certificate renewal/rotation tests can
generate fresh unrelated fixtures; deployed trust records must never point here.
