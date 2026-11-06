# ADR 0002: Authenticated onion service channel

Date: 2026-11-06. Status: selected for private implementation and synthetic
qualification; production account/cryptographic review gates from ADR 0001 remain.

## Decision

Use TLS 1.3 inside the existing onion stream. Provision one private service CA,
canonical onion hostname, virtual port, trust revision and serialized OPAQUE server
public-key pin through trusted application/operator configuration. Rustls WebPKI
must validate the certificate chain, validity and exact DNS SAN against that record.
Do not use OS/public roots, TOFU, custom certificate-verification bypasses, remote
trust discovery, redirects, plaintext fallback, TLS 1.2, early data or resumption.
The server's initial certificate/key profile is Ed25519; application TLS terminates
in the Rust server, beyond the local Tor forwarding hop. ALPN is `mestor/1`.

[RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html) defines a 32-byte
`tls-exporter` binding using label `EXPORTER-Channel-Binding` and empty context.
It is a channel identifier, not a secret encryption key. Use it for one authentication
mechanism instance per TLS connection, then close that connection on success or
failure. Registration, login and future authenticated session establishment must
not share an exporter-bearing connection. No reusable session token or ratchet
material is derived from this exporter.

The application OPAQUE AKE context is a fixed canonical encoding of a Mestor domain
label/version, protocol version, onion hostname, virtual port, trust revision,
expected serialized OPAQUE server public key and the exporter. Preserve it from
KE1/KE2 through KE3; never substitute finish-time arguments for saved state.
Use stable account IDs as client identifiers and the library's public-key default
as server identifier; transport/trust revisions belong in AKE context, not the
persistent registration envelope identity.

[RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html#section-3.2) requires a
server-authenticated confidential registration channel. A5 must admit registration
only through the verified TLS channel and verify the returned OPAQUE server public
key against the provisioned pin before releasing any upload/export key. Login must
verify the AKE, pinned server key and saved context before releasing session/export
material. The transport increment supplies typed channel/context data and synthetic
integration tests; it does not enable account endpoints or implement a new PAKE.

## Provisioning and rotation

The public trust record is installed with the application or by a trusted operator;
the server loads the matching record. Its CA and OPAQUE key are separate trust
anchors with separate private-key storage. A checksum, the onion's initial response,
or a user-provided server URL cannot authorize a new record. Real native bundle
installation and persisted anti-rollback state remain client-storage work.

For this private alpha, trust changes require coordinated out-of-band installation
on server and clients with a strictly higher revision. A5/client storage must retain
the highest accepted revision. Mismatched revisions fail authentication; no remote
update, automatic downgrade or overlap/rotation protocol is implemented. Recover
the same onion/CA/OPAQUE keys from an operator-controlled backup. Losing/changing
the OPAQUE server key requires an explicitly designed credential migration or
re-enrollment; changing the TLS certificate under the same CA does not change it.

## Acceptance and limits

Test actual Rustls handshakes: valid chain/name, wrong CA/name/key, expiry, wrong
ALPN, TLS downgrade, plaintext, timeout, distinct connections and matching endpoint
exporters. Feed the saved context into the selected OPAQUE library's synthetic
tests; a different TLS connection/context must fail. Keep server handshake tasks,
deadlines, parsing and logs bounded. Retest the dependency/source boundary after
adding the Tokio TLS adapter. Native Android/app lifecycle, physical ARM64, the
existing raw advisory findings and independent protocol review remain open.
