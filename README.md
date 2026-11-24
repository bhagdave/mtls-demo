# mtls-demo

A minimal mutual-TLS setup in Rust: one server, many clients, each client
identified by its own certificate. Built on `rustls` 0.23 + `tokio-rustls`,
with `rcgen` to generate the PKI.

```
src/lib.rs           PEM loading + CN extraction (shared)
src/bin/certgen.rs   creates the CA, server and client certs, enrolment tokens
src/bin/server.rs    mTLS server (valid client cert, or enrol with a token)
src/bin/client.rs    mTLS client, plus keygen/enrol
```

## Quick start

Run everything from the project root (paths are relative to `certs/`).

```sh
cargo build

# CA + server cert + client-1..3, plus an "intruder" signed by a rogue CA
cargo run -q --bin certgen -- init
# or name your own clients:  cargo run -q --bin certgen -- init alice bob

# terminal 1
cargo run -q --bin server            # listens on 127.0.0.1:8443

# terminal 2, 3, ... — interactive (type lines, `who` lists connected clients)
cargo run -q --bin client -- client-1
cargo run -q --bin client -- client-2

# or one-shot
cargo run -q --bin client -- client-3 "hello"
```

## Things to try

| Command | Expected |
|---|---|
| `client client-1` + `client client-2` in two terminals, then `who` | both listed as online, each with its own identity |
| `certgen add client-4` then `client client-4 hi` | works with no server restart: the server trusts the CA, not a list of certs |
| `client intruder hi` | rejected: `UnknownCA` (server logs `UnknownIssuer`) |
| `client --no-cert` | rejected: `CertificateRequired` |
| `client client-1 --addr localhost:8443 hi` | works: `localhost` is a SAN on the server cert |

To test across machines, start the server with `server 0.0.0.0:8443` and add
the server's hostname/IP to the SAN list in `certgen.rs`, then re-run `init`
and copy `certs/ca.pem` plus that client's `.pem`/`.key` to the other machine.

## Self-enrolment (clients generate their own keys)

Instead of `certgen add`, a client can create its own key pair and get it
signed using a single-use token. The private key never leaves the client.

```sh
# admin, on the server machine: token bound to one name, default 10 min
cargo run -q --bin certgen -- token laptop          # optional TTL: token laptop 3600

# on the client machine (needs certs/ca.pem to verify the server)
cargo run -q --bin client -- keygen laptop          # optional: enrol does it if needed
cargo run -q --bin client -- enrol laptop <TOKEN> [--addr host:8443]
cargo run -q --bin client -- laptop                 # now a normal mTLS client
```

To renew, issue a fresh token and run `enrol` again: it reuses the existing key.

How it works:

1. `certgen token` stores **only the SHA-256 hash** of the token in
   `certs/tokens.txt`, with the bound name, an expiry time and a used flag.
2. The server's verifier uses `.allow_unauthenticated()`. A connection *with*
   a client cert must still chain to the CA. A connection *without* one gets
   an `enrol-only` banner and can do nothing except send
   `enrol <name> <token>` + a CSR. The client still verifies the server
   against `ca.pem`, so a fake server can't harvest tokens.
3. The server parses the CSR (rcgen checks its signature, which proves the
   client holds the private key). Then, under a lock, it checks the token
   (known, unused, unexpired, bound to *this* name) and marks it used.
4. It signs a certificate using **only the CSR's public key**. The CN,
   ClientAuth EKU, 90-day validity and absence of CA/SAN extensions are all
   set by the server, so a CSR asking for `CN=admin` or `CA:TRUE` still
   gets a plain client cert for the token's name. A copy goes to `certs/issued/`.
5. The client gets a generic `enrolment refused` on any failure. The real
   reason is only in the server log.

| Test | Result |
|---|---|
| keygen → enrol → connect | works |
| same token twice | refused (`token already used`) |
| tablet's token presented as `phone` | refused, and the token is *not* burned |
| expired token / made-up token / tampered CSR | refused |
| CSR asking for `CN=admin`, `CA:TRUE`, server SAN | issued as `CN=sneaky`, ClientAuth only |
| 5 simultaneous enrolments with one token | exactly 1 cert issued |
| `client --no-cert hi` | fails immediately: enrolment-only connection |

**Production caveat:** the server now holds `ca.key`. In a real system put
signing behind a separate small service (or `step-ca`), use an intermediate
CA rather than the root, and deliver tokens out of band.

## How it works

- **Server** — `WebPkiClientVerifier::builder(ca_roots).build()` makes client
  certs mandatory and checks they chain to `certs/ca.pem`. After the handshake
  `conn.peer_certificates()` gives the verified leaf, and its CN becomes the
  client identity (authorisation decisions would hang off this).
- **Client** — trusts the same CA for the server, and presents its own cert
  via `with_client_auth_cert`. The `ServerName` must match a server SAN.
- **TLS 1.3 detail** — the client finishes its side of the handshake before
  the server has checked the client cert, so a rejection surfaces on the
  client's first *read*, not on `connect()`. The client handles that.

## Going further

- **Revocation**: `WebPkiClientVerifier::builder(..).with_crls(..)`, or use
  short-lived certs with automated renewal (e.g. `step-ca`).
- **Allow-list by identity**: check the CN/SAN against a table after the handshake.
- **HTTP/gRPC**: the same `ServerConfig` works under `axum`/`hyper`; `tonic`
  has `ServerTlsConfig::client_ca_root(..)` built in.

## Notes

- `certs/ca.key` is the demo CA's private key. Fine for testing; never ship
  a real CA key alongside the services.
- rustls' default crypto provider (`aws-lc-rs`) needs a C compiler and
  CMake to build (Xcode CLT on macOS, `build-essential cmake` on Debian/Ubuntu).
