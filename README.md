# mtls-demo

A minimal mutual-TLS setup in Rust: one server, many clients, each client
identified by its own certificate. Built on `rustls` 0.23 + `tokio-rustls`,
with `rcgen` to generate the PKI.

```
src/lib.rs           PEM loading + CN extraction (shared)
src/bin/certgen.rs   creates the CA, server cert and client certs
src/bin/server.rs    mTLS server (requires a valid client cert)
src/bin/client.rs    mTLS client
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
