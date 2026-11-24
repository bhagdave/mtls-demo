//! mTLS server: accepts many clients at once. Two kinds of connection:
//!
//! * With a client certificate signed by certs/ca.pem: a normal session,
//!   identified by the certificate CN. Commands (newline-delimited):
//!     who        list connected clients
//!     anything   echoed back with your verified identity
//!
//! * Without a client certificate: enrolment only. The client sends
//!     enrol <name> <token>
//!     <CSR PEM>
//!   and, if the single-use token from `certgen token` is valid and bound to
//!   that name, gets back `ok` followed by a signed certificate PEM.
//!   Anything else on an unauthenticated connection is refused.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mtls_demo::{
    CERT_DIR, CERT_END, CSR_END, ENROL_BANNER, common_name, hash_token, load_certs, load_key, load_roots,
    load_tokens, now_secs, save_tokens, valid_name,
};
use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DnType, ExtendedKeyUsagePurpose, Issuer,
    KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::ServerConfig;
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, Lines};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// How long issued client certificates are valid for.
const CLIENT_CERT_DAYS: i64 = 90;
/// Limits on what an unauthenticated peer can make us read.
const ENROL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CSR_LINES: usize = 100;

type Online = Arc<Mutex<BTreeMap<SocketAddr, String>>>;

struct State {
    online: Online,
    issuer: Issuer<'static, KeyPair>,
    /// Serialises read-check-update of the token file so a token can't be
    /// redeemed twice by two simultaneous enrolments.
    token_lock: Mutex<()>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:8443".into());

    // Client certs are verified against the CA *if presented*. Connections
    // without one are allowed through the handshake but may only enrol.
    let roots = load_roots(format!("{CERT_DIR}/ca.pem"))?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()?;

    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            load_certs(format!("{CERT_DIR}/server.pem"))?,
            load_key(format!("{CERT_DIR}/server.key"))?,
        )
        .context("server cert/key")?;
    let acceptor = TlsAcceptor::from(Arc::new(config));

    // The server signs enrolment CSRs, so it needs the CA key. See README.
    let ca_pem = std::fs::read_to_string(format!("{CERT_DIR}/ca.pem"))?;
    let ca_key = KeyPair::from_pem(&std::fs::read_to_string(format!("{CERT_DIR}/ca.key"))?)?;
    let state = Arc::new(State {
        online: Default::default(),
        issuer: Issuer::from_ca_cert_pem(&ca_pem, ca_key)?,
        token_lock: Mutex::new(()),
    });

    let listener = TcpListener::bind(&addr).await?;
    println!("listening on {addr} (mutual TLS required; enrolment open to token holders)");

    loop {
        let (tcp, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(acceptor, tcp, peer, state).await {
                eprintln!("[{peer}] rejected/closed: {e:#}");
            }
        });
    }
}

async fn handle(acceptor: TlsAcceptor, tcp: TcpStream, peer: SocketAddr, state: Arc<State>) -> Result<()> {
    let tls = acceptor.accept(tcp).await.context("TLS handshake")?;

    // If a cert was presented, rustls has already verified its chain.
    let name = {
        let (_, conn) = tls.get_ref();
        match conn.peer_certificates().and_then(|c| c.first()) {
            Some(leaf) => Some(common_name(leaf)?),
            None => None,
        }
    };

    let (reader, mut writer) = tokio::io::split(tls);
    let mut lines = BufReader::new(reader).lines();

    let Some(name) = name else {
        writer.write_all(format!("{ENROL_BANNER}\n").as_bytes()).await?;
        let result = enrol(&mut lines, &mut writer, peer, &state).await;
        if let Err(e) = &result {
            // Deliberately vague to the client; the detail goes in our log.
            let _ = writer.write_all(b"error: enrolment refused\n").await;
            eprintln!("[{peer}] enrolment refused: {e:#}");
        }
        let _ = writer.shutdown().await;
        return Ok(());
    };

    println!("[{peer}] authenticated as {name}");
    state.online.lock().unwrap().insert(peer, name.clone());
    writer.write_all(format!("welcome, {name}\n").as_bytes()).await?;

    let result: Result<()> = async {
        while let Some(line) = lines.next_line().await? {
            let reply = match line.trim() {
                "who" => {
                    let names: Vec<String> = state.online.lock().unwrap().values().cloned().collect();
                    format!("online: {}\n", names.join(", "))
                }
                msg => {
                    println!("[{name}] {msg}");
                    format!("{name} said: {msg}\n")
                }
            };
            writer.write_all(reply.as_bytes()).await?;
        }
        Ok(())
    }
    .await;

    state.online.lock().unwrap().remove(&peer);
    println!("[{peer}] {name} disconnected");
    result
}

/// Unauthenticated connection: the only thing it may do is redeem a token.
async fn enrol<R, W>(lines: &mut Lines<R>, writer: &mut W, peer: SocketAddr, state: &State) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // 1. Header: "enrol <name> <token>"
    let header = timeout(ENROL_TIMEOUT, lines.next_line())
        .await
        .context("timed out")??
        .context("closed before sending anything")?;
    let parts: Vec<&str> = header.split_whitespace().collect();
    let [cmd, name, token] = parts.as_slice() else {
        bail!("no client certificate and not an enrolment request");
    };
    if *cmd != "enrol" {
        bail!("no client certificate and not an enrolment request");
    }
    if !valid_name(name) {
        bail!("invalid client name {name:?}");
    }

    // 2. CSR, read up to its END line with size/time limits.
    let mut csr_pem = String::new();
    let read_csr = async {
        for _ in 0..MAX_CSR_LINES {
            let line = lines.next_line().await?.context("closed mid-CSR")?;
            csr_pem.push_str(&line);
            csr_pem.push('\n');
            if line.trim() == CSR_END {
                return Ok(());
            }
        }
        bail!("CSR too long")
    };
    timeout(ENROL_TIMEOUT, read_csr).await.context("timed out reading CSR")??;

    // 3. Parse the CSR. rcgen verifies its self-signature here, which proves
    //    the client holds the matching private key. Done before touching the
    //    token so a malformed CSR doesn't burn it.
    let csr = CertificateSigningRequestParams::from_pem(&csr_pem).context("bad CSR")?;

    // 4. Redeem the token atomically.
    {
        let _guard = state.token_lock.lock().unwrap();
        let mut tokens = load_tokens()?;
        let hash = hash_token(token);
        let rec = tokens
            .iter_mut()
            .find(|t| t.hash == hash)
            .context("unknown token")?;
        if rec.used {
            bail!("token already used (bound to {})", rec.name);
        }
        if rec.expires <= now_secs() {
            bail!("token expired (bound to {})", rec.name);
        }
        if rec.name != *name {
            bail!("token is bound to {}, not {name}", rec.name);
        }
        rec.used = true;
        save_tokens(&tokens)?;
    }

    // 5. Sign. Only the public key is taken from the CSR; everything else
    //    (subject, usages, validity, no CA bit, no SANs) is set by us, so a
    //    client can't request more than a plain client cert.
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, *name);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(CLIENT_CERT_DAYS);
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
    serial[0] &= 0x7f; // keep it positive
    params.serial_number = Some(SerialNumber::from_slice(&serial));

    let to_sign = CertificateSigningRequestParams { params, public_key: csr.public_key };
    let cert = to_sign.signed_by(&state.issuer)?;
    let pem = cert.pem();

    // Keep a copy of everything issued, for audit / later revocation.
    std::fs::create_dir_all(format!("{CERT_DIR}/issued"))?;
    std::fs::write(format!("{CERT_DIR}/issued/{name}-{}.pem", now_secs()), &pem)?;

    writer.write_all(b"ok\n").await?;
    writer.write_all(pem.as_bytes()).await?;
    debug_assert!(pem.trim_end().ends_with(CERT_END));
    println!("[{peer}] enrolled {name} (valid {CLIENT_CERT_DAYS} days)");
    Ok(())
}
