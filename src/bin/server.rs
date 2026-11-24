//! mTLS server: accepts many clients at once, and only those presenting a
//! certificate signed by certs/ca.pem. Each verified client is identified by
//! its certificate CN.
//!
//! Protocol: newline-delimited text. Commands:
//!   who        list connected clients
//!   anything   echoed back with your verified identity

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use mtls_demo::{CERT_DIR, common_name, load_certs, load_key, load_roots};
use rustls::ServerConfig;
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

type Online = Arc<Mutex<BTreeMap<SocketAddr, String>>>;

#[tokio::main]
async fn main() -> Result<()> {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:8443".into());

    // Client certificates must chain to this CA; connections without one fail
    // the handshake (that's the WebPkiClientVerifier default).
    let roots = load_roots(format!("{CERT_DIR}/ca.pem"))?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;

    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            load_certs(format!("{CERT_DIR}/server.pem"))?,
            load_key(format!("{CERT_DIR}/server.key"))?,
        )
        .context("server cert/key")?;
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind(&addr).await?;
    println!("listening on {addr} (mutual TLS required)");

    let online: Online = Default::default();
    loop {
        let (tcp, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let online = online.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(acceptor, tcp, peer, online).await {
                eprintln!("[{peer}] rejected/closed: {e:#}");
            }
        });
    }
}

async fn handle(acceptor: TlsAcceptor, tcp: TcpStream, peer: SocketAddr, online: Online) -> Result<()> {
    let tls = acceptor.accept(tcp).await.context("TLS handshake")?;

    // The chain is already verified; read the identity from the leaf cert.
    let name = {
        let (_, conn) = tls.get_ref();
        let leaf = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .context("no client certificate")?;
        common_name(leaf)?
    };
    println!("[{peer}] authenticated as {name}");
    online.lock().unwrap().insert(peer, name.clone());

    let (reader, mut writer) = tokio::io::split(tls);
    let mut lines = BufReader::new(reader).lines();
    writer
        .write_all(format!("welcome, {name}\n").as_bytes())
        .await?;

    let result: Result<()> = async {
        while let Some(line) = lines.next_line().await? {
            let reply = match line.trim() {
                "who" => {
                    let names: Vec<String> = online.lock().unwrap().values().cloned().collect();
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

    online.lock().unwrap().remove(&peer);
    println!("[{peer}] {name} disconnected");
    result
}
