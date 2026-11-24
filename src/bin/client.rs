//! mTLS client.
//!
//!   client NAME [--addr HOST:PORT] [--hold SECS] [MESSAGE ...]
//!   client --no-cert [--addr HOST:PORT]      (should be rejected)
//!   client keygen NAME                       new private key + CSR, locally
//!   client enrol NAME TOKEN [--addr H:P]     send CSR with a one-time token,
//!                                            save the signed cert
//!
//! Loads certs/clients/NAME.pem + .key, verifies the server against
//! certs/ca.pem, sends each MESSAGE (or lines from stdin if none), then
//! asks the server who is online.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mtls_demo::{CERT_DIR, CERT_END, CSR_END, ENROL_BANNER, load_certs, load_key, load_roots, valid_name};
use rcgen::{CertificateParams, DnType, KeyPair};
use tokio_rustls::client::TlsStream;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match argv.first().map(String::as_str) {
        Some("keygen") => {
            let name = argv.get(1).context("usage: client keygen NAME")?;
            return keygen(name);
        }
        Some("enrol") => return enrol(&argv[1..]).await,
        _ => {}
    }

    let mut addr = "127.0.0.1:8443".to_string();
    let mut name: Option<String> = None;
    let mut no_cert = false;
    let mut hold = 0u64;
    let mut messages = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--addr" => addr = args.next().context("--addr needs a value")?,
            "--hold" => hold = args.next().context("--hold needs seconds")?.parse()?,
            "--no-cert" => no_cert = true,
            _ if name.is_none() && !no_cert => name = Some(a),
            _ => messages.push(a),
        }
    }

    let roots = load_roots(format!("{CERT_DIR}/ca.pem"))?;
    let builder = ClientConfig::builder().with_root_certificates(roots);
    let config = if no_cert {
        builder.with_no_client_auth()
    } else {
        let Some(name) = &name else {
            bail!("usage: client NAME [--addr HOST:PORT] [--hold SECS] [MESSAGE ...]")
        };
        builder.with_client_auth_cert(
            load_certs(format!("{CERT_DIR}/clients/{name}.pem"))?,
            load_key(format!("{CERT_DIR}/clients/{name}.key"))?,
        )?
    };
    let connector = TlsConnector::from(Arc::new(config));

    let tls = connect(&connector, &addr).await?;
    let (reader, mut writer) = tokio::io::split(tls);
    let mut lines = BufReader::new(reader).lines();

    // With TLS 1.3 the server checks the client cert after the client thinks
    // the handshake is done, so a rejection shows up on the first read.
    let welcome = lines
        .next_line()
        .await
        .context("server rejected us")?
        .context("server closed the connection (client certificate rejected?)")?;
    if !welcome.starts_with("welcome") {
        bail!("no valid client certificate: server only allows enrolment on this connection");
    }
    println!("< {welcome}");

    if messages.is_empty() {
        let mut stdin = BufReader::new(tokio::io::stdin()).lines();
        while let Some(line) = stdin.next_line().await? {
            send(&mut writer, &mut lines, &line).await?;
        }
    } else {
        for m in &messages {
            send(&mut writer, &mut lines, m).await?;
        }
        if hold > 0 {
            tokio::time::sleep(Duration::from_secs(hold)).await;
        }
        send(&mut writer, &mut lines, "who").await?;
    }
    writer.shutdown().await?; // sends TLS close_notify
    Ok(())
}

async fn send<W, R>(writer: &mut W, lines: &mut tokio::io::Lines<R>, msg: &str) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncBufRead + Unpin,
{
    writer.write_all(format!("{msg}\n").as_bytes()).await?;
    match lines.next_line().await? {
        Some(reply) => println!("< {reply}"),
        None => bail!("server closed the connection"),
    }
    Ok(())
}

async fn connect(connector: &TlsConnector, addr: &str) -> Result<TlsStream<TcpStream>> {
    // Must match a SAN on the server cert.
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr).to_string();
    let server_name = ServerName::try_from(host)?;
    let tcp = TcpStream::connect(addr).await.with_context(|| format!("connecting to {addr}"))?;
    connector.connect(server_name, tcp).await.context("TLS handshake")
}

/// Generate this client's key pair and CSR. The private key never leaves
/// this machine; only the CSR (public key + requested name) is sent.
fn keygen(name: &str) -> Result<()> {
    if !valid_name(name) {
        bail!("client names may only contain letters, digits, '-' and '_'");
    }
    let dir = format!("{CERT_DIR}/clients");
    std::fs::create_dir_all(&dir)?;
    let key_path = format!("{dir}/{name}.key");
    if std::path::Path::new(&key_path).exists() {
        bail!("{key_path} already exists; refusing to overwrite a private key");
    }
    let key = KeyPair::generate()?;
    write_private(&key_path, &key.serialize_pem())?;
    std::fs::write(format!("{dir}/{name}.csr"), make_csr(name, &key)?)?;
    println!("wrote {key_path} (private, stays here) and {dir}/{name}.csr");
    Ok(())
}

/// Connect *without* a client cert, redeem a token, save the signed cert.
async fn enrol(args: &[String]) -> Result<()> {
    let mut addr = "127.0.0.1:8443".to_string();
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--addr" {
            addr = it.next().context("--addr needs a value")?.clone();
        } else {
            pos.push(a.clone());
        }
    }
    let [name, token] = pos.as_slice() else {
        bail!("usage: client enrol NAME TOKEN [--addr HOST:PORT]")
    };

    let dir = format!("{CERT_DIR}/clients");
    let csr_path = format!("{dir}/{name}.csr");
    let key_path = format!("{dir}/{name}.key");
    let csr = if std::path::Path::new(&csr_path).exists() {
        std::fs::read_to_string(&csr_path)?
    } else if std::path::Path::new(&key_path).exists() {
        // Re-enrolment / renewal: new CSR for the key we already have.
        make_csr(name, &KeyPair::from_pem(&std::fs::read_to_string(&key_path)?)?)?
    } else {
        keygen(name)?;
        std::fs::read_to_string(&csr_path)?
    };

    // We still verify the *server* against ca.pem, so the token can't be
    // phished by something pretending to be the server.
    let config = ClientConfig::builder()
        .with_root_certificates(load_roots(format!("{CERT_DIR}/ca.pem"))?)
        .with_no_client_auth();
    let tls = connect(&TlsConnector::from(Arc::new(config)), &addr).await?;
    let (reader, mut writer) = tokio::io::split(tls);
    let mut lines = BufReader::new(reader).lines();

    let banner = lines.next_line().await?.context("server closed the connection")?;
    if banner != ENROL_BANNER {
        bail!("unexpected server greeting: {banner}");
    }
    writer.write_all(format!("enrol {name} {token}\n{}", csr.trim_end()).as_bytes()).await?;
    writer.write_all(b"\n").await?;
    debug_assert!(csr.trim_end().ends_with(CSR_END));

    let status = lines.next_line().await?.context("server closed the connection")?;
    if status != "ok" {
        bail!("{}", status.trim_start_matches("error: "));
    }
    let mut pem = String::new();
    while let Some(line) = lines.next_line().await? {
        pem.push_str(&line);
        pem.push('\n');
        if line.trim() == CERT_END {
            break;
        }
    }
    let _ = writer.shutdown().await;
    if !pem.trim_end().ends_with(CERT_END) {
        bail!("incomplete certificate from server");
    }
    let cert_path = format!("{dir}/{name}.pem");
    std::fs::write(&cert_path, &pem)?;
    let _ = std::fs::remove_file(&csr_path);
    println!("enrolled: wrote {cert_path}. Connect with: client {name}");
    Ok(())
}

fn make_csr(name: &str, key: &KeyPair) -> Result<String> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, name);
    Ok(params.serialize_request(key)?.pem()?)
}

fn write_private(path: &str, contents: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)?;
        Ok(())
    }
}
