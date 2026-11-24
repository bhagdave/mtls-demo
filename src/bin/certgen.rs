//! Generate a demo PKI for mutual TLS.
//!
//!   certgen init [NAME ...]   new CA, server cert, and client certs
//!                             (defaults to client-1 client-2 client-3),
//!                             plus an "intruder" signed by a different CA
//!   certgen add NAME          issue one more client cert from the existing CA
//!   certgen token NAME [TTL]  single-use enrolment token so a client can
//!                             generate its own key and get it signed
//!                             (default TTL 600s)

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use mtls_demo::{
    CERT_DIR, TokenRecord, hash_token, load_tokens, new_token, now_secs, save_tokens, valid_name,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("init") => {
            let names: Vec<String> = if args.len() > 1 {
                args[1..].to_vec()
            } else {
                (1..=3).map(|i| format!("client-{i}")).collect()
            };
            init(&names)
        }
        Some("add") => match args.get(1) {
            Some(name) => add(name),
            None => bail!("usage: certgen add NAME"),
        },
        Some("token") => {
            let Some(name) = args.get(1) else {
                bail!("usage: certgen token NAME [TTL_SECS]")
            };
            let ttl: u64 = args.get(2).map(|s| s.parse()).transpose()?.unwrap_or(600);
            token(name, ttl)
        }
        _ => bail!(
            "usage: certgen init [NAME ...] | certgen add NAME | certgen token NAME [TTL_SECS]"
        ),
    }
}

/// Create a single-use enrolment token bound to one client name.
fn token(name: &str, ttl: u64) -> Result<()> {
    if !valid_name(name) {
        bail!("client names may only contain letters, digits, '-' and '_'");
    }
    let token = new_token()?;
    let mut tokens = load_tokens()?;
    // Drop expired/used entries so the file doesn't grow forever.
    let now = now_secs();
    tokens.retain(|t| !t.used && t.expires > now);
    tokens.push(TokenRecord {
        hash: hash_token(&token),
        name: name.to_string(),
        expires: now + ttl,
        used: false,
    });
    save_tokens(&tokens)?;
    eprintln!("enrolment token for {name} (single use, expires in {ttl}s):");
    println!("{token}");
    Ok(())
}

fn init(names: &[String]) -> Result<()> {
    let dir = Path::new(CERT_DIR);
    fs::create_dir_all(dir.join("clients"))?;

    // 1. The CA that both sides trust.
    let (ca_pem, ca_key) = new_ca("mTLS Demo CA")?;
    write(dir.join("ca.pem"), &ca_pem)?;
    write(dir.join("ca.key"), &ca_key.serialize_pem())?;
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key)?;

    // 2. Server certificate: SANs must match the name clients dial.
    let mut params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    params.distinguished_name.push(DnType::CommonName, "mtls-demo-server");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, &issuer)?;
    write(dir.join("server.pem"), &cert.pem())?;
    write(dir.join("server.key"), &key.serialize_pem())?;
    println!("server   -> certs/server.pem (SAN: localhost, 127.0.0.1)");

    // 3. One certificate per client, all from the same CA.
    for name in names {
        issue_client(name, &issuer, dir)?;
    }

    // 4. A client from an unrelated CA, for testing rejection.
    let (rogue_pem, rogue_key) = new_ca("Rogue CA")?;
    let rogue = Issuer::from_ca_cert_pem(&rogue_pem, rogue_key)?;
    issue_client("intruder", &rogue, dir)?;
    println!("           (intruder is signed by a different CA and should be rejected)");
    Ok(())
}

fn add(name: &str) -> Result<()> {
    let dir = Path::new(CERT_DIR);
    let ca_pem = fs::read_to_string(dir.join("ca.pem")).context("run `certgen init` first")?;
    let ca_key = KeyPair::from_pem(&fs::read_to_string(dir.join("ca.key"))?)?;
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key)?;
    issue_client(name, &issuer, dir)
}

fn new_ca(cn: &str) -> Result<(String, KeyPair)> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key))
}

fn issue_client(name: &str, issuer: &Issuer<'_, KeyPair>, dir: &Path) -> Result<()> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, issuer)?;
    write(dir.join(format!("clients/{name}.pem")), &cert.pem())?;
    write(dir.join(format!("clients/{name}.key")), &key.serialize_pem())?;
    println!("client   -> certs/clients/{name}.pem");
    Ok(())
}

fn write(path: impl AsRef<Path>, contents: &str) -> Result<()> {
    fs::write(path.as_ref(), contents).with_context(|| format!("writing {}", path.as_ref().display()))
}
