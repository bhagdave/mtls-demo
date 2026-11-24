//! Shared helpers for loading PEM material and reading client identity.

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

pub const CERT_DIR: &str = "certs";

/// Load every certificate in a PEM file (leaf first, then any chain).
pub fn load_certs(path: impl AsRef<Path>) -> Result<Vec<CertificateDer<'static>>> {
    let path = path.as_ref();
    CertificateDer::pem_file_iter(path)
        .with_context(|| format!("opening {}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", path.display()))
}

/// Load a single private key (PKCS#8, PKCS#1 or SEC1) from a PEM file.
pub fn load_key(path: impl AsRef<Path>) -> Result<PrivateKeyDer<'static>> {
    let path = path.as_ref();
    PrivateKeyDer::from_pem_file(path).with_context(|| format!("reading key {}", path.display()))
}

/// Build a trust store containing the CA certificate(s) in `path`.
pub fn load_roots(path: impl AsRef<Path>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots.add(cert)?;
    }
    Ok(roots)
}

// ---------------------------------------------------------------------------
// Enrolment tokens
//
// Stored in certs/tokens.txt, one per line:
//     <sha256(token) hex> <client name> <expires unix secs> <used 0|1>
// Only the hash is kept, so reading the file doesn't reveal usable tokens.
// ---------------------------------------------------------------------------

pub const TOKEN_FILE: &str = "certs/tokens.txt";

/// Marks the end of a PEM block sent during enrolment.
pub const CSR_END: &str = "-----END CERTIFICATE REQUEST-----";
/// First line the server sends on a connection without a client certificate.
pub const ENROL_BANNER: &str = "enrol-only";
pub const CERT_END: &str = "-----END CERTIFICATE-----";

#[derive(Debug, Clone)]
pub struct TokenRecord {
    pub hash: String,
    pub name: String,
    pub expires: u64,
    pub used: bool,
}

pub fn hash_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn new_token() -> Result<String> {
    let mut buf = [0u8; 24];
    getrandom::fill(&mut buf).map_err(|e| anyhow!("rng: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_tokens() -> Result<Vec<TokenRecord>> {
    let text = match std::fs::read_to_string(TOKEN_FILE) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context("reading token file"),
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() != 4 {
                anyhow::bail!("malformed token line: {l}");
            }
            Ok(TokenRecord {
                hash: f[0].to_string(),
                name: f[1].to_string(),
                expires: f[2].parse()?,
                used: f[3] == "1",
            })
        })
        .collect()
}

pub fn save_tokens(tokens: &[TokenRecord]) -> Result<()> {
    let body: String = tokens
        .iter()
        .map(|t| format!("{} {} {} {}\n", t.hash, t.name, t.expires, t.used as u8))
        .collect();
    // write-then-rename so a crash can't leave a half-written file
    let tmp = format!("{TOKEN_FILE}.tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, TOKEN_FILE)?;
    Ok(())
}

/// Client names end up in file paths and certificate subjects, so keep them boring.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Extract the Subject Common Name from a DER certificate. The server uses
/// this as the client's identity once rustls has verified the chain.
pub fn common_name(cert: &CertificateDer<'_>) -> Result<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|e| anyhow!("bad client certificate: {e}"))?;
    parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("client certificate has no CN"))
}
