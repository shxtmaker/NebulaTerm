//! Offline Ed25519 release signing & verification utility for NebulaTerm.
//!
//! Commands:
//!   nebulaterm-sign keygen --out <private-key-path>
//!   nebulaterm-sign sign --key <private-key-path> --input <file> --output <sig-file>
//!   nebulaterm-sign verify --pubkey <public-key-path> --input <file> --sig <sig-file>

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const SECRET_PREFIX: &str = "NEBULATERM-ED25519-SECRET-V1:";
const PUBLIC_PREFIX: &str = "NEBULATERM-ED25519-PUBLIC-V1:";

fn main() {
    if let Err(err) = run() {
        eprintln!("nebulaterm-sign error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        bail!(
            "Usage:\n  nebulaterm-sign keygen --out <key-path>\n  nebulaterm-sign sign --key <key-path> --input <file> --output <sig-path>\n  nebulaterm-sign verify --pubkey <pub-path> --input <file> --sig <sig-path>"
        );
    };

    match cmd {
        "keygen" => {
            let out = required_flag(&args[1..], "--out")?;
            cmd_keygen(Path::new(&out))
        }
        "sign" => {
            let key = required_flag(&args[1..], "--key")?;
            let input = required_flag(&args[1..], "--input")?;
            let output = required_flag(&args[1..], "--output")?;
            cmd_sign(Path::new(&key), Path::new(&input), Path::new(&output))
        }
        "verify" => {
            let pubkey = required_flag(&args[1..], "--pubkey")?;
            let input = required_flag(&args[1..], "--input")?;
            let sig = required_flag(&args[1..], "--sig")?;
            cmd_verify(Path::new(&pubkey), Path::new(&input), Path::new(&sig))
        }
        other => bail!("Unknown subcommand: {other}"),
    }
}

fn required_flag(args: &[String], name: &str) -> Result<String> {
    for window in args.windows(2) {
        if window[0] == name && !window[1].is_empty() {
            return Ok(window[1].clone());
        }
    }
    bail!("Missing required option {name}")
}

fn cmd_keygen(out_path: &Path) -> Result<()> {
    ensure!(
        !out_path.exists(),
        "Refusing to overwrite existing signing key: {}",
        out_path.display()
    );
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Create key directory {}", parent.display()))?;
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut())
        .map_err(|err| anyhow!("Generate Ed25519 secret seed: {err}"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();

    let encoded_secret =
        Zeroizing::new(format!("{SECRET_PREFIX}{}\n", BASE64.encode(seed.as_ref())));
    let mut secret_file = create_private_file(out_path)?;
    secret_file
        .write_all(encoded_secret.as_bytes())
        .context("Write private signing key")?;
    secret_file.sync_all().context("Sync private signing key")?;
    drop(secret_file);
    tighten_private_key_permissions(out_path)?;

    let pub_path = sibling_pub_path(out_path);
    let pub_bytes = verifying_key.to_bytes();
    let pub_content = format!("{PUBLIC_PREFIX}{}\n", BASE64.encode(pub_bytes));
    fs::write(&pub_path, pub_content)
        .with_context(|| format!("Write public key {}", pub_path.display()))?;

    println!("Generated offline Ed25519 release signing keypair:");
    println!("  Private key : {}", out_path.display());
    println!("  Public key  : {}", pub_path.display());
    println!("  Public b64  : {}", BASE64.encode(pub_bytes));
    println!("  Public hex  : {}", to_hex(&pub_bytes));
    println!("  Rust bytes  : {pub_bytes:?}");
    Ok(())
}

fn cmd_sign(key_path: &Path, input_path: &Path, output_path: &Path) -> Result<()> {
    let raw_key = Zeroizing::new(
        fs::read_to_string(key_path)
            .with_context(|| format!("Read private signing key {}", key_path.display()))?,
    );
    let trimmed = raw_key.trim();
    let b64 = trimmed
        .strip_prefix(SECRET_PREFIX)
        .context("Invalid NebulaTerm Ed25519 secret key header")?;
    let decoded = Zeroizing::new(
        BASE64
            .decode(b64.trim())
            .context("Decode Ed25519 secret key base64")?,
    );
    ensure!(
        decoded.len() == 32,
        "Ed25519 secret seed must be exactly 32 bytes"
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);

    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let data = fs::read(input_path)
        .with_context(|| format!("Read input file to sign {}", input_path.display()))?;
    let signature = signing_key.sign(&data);
    // 签发后立即使用派生公钥做严格验签自检。
    verifying_key
        .verify_strict(&data, &signature)
        .context("Self-verification of generated Ed25519 signature failed")?;

    let sig_b64 = format!("{}\n", BASE64.encode(signature.to_bytes()));
    fs::write(output_path, sig_b64)
        .with_context(|| format!("Write signature file {}", output_path.display()))?;
    println!(
        "Signed {} -> {} (public key hex: {})",
        input_path.display(),
        output_path.display(),
        to_hex(&verifying_key.to_bytes())
    );
    Ok(())
}

fn cmd_verify(pubkey_path: &Path, input_path: &Path, sig_path: &Path) -> Result<()> {
    let raw_pub = fs::read_to_string(pubkey_path)
        .with_context(|| format!("Read public key {}", pubkey_path.display()))?;
    let b64 = raw_pub
        .trim()
        .strip_prefix(PUBLIC_PREFIX)
        .context("Invalid NebulaTerm Ed25519 public key header")?;
    let pub_bytes = BASE64
        .decode(b64.trim())
        .context("Decode public key base64")?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow!("Ed25519 public key must be 32 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr).context("Invalid Ed25519 public key")?;

    let data = fs::read(input_path)
        .with_context(|| format!("Read signed input {}", input_path.display()))?;
    let raw_sig = fs::read_to_string(sig_path)
        .with_context(|| format!("Read signature {}", sig_path.display()))?;
    let sig_bytes = BASE64
        .decode(raw_sig.trim())
        .context("Decode signature base64")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("Ed25519 signature must be 64 bytes"))?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(&data, &signature)
        .context("Ed25519 signature verification failed")?;
    println!("Signature OK: {}", input_path.display());
    Ok(())
}

fn sibling_pub_path(private_path: &Path) -> PathBuf {
    if private_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
    {
        private_path.with_extension("pub")
    } else {
        let mut s = private_path.as_os_str().to_os_string();
        s.push(".pub");
        PathBuf::from(s)
    }
}

fn create_private_file(path: &Path) -> Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("Create private key file {}", path.display()))
}

fn tighten_private_key_permissions(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let whoami = std::process::Command::new("whoami.exe")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .context("Query current Windows user SID for key ACL")?;
        ensure!(whoami.status.success(), "whoami.exe failed");
        let line = String::from_utf8_lossy(&whoami.stdout);
        let sid = line
            .trim()
            .rsplit(',')
            .next()
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| s.starts_with("S-1-"))
            .context("Parse Windows user SID")?;
        let status = std::process::Command::new("icacls.exe")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F")])
            .status()
            .context("Tighten private key NTFS ACL via icacls")?;
        ensure!(
            status.success(),
            "icacls failed to restrict key permissions"
        );
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
