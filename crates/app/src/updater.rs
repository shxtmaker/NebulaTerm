//! 内置版本检查与更新下载器（支持 Gitea 与 GitHub 仓库 Release / Tag 查询）。
//!
//! 安全保障（R06）：
//! - 全链路强制 HTTPS（拒绝 `http://` 及其他非 HTTPS scheme，`curl` 强制 `--proto =https --proto-redir =https --tlsv1.2`）。
//! - 离线 Ed25519 公钥内置验证：必须先对 `SHA256SUMS.txt` 原始字节验证 `SHA256SUMS.txt.sig`，
//!   再流式核对 `.part` 临时安装包 SHA-256 摘要，校验通过后原子落盘并仅允许拉起已验签安装器。

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
pub const SHA256SUMS_SIG_ASSET_NAME: &str = "SHA256SUMS.txt.sig";
const MAX_METADATA_ASSET_BYTES: usize = 256 * 1024;

/// 官方离线 Ed25519 发布签名公钥（32 字节；对应私钥离线保存在仓库外，永不入库）。
/// Public hex: `1a825cb0960e14bd25dbfeae20df1a7f50c9e54ca019380ab590eadfdef9c700`
pub const RELEASE_SIGNING_PUBLIC_KEY: [u8; 32] = [
    26, 130, 92, 176, 150, 14, 20, 189, 37, 219, 254, 174, 32, 223, 26, 127, 80, 201, 229, 76, 160,
    25, 56, 10, 181, 144, 234, 223, 222, 249, 199, 0,
];

/// 语义化版本号（支持可选预发布后缀，如 `0.2.0-rc.1`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        if trimmed.is_empty() {
            return None;
        }
        let (core, pre) = match trimmed.split_once('-') {
            Some((left, right)) if !right.trim().is_empty() => {
                (left, Some(right.trim().to_owned()))
            }
            Some((left, _)) => (left, None),
            None => (trimmed, None),
        };
        let core = core.split('+').next().unwrap_or(core);
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{}", self.major, self.minor, self.patch, pre),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: SemVer,
    pub name: String,
    pub body: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate {
        current: String,
        latest: ReleaseInfo,
    },
    UpdateAvailable {
        current: String,
        latest: ReleaseInfo,
    },
}

/// 已通过 Ed25519 签名与 SHA-256 双重校验的本地安装包记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDownload {
    pub path: PathBuf,
    pub sha256_hex: String,
    pub filename: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoProvider {
    Gitea {
        base_url: String,
        owner: String,
        repo: String,
    },
    GitHub {
        owner: String,
        repo: String,
    },
}

impl RepoProvider {
    pub fn latest_release_api_url(&self) -> String {
        match self {
            Self::Gitea {
                base_url,
                owner,
                repo,
            } => format!("{base_url}/api/v1/repos/{owner}/{repo}/releases/latest"),
            Self::GitHub { owner, repo } => {
                format!("https://api.github.com/repos/{owner}/{repo}/releases/latest")
            }
        }
    }

    pub fn tags_api_url(&self) -> String {
        match self {
            Self::Gitea {
                base_url,
                owner,
                repo,
            } => format!("{base_url}/api/v1/repos/{owner}/{repo}/tags"),
            Self::GitHub { owner, repo } => {
                format!("https://api.github.com/repos/{owner}/{repo}/tags")
            }
        }
    }

    pub fn tag_web_url(&self, tag: &str) -> String {
        match self {
            Self::Gitea {
                base_url,
                owner,
                repo,
            } => format!("{base_url}/{owner}/{repo}/releases/tag/{tag}"),
            Self::GitHub { owner, repo } => {
                format!("https://github.com/{owner}/{repo}/releases/tag/{tag}")
            }
        }
    }
}

/// 校验并解析 `https://host[:port]/owner/repo` 形式的 Git 仓库地址（R06: 严禁 `http://`）。
pub fn parse_repo_url(raw: &str) -> Result<RepoProvider> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(
        !trimmed.is_empty() && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Enter a valid repository URL without spaces or control characters"
    );
    let rest = trimmed.strip_prefix("https://").context(
        "Update repository URL must start with https:// (insecure http:// is forbidden)",
    )?;

    let mut segments = rest.split('/').filter(|part| !part.is_empty());
    let host = segments
        .next()
        .context("Repository URL is missing a host")?;
    let owner = segments
        .next()
        .context("Repository URL is missing an owner segment")?;
    let repo_raw = segments
        .next()
        .context("Repository URL is missing a repository name")?;
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    ensure!(
        !owner.is_empty() && !repo.is_empty(),
        "Invalid repository owner/name"
    );

    if host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("www.github.com") {
        Ok(RepoProvider::GitHub {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
        })
    } else {
        Ok(RepoProvider::Gitea {
            base_url: format!("https://{host}"),
            owner: owner.to_owned(),
            repo: repo.to_owned(),
        })
    }
}

/// 校验可安全传递给浏览器、`git` 或 `curl` 的 HTTPS URL（仅允许 `https://`）。
pub fn validate_https_url(url: &str) -> Result<&str> {
    let trimmed = url.trim();
    ensure!(
        trimmed.starts_with("https://")
            && trimmed.len() > "https://".len()
            && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Update URL must use https:// without spaces or control characters"
    );
    Ok(trimmed)
}

/// 判断附件名称是否为校验元数据文件（`SHA256SUMS.txt` / `SHA256SUMS.txt.sig`）。
pub fn is_verification_metadata_asset(name: &str) -> bool {
    name == SHA256SUMS_ASSET_NAME || name == SHA256SUMS_SIG_ASSET_NAME
}

/// 定位 Release 中必需的 `SHA256SUMS.txt` 与 `SHA256SUMS.txt.sig`（均须通过 HTTPS 校验）。
pub fn find_verification_assets(release: &ReleaseInfo) -> Result<(&ReleaseAsset, &ReleaseAsset)> {
    let sums = release
        .assets
        .iter()
        .find(|asset| asset.name == SHA256SUMS_ASSET_NAME)
        .context(
            "Release is missing required SHA256SUMS.txt manifest; refusing untrusted update",
        )?;
    let sig = release
        .assets
        .iter()
        .find(|asset| asset.name == SHA256SUMS_SIG_ASSET_NAME)
        .context("Release is missing required Ed25519 signature (SHA256SUMS.txt.sig); refusing untrusted update")?;
    let _ = validate_https_url(&sums.download_url)?;
    let _ = validate_https_url(&sig.download_url)?;
    Ok((sums, sig))
}

/// 解析 Gitea / GitHub `/releases/latest` JSON 响应（自动过滤非 HTTPS 资产链接）。
pub fn parse_release_json(raw_json: &str, provider: &RepoProvider) -> Result<ReleaseInfo> {
    let value: Value = serde_json::from_str(raw_json).context("Parse release JSON")?;
    let tag_name = value
        .get("tag_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("Release JSON is missing tag_name")?
        .to_owned();
    let version = SemVer::parse(&tag_name)
        .with_context(|| format!("Release tag '{tag_name}' is not valid semver"))?;
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&tag_name)
        .to_owned();
    let body = value
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let html_url = value
        .get("html_url")
        .and_then(Value::as_str)
        .and_then(|raw| validate_https_url(raw).ok())
        .map(str::to_owned)
        .unwrap_or_else(|| provider.tag_web_url(&tag_name));
    let published_at = value
        .get("published_at")
        .or_else(|| value.get("created_at"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut assets = Vec::new();
    if let Some(items) = value.get("assets").and_then(Value::as_array) {
        for item in items {
            let asset_name = item
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let download_url = item
                .get("browser_download_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !asset_name.is_empty() && validate_https_url(download_url).is_ok() {
                assets.push(ReleaseAsset {
                    name: asset_name.to_owned(),
                    download_url: download_url.to_owned(),
                    size: item.get("size").and_then(Value::as_u64),
                });
            }
        }
    }

    Ok(ReleaseInfo {
        tag_name,
        version,
        name,
        body,
        html_url,
        published_at,
        assets,
    })
}

/// 从 `/tags` JSON 数组中提取最高语义化版本标签。
pub fn parse_tags_json(raw_json: &str, provider: &RepoProvider) -> Result<ReleaseInfo> {
    let items: Vec<Value> = serde_json::from_str(raw_json).context("Parse tags JSON")?;
    let mut best: Option<(SemVer, String)> = None;
    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        if let Some(ver) = SemVer::parse(name) {
            match &best {
                Some((cur, _)) if &ver <= cur => {}
                _ => best = Some((ver, name.to_owned())),
            }
        }
    }
    let (version, tag_name) = best.context("No semantic version tags found in repository")?;
    Ok(ReleaseInfo {
        name: tag_name.clone(),
        body: String::new(),
        html_url: provider.tag_web_url(&tag_name),
        published_at: None,
        assets: Vec::new(),
        tag_name,
        version,
    })
}

/// 从 `git ls-remote --tags --refs` 输出中提取最高语义化版本标签。
pub fn parse_git_ls_remote_tags(output: &str, provider: &RepoProvider) -> Result<ReleaseInfo> {
    let mut best: Option<(SemVer, String)> = None;
    for line in output.lines() {
        let Some((_, ref_name)) = line.split_once('\t') else {
            continue;
        };
        let tag = ref_name
            .trim()
            .strip_prefix("refs/tags/")
            .unwrap_or(ref_name.trim());
        if let Some(ver) = SemVer::parse(tag) {
            match &best {
                Some((cur, _)) if &ver <= cur => {}
                _ => best = Some((ver, tag.to_owned())),
            }
        }
    }
    let (version, tag_name) = best.context("No semantic version tags found via git ls-remote")?;
    Ok(ReleaseInfo {
        name: tag_name.clone(),
        body: String::new(),
        html_url: provider.tag_web_url(&tag_name),
        published_at: None,
        assets: Vec::new(),
        tag_name,
        version,
    })
}

fn curl_executable() -> &'static str {
    #[cfg(windows)]
    {
        "curl.exe"
    }
    #[cfg(not(windows))]
    {
        "curl"
    }
}

fn build_curl_json_command(url: &str, is_github: bool) -> Result<Command> {
    let url = validate_https_url(url)?;
    let mut cmd = Command::new(curl_executable());
    cmd.args([
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--silent",
        "--show-error",
        "--location",
        "--max-time",
        "12",
        "-H",
        if is_github {
            "Accept: application/vnd.github+json"
        } else {
            "Accept: application/json"
        },
        "-H",
        "User-Agent: NebulaTerm-Updater",
    ]);
    if is_github {
        cmd.args(["-H", "X-GitHub-Api-Version: 2022-11-28"]);
    }
    cmd.args(["--write-out", "\n%{http_code}", "--", url]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    Ok(cmd)
}

fn build_curl_download_command(
    url: &str,
    output_path: &Path,
    max_filesize: Option<usize>,
) -> Result<Command> {
    let url = validate_https_url(url)?;
    let mut cmd = Command::new(curl_executable());
    cmd.args([
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "-f",
        "-s",
        "-S",
        "-L",
        "--max-time",
        "120",
        "-H",
        "User-Agent: NebulaTerm-Updater",
    ]);
    if let Some(limit) = max_filesize {
        cmd.args(["--max-filesize", &limit.to_string()]);
    }
    cmd.arg("-o").arg(output_path).arg("--").arg(url);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    Ok(cmd)
}

fn fetch_json_with_status(url: &str, is_github: bool) -> Result<(u16, String)> {
    let mut cmd = build_curl_json_command(url, is_github)?;
    let output = cmd.output().context("Execute curl for update check")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("Update request failed: {}", stderr.trim());
    }
    let full = String::from_utf8(output.stdout).context("Update response was not valid UTF-8")?;
    let (body, status_str) = full
        .trim_end_matches(['\r', '\n'])
        .rsplit_once('\n')
        .unwrap_or(("", full.trim()));
    let status: u16 = status_str
        .trim()
        .parse()
        .with_context(|| format!("Unexpected HTTP status from curl: {status_str}"))?;
    Ok((status, body.to_owned()))
}

fn fetch_bounded_https_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let temp_path = tempfile::Builder::new()
        .prefix(".nebulaterm-meta-")
        .suffix(".part")
        .tempfile()
        .context("Create temporary metadata file")?
        .into_temp_path();
    let mut cmd = build_curl_download_command(url, temp_path.as_ref(), Some(max_bytes))?;
    let output = cmd
        .output()
        .context("Fetch update verification metadata with curl")?;
    if !output.status.success() {
        let _ = temp_path.close();
        bail!(
            "Failed to download update metadata: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let meta = std::fs::metadata(&temp_path).context("Stat downloaded update metadata")?;
    if meta.len() > max_bytes as u64 {
        let _ = temp_path.close();
        bail!(
            "Update metadata exceeded maximum allowed size ({} > {max_bytes} bytes)",
            meta.len()
        );
    }
    let bytes = std::fs::read(&temp_path).context("Read downloaded update metadata")?;
    let _ = temp_path.close();
    ensure!(
        bytes.len() <= max_bytes,
        "Update metadata exceeded maximum allowed size ({} > {max_bytes} bytes)",
        bytes.len()
    );
    Ok(bytes)
}

fn fetch_tags_via_git(repo_url: &str, provider: &RepoProvider) -> Result<ReleaseInfo> {
    let repo_url = validate_https_url(repo_url)?;
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "ls-remote",
        "--tags",
        "--refs",
        "--",
        repo_url,
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output().context("Execute git ls-remote")?;
    ensure!(
        output.status.success(),
        "git ls-remote failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_git_ls_remote_tags(&stdout, provider)
}

/// 在工作线程中检查远端仓库最新版本并与 `current_version` 进行比较。
pub fn check_for_updates(repo_url: &str, current_version: &str) -> Result<UpdateCheckOutcome> {
    let provider = parse_repo_url(repo_url)?;
    let is_github = matches!(provider, RepoProvider::GitHub { .. });
    let current_sem = SemVer::parse(current_version)
        .with_context(|| format!("Invalid current version: {current_version}"))?;

    let release_api = provider.latest_release_api_url();
    let latest = match fetch_json_with_status(&release_api, is_github) {
        Ok((200..=299, body)) => parse_release_json(&body, &provider)?,
        Ok((404, _)) => {
            let tags_api = provider.tags_api_url();
            match fetch_json_with_status(&tags_api, is_github) {
                Ok((200..=299, body)) => parse_tags_json(&body, &provider)
                    .or_else(|_| fetch_tags_via_git(repo_url, &provider))?,
                _ => fetch_tags_via_git(repo_url, &provider)?,
            }
        }
        Ok((status @ (403 | 429), body)) => {
            // GitHub 未鉴权 REST API 触发限流时自动回退至 `git ls-remote` 查询语义化标签。
            fetch_tags_via_git(repo_url, &provider).map_err(|_| {
                let preview: String = body.chars().take(160).collect();
                anyhow::anyhow!("Update server returned HTTP {status}: {preview}")
            })?
        }
        Ok((status, body)) => {
            let preview: String = body.chars().take(160).collect();
            bail!("Update server returned HTTP {status}: {preview}");
        }
        Err(api_err) => fetch_tags_via_git(repo_url, &provider).map_err(|_| api_err)?,
    };

    if latest.version > current_sem {
        Ok(UpdateCheckOutcome::UpdateAvailable {
            current: current_version.to_owned(),
            latest,
        })
    } else {
        Ok(UpdateCheckOutcome::UpToDate {
            current: current_version.to_owned(),
            latest,
        })
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N]> {
    let bytes = hex.as_bytes();
    ensure!(
        bytes.len() == N * 2,
        "Expected {} hex characters, got {}",
        N * 2,
        bytes.len()
    );
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).context("Invalid hex character")?;
        let lo = hex_nibble(bytes[i * 2 + 1]).context("Invalid hex character")?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_signature_bytes(raw: &[u8]) -> Result<[u8; 64]> {
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_METADATA_ASSET_BYTES,
        "Signature payload is empty or exceeds size limit"
    );
    let text = std::str::from_utf8(raw)
        .context("Signature file must be UTF-8 encoded base64 or hex")?
        .trim();
    ensure!(!text.is_empty(), "Signature file is empty");
    if text.len() == 128 && text.bytes().all(|b| hex_nibble(b).is_some()) {
        return decode_hex_fixed::<64>(text);
    }
    let decoded = BASE64
        .decode(text)
        .context("Invalid base64 encoding in Ed25519 signature")?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("Ed25519 signature must decode to exactly 64 bytes"))
}

/// 使用内置 Ed25519 公钥对 `SHA256SUMS.txt` 原始字节执行严格验签。
pub fn verify_sha256sums_signature(
    sums_bytes: &[u8],
    sig_bytes: &[u8],
    public_key_bytes: &[u8; 32],
) -> Result<()> {
    ensure!(
        !sums_bytes.is_empty() && sums_bytes.len() <= MAX_METADATA_ASSET_BYTES,
        "SHA256SUMS.txt is empty or exceeds 256 KiB limit"
    );
    let sig_arr = decode_signature_bytes(sig_bytes)?;
    let verifying_key =
        VerifyingKey::from_bytes(public_key_bytes).context("Invalid Ed25519 public key")?;
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(sums_bytes, &signature)
        .context("Ed25519 signature verification failed for SHA256SUMS.txt")?;
    Ok(())
}

/// 从已验签的 `SHA256SUMS.txt` 中严格按单层文件名精确查找期望 SHA-256 摘要。
pub fn lookup_expected_sha256(sums_bytes: &[u8], filename: &str) -> Result<[u8; 32]> {
    let text = std::str::from_utf8(sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;
    let mut matched: Option<[u8; 32]> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        // 标准格式: "<64-hex>  <filename>" 或 "<64-hex> *<filename>"
        let Some((hash_part, rest)) = line.split_once(' ') else {
            bail!("Malformed line in SHA256SUMS.txt");
        };
        let entry_name = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .unwrap_or(rest);
        let parsed = decode_hex_fixed::<32>(hash_part.trim())
            .context("Invalid SHA-256 hex digest in SHA256SUMS.txt")?;
        if entry_name == filename {
            if let Some(prev) = matched {
                ensure!(
                    constant_time_eq(&prev, &parsed),
                    "Conflicting duplicate SHA256SUMS.txt entries for {filename}"
                );
            }
            matched = Some(parsed);
        }
    }
    matched.with_context(|| format!("No SHA-256 entry found in SHA256SUMS.txt for '{filename}'"))
}

/// 流式计算本地文件的 SHA-256 摘要（64 KiB 分块读取，避免大安装包占满内存）。
pub fn compute_file_sha256(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path)
        .with_context(|| format!("Open file for SHA-256 hashing {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buf)
            .context("Read file for SHA-256 hashing")?;
        if count == 0 {
            break;
        }
        hasher.update(&buf[..count]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// 完整校验流程：先验 Ed25519 签名，再匹配 `SHA256SUMS.txt` 文件摘要，最后常量时间核对 `.part` 文件哈希。
pub fn verify_staged_installer(
    part_path: &Path,
    filename: &str,
    sums_bytes: &[u8],
    sig_bytes: &[u8],
    public_key_bytes: &[u8; 32],
) -> Result<String> {
    verify_sha256sums_signature(sums_bytes, sig_bytes, public_key_bytes)?;
    let expected = lookup_expected_sha256(sums_bytes, filename)?;
    let actual = compute_file_sha256(part_path)?;
    ensure!(
        constant_time_eq(&actual, &expected),
        "SHA-256 digest mismatch for '{filename}': downloaded file may be corrupted or tampered"
    );
    Ok(encode_hex_lower(&actual))
}

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_safe_download_dir(dest_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dest_dir).context("Create update download directory")?;
    let meta = std::fs::symlink_metadata(dest_dir)
        .with_context(|| format!("Inspect update download directory {}", dest_dir.display()))?;
    ensure!(
        !is_symlink_or_reparse_point(&meta) && meta.is_dir(),
        "Update download directory must not be a symlink or reparse point: {}",
        dest_dir.display()
    );
    Ok(())
}

fn sanitize_asset_filename(filename: &str) -> Result<&str> {
    Path::new(filename)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| {
            !name.is_empty()
                && !matches!(*name, "." | "..")
                && !name.contains(['/', '\\', '\0'])
                && !name.chars().any(char::is_control)
        })
        .context("Invalid release asset filename")
}

/// 从 Release 中下载目标安装包至 `.part` 临时文件，按内置 Ed25519 公钥完成签名与 SHA-256 校验后再原子落盘。
pub fn download_and_verify_release_asset(
    release: &ReleaseInfo,
    asset_name: &str,
    dest_dir: &Path,
) -> Result<VerifiedDownload> {
    let safe_name = sanitize_asset_filename(asset_name)?;
    let target_asset = release
        .assets
        .iter()
        .find(|asset| asset.name == safe_name)
        .with_context(|| format!("Release asset '{safe_name}' not found"))?;
    let target_url = validate_https_url(&target_asset.download_url)?;
    let (sums_asset, sig_asset) = find_verification_assets(release)?;

    // 1. 先拉取并校验 SHA256SUMS.txt 与 Ed25519 签名（有 256 KiB 上限），未签名/验签失败立即中止。
    let sums_bytes = fetch_bounded_https_bytes(&sums_asset.download_url, MAX_METADATA_ASSET_BYTES)
        .context("Download SHA256SUMS.txt")?;
    let sig_bytes = fetch_bounded_https_bytes(&sig_asset.download_url, MAX_METADATA_ASSET_BYTES)
        .context("Download SHA256SUMS.txt.sig")?;
    verify_sha256sums_signature(&sums_bytes, &sig_bytes, &RELEASE_SIGNING_PUBLIC_KEY)?;
    let _ = lookup_expected_sha256(&sums_bytes, safe_name)?;

    // 2. 下载安装包至同目录独立 .part 临时文件（失败或中断自动清理，绝不提前写入最终路径）。
    ensure_safe_download_dir(dest_dir)?;
    let destination = dest_dir.join(safe_name);
    match std::fs::symlink_metadata(&destination) {
        Ok(meta) => ensure!(
            !is_symlink_or_reparse_point(&meta) && !meta.is_dir(),
            "Refusing to overwrite symlink or directory at {}",
            destination.display()
        ),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Inspect update target path {}", destination.display()));
        }
    }

    let temp_path = tempfile::Builder::new()
        .prefix(".nebulaterm-update-")
        .suffix(".part")
        .tempfile_in(dest_dir)
        .context("Create temporary update .part file")?
        .into_temp_path();

    let mut cmd = build_curl_download_command(target_url, temp_path.as_ref(), None)?;
    let output = cmd.output().context("Download release asset with curl")?;
    if !output.status.success() {
        let _ = temp_path.close();
        bail!(
            "Failed to download asset: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    // 3. 核对 .part 文件真实 SHA-256 与已验签清单一致后再原子重命名为最终文件。
    let sha256_hex = match verify_staged_installer(
        temp_path.as_ref(),
        safe_name,
        &sums_bytes,
        &sig_bytes,
        &RELEASE_SIGNING_PUBLIC_KEY,
    ) {
        Ok(hex) => hex,
        Err(err) => {
            let _ = temp_path.close();
            return Err(err);
        }
    };

    temp_path.persist(&destination).map_err(|err| {
        let io_err = err.error;
        let _ = err.path.close();
        anyhow::Error::new(io_err).context("Commit verified update installer file")
    })?;

    Ok(VerifiedDownload {
        path: destination,
        sha256_hex,
        filename: safe_name.to_owned(),
    })
}

/// 判断已下载文件是否为当前平台可直接拉起的独立安装程序。
pub fn is_direct_installer_file(path: &Path) -> bool {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    #[cfg(windows)]
    {
        ext.eq_ignore_ascii_case("exe")
    }
    #[cfg(not(windows))]
    {
        let _ = ext;
        false
    }
}

/// 启动前再次复核已验签安装包的非符号链接属性与 SHA-256 摘要，校验通过后才拉起执行。
pub fn launch_verified_installer(verified: &VerifiedDownload) -> Result<()> {
    let meta = std::fs::symlink_metadata(&verified.path)
        .with_context(|| format!("Installer file not found: {}", verified.path.display()))?;
    ensure!(
        !is_symlink_or_reparse_point(&meta) && meta.is_file(),
        "Refusing to launch non-regular or symlink installer: {}",
        verified.path.display()
    );
    let expected = decode_hex_fixed::<32>(&verified.sha256_hex)
        .context("Invalid recorded SHA-256 for verified installer")?;
    let actual = compute_file_sha256(&verified.path)?;
    ensure!(
        constant_time_eq(&actual, &expected),
        "Verified installer hash changed on disk before launch; refusing to execute {}",
        verified.path.display()
    );
    #[cfg(windows)]
    {
        ensure!(
            is_direct_installer_file(&verified.path),
            "Unsupported Windows installer file: {}",
            verified.path.display()
        );
        Command::new(&verified.path)
            .spawn()
            .with_context(|| format!("Launch installer {}", verified.path.display()))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let target = verified.path.parent().unwrap_or(&verified.path);
        Command::new("xdg-open")
            .arg(target)
            .spawn()
            .with_context(|| format!("Open download folder {}", target.display()))?;
        Ok(())
    }
}

/// 在系统默认浏览器中安全打开发布页面 HTTPS URL。
pub fn open_url_in_browser(url: &str) -> Result<()> {
    let url = validate_https_url(url)?;
    #[cfg(windows)]
    {
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .context("Open release URL in browser")?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Command::new("xdg-open")
            .arg(url)
            .spawn()
            .context("Open release URL in browser")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn semver_parsing_and_ordering() {
        let v010 = SemVer::parse("0.1.0").unwrap();
        let v020 = SemVer::parse("v0.2.0").unwrap();
        let v020_rc = SemVer::parse("V0.2.0-rc.1").unwrap();
        assert!(v020 > v010);
        assert!(v020 > v020_rc);
        assert!(v020_rc > v010);
        assert!(SemVer::parse("not-a-version").is_none());
    }

    #[test]
    fn parse_repo_url_supports_https_github_and_gitea_and_rejects_http() {
        let default_gh = parse_repo_url(core_model::DEFAULT_UPDATE_REPO_URL).unwrap();
        assert_eq!(
            default_gh.latest_release_api_url(),
            "https://api.github.com/repos/shxtmaker/NebulaTerm/releases/latest"
        );
        assert_eq!(
            default_gh.tags_api_url(),
            "https://api.github.com/repos/shxtmaker/NebulaTerm/tags"
        );
        let gh_www = parse_repo_url("https://www.github.com/shxtmaker/NebulaTerm.git/").unwrap();
        assert_eq!(gh_www, default_gh);

        let gitea = parse_repo_url("https://gitea.company.local:3300/lqy/Qshell").unwrap();
        assert_eq!(
            gitea.latest_release_api_url(),
            "https://gitea.company.local:3300/api/v1/repos/lqy/Qshell/releases/latest"
        );
        assert!(parse_repo_url("http://192.168.3.100:3300/lqy/Qshell").is_err());
        assert!(parse_repo_url("ftp://example.com/a/b").is_err());
        assert!(parse_repo_url("https://example.com/only-owner").is_err());
    }

    #[test]
    fn parse_release_and_tag_json() {
        let provider = parse_repo_url(core_model::DEFAULT_UPDATE_REPO_URL).unwrap();
        let json = r#"{
            "tag_name": "v0.4.4",
            "name": "NebulaTerm v0.4.4",
            "body": "Security hardening release",
            "html_url": "https://github.com/shxtmaker/NebulaTerm/releases/tag/v0.4.4",
            "assets": [
                {"name": "NebulaTerm-0.4.4-windows-x86_64-setup.exe", "browser_download_url": "https://github.com/shxtmaker/NebulaTerm/releases/download/v0.4.4/NebulaTerm-0.4.4-windows-x86_64-setup.exe", "size": 12345},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/shxtmaker/NebulaTerm/releases/download/v0.4.4/SHA256SUMS.txt", "size": 128},
                {"name": "SHA256SUMS.txt.sig", "browser_download_url": "https://github.com/shxtmaker/NebulaTerm/releases/download/v0.4.4/SHA256SUMS.txt.sig", "size": 89}
            ]
        }"#;
        let info = parse_release_json(json, &provider).unwrap();
        assert_eq!(info.version, SemVer::parse("0.4.4").unwrap());
        assert_eq!(info.assets.len(), 3);
        let (sums, sig) = find_verification_assets(&info).unwrap();
        assert_eq!(sums.name, SHA256SUMS_ASSET_NAME);
        assert_eq!(sig.name, SHA256SUMS_SIG_ASSET_NAME);

        let tags_json = r#"[{"name":"v0.4.0"},{"name":"v0.4.4"},{"name":"v0.4.1"}]"#;
        let from_tags = parse_tags_json(tags_json, &provider).unwrap();
        assert_eq!(from_tags.tag_name, "v0.4.4");
        assert_eq!(
            from_tags.html_url,
            "https://github.com/shxtmaker/NebulaTerm/releases/tag/v0.4.4"
        );
    }

    #[test]
    fn r06_http_repo_and_asset_urls_are_rejected() {
        assert!(
            parse_repo_url("http://192.168.3.100:3300/lqy/Qshell").is_err(),
            "HTTP repo URL must be rejected"
        );
        assert!(
            parse_repo_url("http://github.com/shxtmaker/NebulaTerm").is_err(),
            "HTTP GitHub URL must be rejected"
        );
        assert!(validate_https_url("http://example.com/file.exe").is_err());
        assert!(validate_https_url("file:///C:/Windows/System32/calc.exe").is_err());

        let provider = parse_repo_url(core_model::DEFAULT_UPDATE_REPO_URL).unwrap();
        let json = r#"{
            "tag_name": "v0.4.4",
            "html_url": "http://insecure.example.com/release",
            "assets": [
                {"name": "NebulaTerm-0.4.4-windows-x86_64-setup.exe", "browser_download_url": "http://insecure.example.com/setup.exe", "size": 1234}
            ]
        }"#;
        let info = parse_release_json(json, &provider).unwrap();
        assert!(
            info.assets.is_empty(),
            "HTTP release asset must be filtered out: {:?}",
            info.assets
        );
        assert!(
            info.html_url.starts_with("https://"),
            "Non-HTTPS html_url must not be accepted: {}",
            info.html_url
        );
    }

    #[test]
    fn r06_curl_commands_enforce_https_only_and_forbid_protocol_downgrade_redirects() {
        let json_cmd =
            build_curl_json_command("https://api.github.com/repos/a/b/releases/latest", true)
                .unwrap();
        let json_args: Vec<String> = json_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            json_args.windows(2).any(|w| w == ["--proto", "=https"]),
            "{json_args:?}"
        );
        assert!(
            json_args
                .windows(2)
                .any(|w| w == ["--proto-redir", "=https"]),
            "{json_args:?}"
        );
        assert!(json_args.contains(&"--tlsv1.2".into()), "{json_args:?}");

        let dl_cmd = build_curl_download_command(
            "https://github.com/a/b/releases/download/v0.4.4/setup.exe",
            Path::new("setup.part"),
            Some(MAX_METADATA_ASSET_BYTES),
        )
        .unwrap();
        let dl_args: Vec<String> = dl_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            dl_args.windows(2).any(|w| w == ["--proto", "=https"]),
            "{dl_args:?}"
        );
        assert!(
            dl_args.windows(2).any(|w| w == ["--proto-redir", "=https"]),
            "{dl_args:?}"
        );
        assert!(dl_args.contains(&"--tlsv1.2".into()), "{dl_args:?}");
        assert!(
            dl_args
                .windows(2)
                .any(|w| w == ["--max-filesize", "262144"]),
            "{dl_args:?}"
        );

        assert!(build_curl_json_command("http://example.com/api", false).is_err());
        assert!(
            build_curl_download_command("http://example.com/file", Path::new("out"), None).is_err()
        );
    }

    #[test]
    fn r06_ed25519_signature_and_sha256_verification_accepts_valid_and_rejects_tampering() {
        // Ensure embedded production public key is a valid Ed25519 verifying key.
        assert!(VerifyingKey::from_bytes(&RELEASE_SIGNING_PUBLIC_KEY).is_ok());

        let dir = tempfile::tempdir().unwrap();
        let installer_name = "NebulaTerm-0.4.4-windows-x86_64-setup.exe";
        let part_path = dir.path().join(".nebulaterm-update-test.part");
        let payload = b"REAL-SIGNED-INSTALLER-PAYLOAD-BYTES";
        std::fs::write(&part_path, payload).unwrap();

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let digest = compute_file_sha256(&part_path).unwrap();
        let digest_hex = encode_hex_lower(&digest);

        let sums = format!("{digest_hex}  {installer_name}\n").into_bytes();
        let sig = signing_key.sign(&sums);
        let sig_b64 = format!("{}\n", BASE64.encode(sig.to_bytes())).into_bytes();

        // 1. Valid signature + valid SHA-256 passes.
        let verified_hex =
            verify_staged_installer(&part_path, installer_name, &sums, &sig_b64, &pub_bytes)
                .unwrap();
        assert_eq!(verified_hex, digest_hex);

        // 2. Wrong public key rejected.
        let wrong_pub = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(
            verify_staged_installer(&part_path, installer_name, &sums, &sig_b64, &wrong_pub)
                .is_err()
        );

        // 3. Tampered SHA256SUMS.txt rejected.
        let mut bad_sums = sums.clone();
        bad_sums[0] ^= 0x01;
        assert!(
            verify_staged_installer(&part_path, installer_name, &bad_sums, &sig_b64, &pub_bytes)
                .is_err()
        );

        // 4. Corrupted / truncated / empty signature rejected.
        let mut bad_sig_raw = sig.to_bytes();
        bad_sig_raw[0] ^= 0x80;
        let bad_sig_b64 = BASE64.encode(bad_sig_raw).into_bytes();
        assert!(
            verify_staged_installer(&part_path, installer_name, &sums, &bad_sig_b64, &pub_bytes)
                .is_err()
        );
        assert!(
            verify_staged_installer(&part_path, installer_name, &sums, b"", &pub_bytes).is_err()
        );
        assert!(
            verify_staged_installer(
                &part_path,
                installer_name,
                &sums,
                b"not-base64!!!",
                &pub_bytes
            )
            .is_err()
        );

        // 5. Tampered installer bytes rejected even with valid signature over SHA256SUMS.txt.
        let tampered_path = dir.path().join(".nebulaterm-update-tampered.part");
        let mut tampered_payload = payload.to_vec();
        tampered_payload[5] ^= 0xFF;
        std::fs::write(&tampered_path, &tampered_payload).unwrap();
        assert!(
            verify_staged_installer(&tampered_path, installer_name, &sums, &sig_b64, &pub_bytes)
                .is_err()
        );

        // 6. Missing SHA256SUMS.txt or SHA256SUMS.txt.sig in ReleaseInfo rejected before download.
        let unsigned_release = ReleaseInfo {
            tag_name: "v0.4.4".into(),
            version: SemVer::parse("0.4.4").unwrap(),
            name: "v0.4.4".into(),
            body: String::new(),
            html_url: "https://github.com/shxtmaker/NebulaTerm/releases/tag/v0.4.4".into(),
            published_at: None,
            assets: vec![ReleaseAsset {
                name: installer_name.into(),
                download_url: "https://github.com/shxtmaker/NebulaTerm/releases/download/v0.4.4/NebulaTerm-0.4.4-windows-x86_64-setup.exe".into(),
                size: Some(35),
            }],
        };
        assert!(find_verification_assets(&unsigned_release).is_err());
        assert!(
            download_and_verify_release_asset(&unsigned_release, installer_name, dir.path())
                .is_err()
        );

        // 7. Post-download tampering caught by launch_verified_installer before execution.
        let verified = VerifiedDownload {
            path: tampered_path,
            sha256_hex: digest_hex,
            filename: installer_name.into(),
        };
        let err = launch_verified_installer(&verified)
            .expect_err("Tampered installer must be rejected before launch");
        assert!(
            format!("{err:#}").contains("hash changed"),
            "unexpected launch error: {err:#}"
        );
    }
}
