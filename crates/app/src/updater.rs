//! 内置版本检查与更新下载器（支持 Gitea 与 GitHub 仓库 Release / Tag 查询）。

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::process::Command;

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
            Some((left, right)) if !right.trim().is_empty() => (left, Some(right.trim().to_owned())),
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

/// 校验并解析 `http(s)://host[:port]/owner/repo` 形式的 Git 仓库地址。
pub fn parse_repo_url(raw: &str) -> Result<RepoProvider> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(
        !trimmed.is_empty() && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Enter a valid repository URL without spaces or control characters"
    );
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else {
        bail!("Update repository URL must start with http:// or https://");
    };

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
    ensure!(!owner.is_empty() && !repo.is_empty(), "Invalid repository owner/name");

    if host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("www.github.com") {
        Ok(RepoProvider::GitHub {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
        })
    } else {
        Ok(RepoProvider::Gitea {
            base_url: format!("{scheme}://{host}"),
            owner: owner.to_owned(),
            repo: repo.to_owned(),
        })
    }
}

/// 校验可安全传递给浏览器或 `curl.exe` 的 HTTP(S) URL。
pub fn validate_http_url(url: &str) -> Result<&str> {
    let trimmed = url.trim();
    ensure!(
        (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
            && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Invalid HTTP(S) URL"
    );
    Ok(trimmed)
}

/// 解析 Gitea / GitHub `/releases/latest` JSON 响应。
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
        .map(str::trim)
        .filter(|s| !s.is_empty())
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
            if !asset_name.is_empty() && validate_http_url(download_url).is_ok() {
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

fn fetch_json_with_status(url: &str, is_github: bool) -> Result<(u16, String)> {
    let url = validate_http_url(url)?;
    let mut cmd = Command::new(curl_executable());
    cmd.args([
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
    cmd.args(["--write-out", "\n%{http_code}", url]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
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

fn fetch_tags_via_git(repo_url: &str, provider: &RepoProvider) -> Result<ReleaseInfo> {
    let repo_url = validate_http_url(repo_url)?;
    let mut cmd = Command::new("git");
    cmd.args(["ls-remote", "--tags", "--refs", repo_url]);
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

/// 将发布附件下载到指定目录（严格校验文件名为单层文件名，防止路径穿越）。
pub fn download_asset(url: &str, dest_dir: &Path, filename: &str) -> Result<PathBuf> {
    let url = validate_http_url(url)?;
    let safe_name = Path::new(filename)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && !matches!(*name, "." | "..") && !name.contains(['/', '\\', '\0']))
        .context("Invalid release asset filename")?;
    std::fs::create_dir_all(dest_dir).context("Create update download directory")?;
    let destination = dest_dir.join(safe_name);

    let mut cmd = Command::new(curl_executable());
    cmd.args([
        "-f",
        "-s",
        "-S",
        "-L",
        "--max-time",
        "120",
        "-H",
        "User-Agent: NebulaTerm-Updater",
        "-o",
    ]);
    cmd.arg(&destination);
    cmd.arg(url);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output().context("Download release asset with curl")?;
    if !output.status.success() {
        let _ = std::fs::remove_file(&destination);
        bail!(
            "Failed to download asset: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(destination)
}

/// 判断已下载文件是否为当前平台可直接拉起的独立安装程序。
pub fn is_direct_installer_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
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

/// 启动已下载的本地安装程序（仅允许拉起已存在的常规文件）。
pub fn launch_installer(path: &Path) -> Result<()> {
    ensure!(
        path.is_file(),
        "Installer file not found: {}",
        path.display()
    );
    #[cfg(windows)]
    {
        ensure!(
            is_direct_installer_file(path),
            "Unsupported Windows installer file: {}",
            path.display()
        );
        Command::new(path)
            .spawn()
            .with_context(|| format!("Launch installer {}", path.display()))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let target = path.parent().unwrap_or(path);
        Command::new("xdg-open")
            .arg(target)
            .spawn()
            .with_context(|| format!("Open download folder {}", target.display()))?;
        Ok(())
    }
}

/// 在系统默认浏览器中安全打开发布页面 URL。
pub fn open_url_in_browser(url: &str) -> Result<()> {
    let url = validate_http_url(url)?;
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
    fn parse_repo_url_supports_github_and_gitea() {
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

        let gitea = parse_repo_url("http://192.168.3.100:3300/lqy/Qshell").unwrap();
        assert_eq!(
            gitea.latest_release_api_url(),
            "http://192.168.3.100:3300/api/v1/repos/lqy/Qshell/releases/latest"
        );
        assert!(parse_repo_url("ftp://example.com/a/b").is_err());
        assert!(parse_repo_url("https://example.com/only-owner").is_err());
    }

    #[test]
    fn parse_release_and_tag_json() {
        let provider = parse_repo_url(core_model::DEFAULT_UPDATE_REPO_URL).unwrap();
        let json = r#"{
            "tag_name": "v0.4.2",
            "name": "NebulaTerm v0.4.2",
            "body": "Titlebar drag, GitHub updater, customizable installer",
            "html_url": "https://github.com/shxtmaker/NebulaTerm/releases/tag/v0.4.2",
            "assets": [
                {"name": "NebulaTerm-0.4.2-windows-x86_64-setup.exe", "browser_download_url": "https://github.com/shxtmaker/NebulaTerm/releases/download/v0.4.2/NebulaTerm-0.4.2-windows-x86_64-setup.exe", "size": 12345}
            ]
        }"#;
        let info = parse_release_json(json, &provider).unwrap();
        assert_eq!(info.version, SemVer::parse("0.4.2").unwrap());
        assert_eq!(info.assets.len(), 1);
        assert_eq!(info.assets[0].name, "NebulaTerm-0.4.2-windows-x86_64-setup.exe");

        let tags_json = r#"[{"name":"v0.4.0"},{"name":"v0.4.2"},{"name":"v0.4.1"}]"#;
        let from_tags = parse_tags_json(tags_json, &provider).unwrap();
        assert_eq!(from_tags.tag_name, "v0.4.2");
        assert_eq!(
            from_tags.html_url,
            "https://github.com/shxtmaker/NebulaTerm/releases/tag/v0.4.2"
        );
    }
}
