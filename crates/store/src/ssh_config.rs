use anyhow::{Result, bail, ensure};
use core_model::{Host, validate_endpoint};
use std::{collections::HashSet, path::PathBuf};

const MAX_ALIAS_LEN: usize = 255;
const MAX_HOSTNAME_LEN: usize = 512;
const MAX_USERNAME_LEN: usize = 256;
const MAX_IDENTITY_FILE_LEN: usize = 4096;
const MAX_JUMP_HOST_LEN: usize = 512;
const MIN_EXPANSION_BUDGET_BYTES: usize = 256 * 1024;
const EXPANSION_MULTIPLIER: usize = 64;
const HOST_BASE_OVERHEAD_BYTES: usize = 64;

/// 解析 OpenSSH 配置文件，并在展开每个别名之前严格校验主机数量、单字段长度与展开内存预算。
pub fn try_import_ssh_config(text: &str) -> Result<Vec<Host>> {
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();
    let mut block: Option<HostBlock> = None;
    let mut expanded_bytes = 0usize;
    let expanded_budget = crate::import::MAX_IMPORT_BYTES.min(
        text.len()
            .saturating_mul(EXPANSION_MULTIPLIER)
            .max(MIN_EXPANSION_BUDGET_BYTES),
    );

    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let boundary = line
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(line.len());
        let keyword = line[..boundary].to_ascii_lowercase();
        let arguments = line[boundary..].trim_start();
        let arguments = arguments
            .strip_prefix('=')
            .unwrap_or(arguments)
            .trim_start();

        match keyword.as_str() {
            "host" => {
                finish_block(
                    block.take(),
                    &mut hosts,
                    &mut seen,
                    &mut expanded_bytes,
                    expanded_budget,
                )?;
                if let Some(aliases) = words(arguments) {
                    // Ignore the entire pattern block, including mixed concrete/wildcard lists.
                    if !aliases.is_empty()
                        && aliases
                            .iter()
                            .all(|alias| !alias.starts_with('!') && !alias.contains(['*', '?']))
                    {
                        block = Some(HostBlock {
                            aliases,
                            ..HostBlock::default()
                        });
                    }
                }
            }
            "match" => {
                // Match (including Match exec/all) ends the current importable scope.
                finish_block(
                    block.take(),
                    &mut hosts,
                    &mut seen,
                    &mut expanded_bytes,
                    expanded_budget,
                )?;
            }
            "hostname" | "user" | "port" | "identityfile" | "proxyjump" => {
                if let Some(block) = block.as_mut() {
                    block.set(&keyword, arguments);
                }
            }
            // Include, ProxyCommand and every unsupported directive are inert text.
            _ => {}
        }
    }
    finish_block(
        block,
        &mut hosts,
        &mut seen,
        &mut expanded_bytes,
        expanded_budget,
    )?;
    Ok(hosts)
}

pub fn import_ssh_config(text: &str) -> Vec<Host> {
    try_import_ssh_config(text).unwrap_or_default()
}

#[derive(Default)]
struct HostBlock {
    aliases: Vec<String>,
    hostname: Option<String>,
    username: Option<String>,
    port: Option<String>,
    identity_file: Option<String>,
    jump_host: Option<String>,
    invalid: bool,
}

impl HostBlock {
    fn set(&mut self, keyword: &str, arguments: &str) {
        let Some(mut values) = words(arguments) else {
            self.invalid = true;
            return;
        };
        if values.len() != 1 || values[0].is_empty() {
            self.invalid = true;
            return;
        }
        let slot = match keyword {
            "hostname" => &mut self.hostname,
            "user" => &mut self.username,
            "port" => &mut self.port,
            "identityfile" => &mut self.identity_file,
            "proxyjump" => &mut self.jump_host,
            _ => return,
        };
        // SSH uses the first obtained value. The model can represent one identity file.
        if slot.is_none() {
            *slot = values.pop();
        }
    }
}

fn validate_block_field_lengths(block: &HostBlock) -> Result<()> {
    if let Some(hostname) = &block.hostname {
        ensure!(
            hostname.len() <= MAX_HOSTNAME_LEN,
            "SSH config HostName exceeds maximum length of {MAX_HOSTNAME_LEN} bytes"
        );
    }
    if let Some(username) = &block.username {
        ensure!(
            username.len() <= MAX_USERNAME_LEN,
            "SSH config User exceeds maximum length of {MAX_USERNAME_LEN} bytes"
        );
    }
    if let Some(identity) = &block.identity_file {
        ensure!(
            identity.len() <= MAX_IDENTITY_FILE_LEN,
            "SSH config IdentityFile exceeds maximum length of {MAX_IDENTITY_FILE_LEN} bytes"
        );
    }
    if let Some(jump) = &block.jump_host {
        ensure!(
            jump.len() <= MAX_JUMP_HOST_LEN,
            "SSH config ProxyJump exceeds maximum length of {MAX_JUMP_HOST_LEN} bytes"
        );
    }
    Ok(())
}

fn estimated_host_bytes(alias: &str, block: &HostBlock) -> usize {
    HOST_BASE_OVERHEAD_BYTES
        .saturating_add(alias.len())
        .saturating_add(block.hostname.as_ref().map_or(alias.len(), String::len))
        .saturating_add(block.username.as_ref().map_or(0, String::len))
        .saturating_add(
            block
                .identity_file
                .as_deref()
                .filter(|value| !value.eq_ignore_ascii_case("none"))
                .map_or(0, str::len),
        )
        .saturating_add(
            block
                .jump_host
                .as_deref()
                .filter(|value| !value.eq_ignore_ascii_case("none"))
                .map_or(0, str::len),
        )
}

fn finish_block(
    block: Option<HostBlock>,
    hosts: &mut Vec<Host>,
    seen: &mut HashSet<String>,
    expanded_bytes: &mut usize,
    expanded_budget: usize,
) -> Result<()> {
    let Some(block) = block else { return Ok(()) };
    if block.invalid {
        return Ok(());
    }
    let port = match block.port.as_deref() {
        None => 22,
        Some(value) => {
            if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Ok(());
            }
            match value.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => return Ok(()),
            }
        }
    };
    validate_block_field_lengths(&block)?;

    for alias in &block.aliases {
        ensure!(
            alias.len() <= MAX_ALIAS_LEN,
            "SSH config Host alias exceeds maximum length of {MAX_ALIAS_LEN} bytes"
        );
        if validate_endpoint(alias).is_err() {
            continue;
        }
        let lower_alias = alias.to_ascii_lowercase();
        if seen.contains(&lower_alias) {
            continue;
        }
        if hosts.len() >= crate::import::MAX_RECORDS {
            bail!(
                "SSH config import exceeds maximum record limit of {}",
                crate::import::MAX_RECORDS
            );
        }
        let cost = estimated_host_bytes(alias, &block);
        let next_bytes = expanded_bytes.saturating_add(cost);
        ensure!(
            next_bytes <= expanded_budget,
            "SSH config expansion exceeds memory budget of {expanded_budget} bytes"
        );

        let mut host = Host {
            label: alias.clone(),
            address: block.hostname.clone().unwrap_or_else(|| alias.clone()),
            port,
            // Keep paths literal: no environment, tilde, token or command expansion.
            identity_file: block
                .identity_file
                .as_deref()
                .filter(|value| !value.eq_ignore_ascii_case("none"))
                .map(PathBuf::from),
            jump_host: block
                .jump_host
                .clone()
                .filter(|value| !value.eq_ignore_ascii_case("none")),
            ..Host::default()
        };
        if let Some(username) = &block.username {
            host.username.clone_from(username);
        }
        // Repeated blocks do not merge or override the first valid concrete definition.
        if host.validate().is_ok() {
            seen.insert(lower_alias);
            *expanded_bytes = next_bytes;
            hosts.push(host);
        }
    }
    Ok(())
}

// A small lexer, not a shell parser. Preserve ordinary Windows path backslashes.
fn words(input: &str) -> Option<Vec<String>> {
    let mut result = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote = None;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.peek().copied()?;
                if matches!(next, '\\' | '\'' | '"' | '#') || next.is_whitespace() {
                    word.push(chars.next()?);
                } else {
                    word.push(c);
                }
                started = true;
            }
            '\'' | '"' if quote.is_none() => {
                quote = Some(c);
                started = true;
            }
            c if quote == Some(c) => quote = None,
            '#' if quote.is_none() => break,
            c if c.is_whitespace() && quote.is_none() => {
                if started {
                    result.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if started {
        result.push(word);
    }
    Some(result)
}
