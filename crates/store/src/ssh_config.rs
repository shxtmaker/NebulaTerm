use core_model::{Host, validate_endpoint};
use std::{collections::HashSet, path::PathBuf};

pub fn import_ssh_config(text: &str) -> Vec<Host> {
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();
    let mut block: Option<HostBlock> = None;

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
                finish_block(block.take(), &mut hosts, &mut seen);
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
                finish_block(block.take(), &mut hosts, &mut seen);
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
    finish_block(block, &mut hosts, &mut seen);
    hosts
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

fn finish_block(block: Option<HostBlock>, hosts: &mut Vec<Host>, seen: &mut HashSet<String>) {
    let Some(block) = block else { return };
    if block.invalid {
        return;
    }
    let port = match block.port.as_deref() {
        None => 22,
        Some(value) => {
            if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return;
            }
            match value.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => return,
            }
        }
    };
    for alias in block.aliases {
        if validate_endpoint(&alias).is_err() {
            continue;
        }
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
        if host.validate().is_ok() && seen.insert(alias.to_ascii_lowercase()) {
            hosts.push(host);
        }
    }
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
