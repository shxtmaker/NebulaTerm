use crate::Store;
use anyhow::{Context, Result, ensure};
use core_model::CredentialEndpointScope;
use rusqlite::{OptionalExtension, params};
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const VAULT_DOMAIN_TAG: &[u8] = b"qshell-host-vault-v1:";
const SECRET_DOMAIN_TAG: &[u8] = b"nebulaterm-secret-v1:";
pub const MASTER_KEY_LEN: usize = 32;

#[cfg(windows)]
const DPAPI_PREFIX: &[u8] = b"DPAPI1\0";

pub(crate) const KEYRING_AEAD_PREFIX: &[u8] = b"KEYRING_AEAD_V1\0";
pub(crate) const LEGACY_FALLBACK_PREFIX: &[u8] = b"QSHELLV1\0";

/// 凭据库加解密错误类型（用于精确区分旧格式作废、系统密钥环不可用与主密钥缺失）。
#[derive(Debug, Error)]
pub enum VaultError {
    #[error(
        "Legacy insecure credential format (QSHELLV1) is no longer supported; please re-enter and save the password"
    )]
    LegacyFormatUnsupported,
    #[error("System keyring is unavailable: {0}")]
    KeyringUnavailable(String),
    #[error("Vault master key is missing from system keyring")]
    MasterKeyMissing,
    #[error("System keyring failed master-key verification: {0}")]
    KeyringVerificationFailed(String),
    #[error(
        "Credential '{secret_key}' endpoint scope mismatch (expected {expected}, actual {actual:?})"
    )]
    ScopeMismatch {
        secret_key: String,
        expected: String,
        actual: Option<String>,
    },
}

pub fn is_legacy_credential_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<VaultError>(),
            Some(VaultError::LegacyFormatUnsupported)
        )
    })
}

pub fn is_keyring_unavailable_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<VaultError>(),
            Some(VaultError::KeyringUnavailable(_) | VaultError::KeyringVerificationFailed(_))
        )
    })
}

pub fn is_master_key_missing_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<VaultError>(),
            Some(VaultError::MasterKeyMissing)
        )
    })
}

pub fn is_scope_mismatch_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<VaultError>(),
            Some(VaultError::ScopeMismatch { .. })
        )
    })
}

/// 32 字节 AEAD 主密钥封装，Drop 时自动清零内存，且 Debug 永不泄露密钥字节。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl MasterKey {
    pub fn new(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// 系统密钥环查询结果。
#[derive(Debug)]
pub enum KeyLookup {
    Found(MasterKey),
    NotFound,
}

/// 系统主密钥存储抽象（非 Windows 默认使用系统密钥环，单测可注入 mock 实现）。
pub trait MasterKeyProvider: Send + Sync {
    fn load_key(&self) -> Result<KeyLookup>;
    fn store_key(&self, key: &MasterKey) -> Result<()>;
}

/// 随工作区保存一起在单事务内原子执行的主机凭据操作。
#[derive(Clone, PartialEq, Eq)]
pub enum CredentialAction<'a> {
    None,
    Save { host_id: &'a str, password: &'a str },
    Delete { host_id: &'a str },
}

impl fmt::Debug for CredentialAction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("CredentialAction::None"),
            Self::Save { host_id, .. } => f
                .debug_struct("CredentialAction::Save")
                .field("host_id", host_id)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Delete { host_id } => f
                .debug_struct("CredentialAction::Delete")
                .field("host_id", host_id)
                .finish(),
        }
    }
}

/// 持有所有权的待决主机凭据操作（供冲突暂存与后续合并使用，明文密码 Drop 自动清零）。
#[derive(Clone)]
pub enum OwnedCredentialAction {
    Save {
        host_id: String,
        password: Zeroizing<String>,
    },
    Delete {
        host_id: String,
    },
}

impl OwnedCredentialAction {
    pub fn from_action(action: CredentialAction<'_>) -> Option<Self> {
        match action {
            CredentialAction::None => None,
            CredentialAction::Save { host_id, password } => Some(Self::Save {
                host_id: host_id.to_owned(),
                password: Zeroizing::new(password.to_owned()),
            }),
            CredentialAction::Delete { host_id } => Some(Self::Delete {
                host_id: host_id.to_owned(),
            }),
        }
    }

    pub fn as_action(&self) -> CredentialAction<'_> {
        match self {
            Self::Save { host_id, password } => CredentialAction::Save {
                host_id,
                password: password.as_str(),
            },
            Self::Delete { host_id } => CredentialAction::Delete { host_id },
        }
    }
}

impl fmt::Debug for OwnedCredentialAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_action().fmt(f)
    }
}

impl Store {
    pub(crate) fn encrypt_host_password(&self, host_id: &str, password: &str) -> Result<Vec<u8>> {
        encrypt_host_password_with(self.key_provider.as_deref(), host_id, password)
    }

    /// 安全保存指定主机的登录密码（Windows 走 DPAPI，非 Windows 走系统密钥环主密钥 + AEAD，无密钥环则 fail-closed）。
    pub fn save_host_password(&self, host_id: &str, password: &str) -> Result<()> {
        let encrypted = self.encrypt_host_password(host_id, password)?;
        upsert_host_password_on(&self.connection, host_id, &encrypted)
    }

    /// 读取并解密指定主机的已保存密码；未保存时返回 `Ok(None)`。
    pub fn load_host_password(&self, host_id: &str) -> Result<Option<String>> {
        validate_host_id(host_id)?;
        let secret: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT secret FROM host_credentials WHERE host_id = ?1",
                [host_id],
                |row| row.get(0),
            )
            .optional()
            .context("Query host password")?;
        let Some(blob) = secret else {
            return Ok(None);
        };
        let aad = entropy_for_host(host_id);
        let plaintext = if let Some(provider) = &self.key_provider {
            aead_vault::unprotect_with_provider_aad(provider.as_ref(), &aad, &blob)?
        } else {
            unprotect_secret_with_aad(&aad, &blob)?
        };
        match std::str::from_utf8(plaintext.as_slice()) {
            Ok(password) => Ok(Some(password.to_owned())),
            Err(_) => anyhow::bail!("Stored host password is not valid UTF-8"),
        }
    }

    /// 保存绑定接收端的通用凭据（Windows 走 DPAPI，非 Windows 走系统密钥环主密钥 + AEAD，使用独立域标签 `nebulaterm-secret-v1:`）。
    pub fn save_scoped_secret(
        &self,
        secret_key: &str,
        scope: Option<&CredentialEndpointScope>,
        secret: &str,
    ) -> Result<()> {
        validate_secret_key(secret_key)?;
        let bound_scope_json = scope
            .map(serde_json::to_string)
            .transpose()
            .context("Serialize credential endpoint scope")?;
        let aad = entropy_for_scoped_secret(secret_key, scope);
        let encrypted = if let Some(provider) = &self.key_provider {
            aead_vault::protect_with_provider_aad(provider.as_ref(), &aad, secret.as_bytes())?
        } else {
            protect_secret_with_aad(&aad, secret.as_bytes())?
        };
        self.connection
            .execute(
                "INSERT INTO secret_entries (secret_key, bound_scope, secret, updated_at)
                 VALUES (?1, ?2, ?3, datetime('now'))
                 ON CONFLICT(secret_key) DO UPDATE SET
                    bound_scope = excluded.bound_scope,
                    secret = excluded.secret,
                    updated_at = excluded.updated_at",
                params![secret_key, bound_scope_json, encrypted],
            )
            .context("Save scoped secret")?;
        Ok(())
    }

    /// 读取并解密绑定接收端的通用凭据；解密前先校验 `bound_scope`，不匹配时返回 `VaultError::ScopeMismatch` 并拒绝解密。
    pub fn load_scoped_secret(
        &self,
        secret_key: &str,
        expected_scope: Option<&CredentialEndpointScope>,
    ) -> Result<Option<Zeroizing<String>>> {
        validate_secret_key(secret_key)?;
        let row: Option<(Option<String>, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT bound_scope, secret FROM secret_entries WHERE secret_key = ?1",
                [secret_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .context("Query scoped secret")?;
        let Some((bound_scope_raw, blob)) = row else {
            return Ok(None);
        };
        let actual_scope = parse_bound_scope(bound_scope_raw.as_deref())?;
        if actual_scope.as_ref() != expected_scope {
            return Err(VaultError::ScopeMismatch {
                secret_key: secret_key.to_owned(),
                expected: format_expected_scope(expected_scope),
                actual: actual_scope.as_ref().map(format_scope),
            }
            .into());
        }
        let aad = entropy_for_scoped_secret(secret_key, actual_scope.as_ref());
        let mut plaintext = if let Some(provider) = &self.key_provider {
            aead_vault::unprotect_with_provider_aad(provider.as_ref(), &aad, &blob)?
        } else {
            unprotect_secret_with_aad(&aad, &blob)?
        };
        let bytes = std::mem::take(&mut *plaintext);
        match String::from_utf8(bytes) {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(err) => {
                let mut invalid = err.into_bytes();
                invalid.zeroize();
                anyhow::bail!("Stored scoped secret is not valid UTF-8")
            }
        }
    }

    /// 删除指定 `secret_key` 的通用凭据（若不存在则静默成功）。
    pub fn delete_scoped_secret(&self, secret_key: &str) -> Result<()> {
        validate_secret_key(secret_key)?;
        self.connection
            .execute(
                "DELETE FROM secret_entries WHERE secret_key = ?1",
                [secret_key],
            )
            .context("Delete scoped secret")?;
        Ok(())
    }

    /// 检查指定 `secret_key` 是否已保存在 `secret_entries` 中。
    pub fn has_scoped_secret(&self, secret_key: &str) -> Result<bool> {
        validate_secret_key(secret_key)?;
        let exists: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM secret_entries WHERE secret_key = ?1 LIMIT 1",
                [secret_key],
                |row| row.get(0),
            )
            .optional()
            .context("Check scoped secret existence")?;
        Ok(exists.is_some())
    }

    /// 读取指定 `secret_key` 当前记录的接收端绑定范围（未保存或无绑定范围时返回 `Ok(None)`）。
    pub fn scoped_secret_bound_scope(
        &self,
        secret_key: &str,
    ) -> Result<Option<CredentialEndpointScope>> {
        validate_secret_key(secret_key)?;
        let bound_scope_raw: Option<Option<String>> = self
            .connection
            .query_row(
                "SELECT bound_scope FROM secret_entries WHERE secret_key = ?1",
                [secret_key],
                |row| row.get(0),
            )
            .optional()
            .context("Query scoped secret bound scope")?;
        match bound_scope_raw.flatten() {
            None => Ok(None),
            Some(raw) => parse_bound_scope(Some(&raw)),
        }
    }

    /// 删除指定主机的已保存密码（若不存在则静默成功）。
    pub fn delete_host_password(&self, host_id: &str) -> Result<()> {
        delete_host_password_on(&self.connection, host_id)
    }

    /// 检查指定主机是否在凭据库中保存了密码。
    pub fn has_host_password(&self, host_id: &str) -> Result<bool> {
        validate_host_id(host_id)?;
        let exists: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM host_credentials WHERE host_id = ?1 LIMIT 1",
                [host_id],
                |row| row.get(0),
            )
            .optional()
            .context("Check host password existence")?;
        Ok(exists.is_some())
    }

    /// 列出所有已保存密码的主机 ID。
    pub fn saved_password_host_ids(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .connection
            .prepare("SELECT host_id FROM host_credentials ORDER BY host_id ASC")
            .context("Prepare saved host password list query")?;
        let rows = stmt
            .query_map([], |row| row.get(0))
            .context("Query saved host password IDs")?;
        rows.collect::<rusqlite::Result<Vec<String>>>()
            .context("Read saved host password IDs")
    }
}

pub(crate) fn validate_credential_action(action: &CredentialAction<'_>) -> Result<()> {
    match action {
        CredentialAction::None => Ok(()),
        CredentialAction::Save { host_id, .. } | CredentialAction::Delete { host_id } => {
            validate_host_id(host_id)
        }
    }
}

pub(crate) fn encrypt_host_password_with(
    provider: Option<&dyn MasterKeyProvider>,
    host_id: &str,
    password: &str,
) -> Result<Vec<u8>> {
    validate_host_id(host_id)?;
    let aad = entropy_for_host(host_id);
    if let Some(provider) = provider {
        aead_vault::protect_with_provider_aad(provider, &aad, password.as_bytes())
    } else {
        protect_secret_with_aad(&aad, password.as_bytes())
    }
}

pub(crate) fn apply_credential_action_on(
    connection: &rusqlite::Connection,
    provider: Option<&dyn MasterKeyProvider>,
    action: CredentialAction<'_>,
) -> Result<()> {
    match action {
        CredentialAction::None => Ok(()),
        CredentialAction::Save { host_id, password } => {
            let encrypted = encrypt_host_password_with(provider, host_id, password)?;
            upsert_host_password_on(connection, host_id, &encrypted)
        }
        CredentialAction::Delete { host_id } => delete_host_password_on(connection, host_id),
    }
}

fn upsert_host_password_on(
    connection: &rusqlite::Connection,
    host_id: &str,
    encrypted: &[u8],
) -> Result<()> {
    connection
        .execute(
            "INSERT INTO host_credentials (host_id, secret, updated_at)
             VALUES (?1, ?2, datetime('now'))
             ON CONFLICT(host_id) DO UPDATE SET
                secret = excluded.secret,
                updated_at = excluded.updated_at",
            params![host_id, encrypted],
        )
        .context("Save host password")?;
    Ok(())
}

fn delete_host_password_on(connection: &rusqlite::Connection, host_id: &str) -> Result<()> {
    validate_host_id(host_id)?;
    connection
        .execute("DELETE FROM host_credentials WHERE host_id = ?1", [host_id])
        .context("Delete host password")?;
    Ok(())
}

fn validate_identifier(value: &str, label: &str) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && !value.chars().any(char::is_control),
        "{label} is required and cannot contain control characters"
    );
    Ok(())
}

fn validate_host_id(host_id: &str) -> Result<()> {
    validate_identifier(host_id, "Host ID")
}

fn validate_secret_key(secret_key: &str) -> Result<()> {
    validate_identifier(secret_key, "Secret key")
}

fn parse_bound_scope(raw: Option<&str>) -> Result<Option<CredentialEndpointScope>> {
    let Some(json) = raw else {
        return Ok(None);
    };
    let scope: CredentialEndpointScope =
        serde_json::from_str(json).context("Parse stored credential endpoint scope")?;
    Ok(Some(scope))
}

fn format_scope(scope: &CredentialEndpointScope) -> String {
    format!(
        "{}://{}:{}{}",
        scope.scheme, scope.host, scope.port, scope.path_prefix
    )
}

fn format_expected_scope(scope: Option<&CredentialEndpointScope>) -> String {
    scope
        .map(format_scope)
        .unwrap_or_else(|| "<none>".to_owned())
}

fn entropy_for_host(host_id: &str) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(VAULT_DOMAIN_TAG.len() + host_id.len());
    entropy.extend_from_slice(VAULT_DOMAIN_TAG);
    entropy.extend_from_slice(host_id.as_bytes());
    entropy
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn entropy_for_scoped_secret(secret_key: &str, scope: Option<&CredentialEndpointScope>) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(SECRET_DOMAIN_TAG.len() + secret_key.len() + 64);
    entropy.extend_from_slice(SECRET_DOMAIN_TAG);
    push_len_prefixed(&mut entropy, secret_key.as_bytes());
    match scope {
        None => entropy.push(0),
        Some(scope) => {
            entropy.push(1);
            push_len_prefixed(&mut entropy, scope.scheme.as_bytes());
            push_len_prefixed(&mut entropy, scope.host.as_bytes());
            entropy.extend_from_slice(&scope.port.to_le_bytes());
            push_len_prefixed(&mut entropy, scope.path_prefix.as_bytes());
        }
    }
    entropy
}

#[cfg(windows)]
fn protect_secret_with_aad(aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    dpapi::protect_aad(aad, plaintext)
}

#[cfg(windows)]
fn unprotect_secret_with_aad(aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    dpapi::unprotect_aad(aad, blob)
}

#[cfg(not(windows))]
fn protect_secret_with_aad(aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    aead_vault::protect_with_provider_aad(&os_keyring::OsKeyringProvider, aad, plaintext)
}

#[cfg(not(windows))]
fn unprotect_secret_with_aad(aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    aead_vault::unprotect_with_provider_aad(&os_keyring::OsKeyringProvider, aad, blob)
}

#[cfg(windows)]
mod dpapi {
    use super::{DPAPI_PREFIX, LEGACY_FALLBACK_PREFIX, VaultError};
    use anyhow::{Context, Result, ensure};
    use std::ffi::c_void;
    use zeroize::{Zeroize, Zeroizing};

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalBlob {
        blob: DataBlob,
        zero_on_drop: bool,
    }

    impl Drop for LocalBlob {
        fn drop(&mut self) {
            if !self.blob.pb_data.is_null() {
                if self.zero_on_drop && self.blob.cb_data > 0 {
                    let slice = unsafe {
                        std::slice::from_raw_parts_mut(
                            self.blob.pb_data,
                            self.blob.cb_data as usize,
                        )
                    };
                    slice.zeroize();
                }
                unsafe {
                    LocalFree(self.blob.pb_data.cast());
                }
            }
        }
    }

    fn make_input_blob(bytes: &[u8], dummy: &mut u8) -> Result<DataBlob> {
        let cb_data = u32::try_from(bytes.len()).context("Secret exceeds Win32 DATA_BLOB size")?;
        let pb_data = if bytes.is_empty() {
            dummy as *mut u8
        } else {
            bytes.as_ptr() as *mut u8
        };
        Ok(DataBlob { cb_data, pb_data })
    }

    pub(super) fn protect_aad(entropy: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut dummy_in = 0u8;
        let mut dummy_entropy = 0u8;
        let data_in = make_input_blob(plaintext, &mut dummy_in)?;
        let entropy_blob = make_input_blob(entropy, &mut dummy_entropy)?;
        let mut raw_out = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &data_in,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut raw_out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("DPAPI CryptProtectData failed");
        }
        let guard = LocalBlob {
            blob: raw_out,
            zero_on_drop: false,
        };
        let cipher_slice =
            unsafe { std::slice::from_raw_parts(guard.blob.pb_data, guard.blob.cb_data as usize) };
        let mut out = Vec::with_capacity(DPAPI_PREFIX.len() + cipher_slice.len());
        out.extend_from_slice(DPAPI_PREFIX);
        out.extend_from_slice(cipher_slice);
        Ok(out)
    }

    pub(super) fn unprotect_aad(entropy: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if blob.starts_with(LEGACY_FALLBACK_PREFIX) {
            return Err(VaultError::LegacyFormatUnsupported.into());
        }
        let cipher = blob
            .strip_prefix(DPAPI_PREFIX)
            .context("Unsupported credential blob format")?;
        ensure!(!cipher.is_empty(), "Credential ciphertext is empty");

        let mut dummy_in = 0u8;
        let mut dummy_entropy = 0u8;
        let data_in = make_input_blob(cipher, &mut dummy_in)?;
        let entropy_blob = make_input_blob(entropy, &mut dummy_entropy)?;
        let mut raw_out = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut raw_out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("DPAPI CryptUnprotectData failed");
        }
        let guard = LocalBlob {
            blob: raw_out,
            zero_on_drop: true,
        };
        let plain_slice = if guard.blob.cb_data == 0 || guard.blob.pb_data.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(guard.blob.pb_data, guard.blob.cb_data as usize) }
        };
        Ok(Zeroizing::new(plain_slice.to_vec()))
    }
}

pub(crate) mod aead_vault {
    use super::{
        KEYRING_AEAD_PREFIX, KeyLookup, LEGACY_FALLBACK_PREFIX, MASTER_KEY_LEN, MasterKey,
        MasterKeyProvider, VaultError,
    };
    use anyhow::{Context, Result, anyhow, ensure};
    use chacha20poly1305::{
        ChaCha20Poly1305, Nonce,
        aead::{Aead, KeyInit, Payload},
    };
    use zeroize::Zeroizing;

    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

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

    fn map_provider_error(err: anyhow::Error) -> anyhow::Error {
        if err
            .chain()
            .any(|cause| cause.downcast_ref::<VaultError>().is_some())
        {
            err
        } else {
            VaultError::KeyringUnavailable(format!("{err:#}")).into()
        }
    }

    fn get_or_create_master_key(provider: &dyn MasterKeyProvider) -> Result<MasterKey> {
        match provider.load_key().map_err(map_provider_error)? {
            KeyLookup::Found(key) => Ok(key),
            KeyLookup::NotFound => {
                let mut raw = Zeroizing::new([0u8; MASTER_KEY_LEN]);
                getrandom::getrandom(raw.as_mut())
                    .map_err(|err| anyhow!("Generate random vault master key: {err}"))?;
                let key = MasterKey::new(*raw);
                provider.store_key(&key).map_err(map_provider_error)?;
                // 写入后立即回读验证，防止静默丢弃或非持久化的伪密钥环导致后续无法解密。
                match provider.load_key().map_err(map_provider_error)? {
                    KeyLookup::Found(read_back)
                        if constant_time_eq(read_back.as_bytes(), key.as_bytes()) =>
                    {
                        Ok(key)
                    }
                    KeyLookup::Found(_) => Err(VaultError::KeyringVerificationFailed(
                        "read-back master key did not match written key".into(),
                    )
                    .into()),
                    KeyLookup::NotFound => Err(VaultError::KeyringVerificationFailed(
                        "master key missing immediately after write".into(),
                    )
                    .into()),
                }
            }
        }
    }

    fn load_existing_master_key(provider: &dyn MasterKeyProvider) -> Result<MasterKey> {
        match provider.load_key().map_err(map_provider_error)? {
            KeyLookup::Found(key) => Ok(key),
            KeyLookup::NotFound => Err(VaultError::MasterKeyMissing.into()),
        }
    }

    pub(crate) fn protect_with_provider_aad(
        provider: &dyn MasterKeyProvider,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let master_key = get_or_create_master_key(provider)?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|err| anyhow!("Generate random AEAD nonce: {err}"))?;
        let cipher = ChaCha20Poly1305::new(master_key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("AEAD encryption failed"))?;

        let mut out = Vec::with_capacity(KEYRING_AEAD_PREFIX.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(KEYRING_AEAD_PREFIX);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub(crate) fn unprotect_with_provider_aad(
        provider: &dyn MasterKeyProvider,
        aad: &[u8],
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if blob.starts_with(LEGACY_FALLBACK_PREFIX) {
            return Err(VaultError::LegacyFormatUnsupported.into());
        }
        let payload = blob
            .strip_prefix(KEYRING_AEAD_PREFIX)
            .context("Unsupported credential blob format")?;
        ensure!(
            payload.len() >= NONCE_LEN + TAG_LEN,
            "Truncated AEAD credential blob"
        );
        let (nonce_slice, ciphertext) = payload.split_at(NONCE_LEN);
        let master_key = load_existing_master_key(provider)?;
        let cipher = ChaCha20Poly1305::new(master_key.as_bytes().into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce_slice),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("AEAD credential integrity verification failed"))?;
        Ok(Zeroizing::new(plaintext))
    }
}

#[cfg(not(windows))]
mod os_keyring {
    use super::{KeyLookup, MASTER_KEY_LEN, MasterKey, MasterKeyProvider, VaultError};
    use anyhow::Result;
    use zeroize::Zeroizing;

    const KEYRING_SERVICE: &str = "NebulaTerm";
    const KEYRING_ACCOUNT: &str = "workspace-vault-master-key-v1";

    pub(super) struct OsKeyringProvider;

    fn encode_hex_key(bytes: &[u8; MASTER_KEY_LEN]) -> Zeroizing<String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(MASTER_KEY_LEN * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        Zeroizing::new(out)
    }

    fn decode_hex_key(hex: &str) -> Result<MasterKey> {
        let trimmed = hex.trim();
        if trimmed.len() != MASTER_KEY_LEN * 2 {
            return Err(VaultError::KeyringVerificationFailed(format!(
                "invalid master key length in keyring (expected {} hex chars, got {})",
                MASTER_KEY_LEN * 2,
                trimmed.len()
            ))
            .into());
        }
        let mut raw = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        let bytes = trimmed.as_bytes();
        for i in 0..MASTER_KEY_LEN {
            let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| {
                VaultError::KeyringVerificationFailed(
                    "non-hex character in keyring master key".into(),
                )
            })?;
            let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| {
                VaultError::KeyringVerificationFailed(
                    "non-hex character in keyring master key".into(),
                )
            })?;
            raw[i] = (hi << 4) | lo;
        }
        Ok(MasterKey::new(*raw))
    }

    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    impl MasterKeyProvider for OsKeyringProvider {
        fn load_key(&self) -> Result<KeyLookup> {
            let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
                .map_err(|err| VaultError::KeyringUnavailable(err.to_string()))?;
            match entry.get_password() {
                Ok(secret) => {
                    let secret = Zeroizing::new(secret);
                    Ok(KeyLookup::Found(decode_hex_key(&secret)?))
                }
                Err(keyring::Error::NoEntry) => Ok(KeyLookup::NotFound),
                Err(err) => Err(VaultError::KeyringUnavailable(err.to_string()).into()),
            }
        }

        fn store_key(&self, key: &MasterKey) -> Result<()> {
            let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
                .map_err(|err| VaultError::KeyringUnavailable(err.to_string()))?;
            let encoded = encode_hex_key(key.as_bytes());
            entry
                .set_password(&encoded)
                .map_err(|err| VaultError::KeyringUnavailable(err.to_string()))?;
            Ok(())
        }
    }
}
