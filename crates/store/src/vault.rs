use crate::Store;
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, params};

const VAULT_DOMAIN_TAG: &[u8] = b"qshell-host-vault-v1:";

#[cfg(windows)]
const DPAPI_PREFIX: &[u8] = b"DPAPI1\0";

#[cfg(any(not(windows), test))]
const FALLBACK_PREFIX: &[u8] = b"QSHELLV1\0";

impl Store {
    /// 安全保存指定主机的登录密码（Windows 下使用 DPAPI 加密后写入 SQLite `host_credentials`）。
    pub fn save_host_password(&self, host_id: &str, password: &str) -> Result<()> {
        validate_host_id(host_id)?;
        let encrypted = protect_secret(host_id, password.as_bytes())?;
        self.connection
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
        let mut plaintext = unprotect_secret(host_id, &blob)?;
        match String::from_utf8(std::mem::take(&mut plaintext)) {
            Ok(password) => Ok(Some(password)),
            Err(err) => {
                let mut bytes = err.into_bytes();
                zeroize_bytes(&mut bytes);
                anyhow::bail!("Stored host password is not valid UTF-8")
            }
        }
    }

    /// 删除指定主机的已保存密码（若不存在则静默成功）。
    pub fn delete_host_password(&self, host_id: &str) -> Result<()> {
        validate_host_id(host_id)?;
        self.connection
            .execute(
                "DELETE FROM host_credentials WHERE host_id = ?1",
                [host_id],
            )
            .context("Delete host password")?;
        Ok(())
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

fn validate_host_id(host_id: &str) -> Result<()> {
    ensure!(
        !host_id.trim().is_empty() && !host_id.chars().any(char::is_control),
        "Host ID is required and cannot contain control characters"
    );
    Ok(())
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // 使用 volatile 写入避免编译器优化掉清理步骤。
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
}

fn entropy_for_host(host_id: &str) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(VAULT_DOMAIN_TAG.len() + host_id.len());
    entropy.extend_from_slice(VAULT_DOMAIN_TAG);
    entropy.extend_from_slice(host_id.as_bytes());
    entropy
}

#[cfg(windows)]
fn protect_secret(host_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    dpapi::protect(host_id, plaintext)
}

#[cfg(windows)]
fn unprotect_secret(host_id: &str, blob: &[u8]) -> Result<Vec<u8>> {
    dpapi::unprotect(host_id, blob)
}

#[cfg(not(windows))]
fn protect_secret(host_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    fallback::protect(host_id, plaintext)
}

#[cfg(not(windows))]
fn unprotect_secret(host_id: &str, blob: &[u8]) -> Result<Vec<u8>> {
    fallback::unprotect(host_id, blob)
}

#[cfg(windows)]
mod dpapi {
    use super::{DPAPI_PREFIX, entropy_for_host, zeroize_bytes};
    use anyhow::{Context, Result, ensure};
    use std::ffi::c_void;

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
                    zeroize_bytes(slice);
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

    pub(super) fn protect(host_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut dummy_in = 0u8;
        let mut dummy_entropy = 0u8;
        let entropy = entropy_for_host(host_id);
        let data_in = make_input_blob(plaintext, &mut dummy_in)?;
        let entropy_blob = make_input_blob(&entropy, &mut dummy_entropy)?;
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
        let cipher_slice = unsafe {
            std::slice::from_raw_parts(guard.blob.pb_data, guard.blob.cb_data as usize)
        };
        let mut out = Vec::with_capacity(DPAPI_PREFIX.len() + cipher_slice.len());
        out.extend_from_slice(DPAPI_PREFIX);
        out.extend_from_slice(cipher_slice);
        Ok(out)
    }

    pub(super) fn unprotect(host_id: &str, blob: &[u8]) -> Result<Vec<u8>> {
        let cipher = blob
            .strip_prefix(DPAPI_PREFIX)
            .context("Unsupported credential blob format")?;
        ensure!(!cipher.is_empty(), "Credential ciphertext is empty");

        let mut dummy_in = 0u8;
        let mut dummy_entropy = 0u8;
        let entropy = entropy_for_host(host_id);
        let data_in = make_input_blob(cipher, &mut dummy_in)?;
        let entropy_blob = make_input_blob(&entropy, &mut dummy_entropy)?;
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
            return Err(std::io::Error::last_os_error())
                .context("DPAPI CryptUnprotectData failed");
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
        Ok(plain_slice.to_vec())
    }
}

#[cfg(any(not(windows), test))]
pub(crate) mod fallback {
    use super::{FALLBACK_PREFIX, entropy_for_host};
    use anyhow::{Context, Result, ensure};
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    const NONCE_LEN: usize = 16;
    const TAG_LEN: usize = 8;

    fn generate_nonce() -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        for chunk in nonce.as_chunks_mut::<8>().0 {
            let state = RandomState::new();
            let mut hasher = state.build_hasher();
            hasher.write_usize(chunk.as_ptr() as usize);
            *chunk = hasher.finish().to_le_bytes();
        }
        nonce
    }

    fn mix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn keystream_block(entropy: &[u8], nonce: &[u8; NONCE_LEN], counter: u64) -> [u8; 8] {
        let mut acc: u64 = 0xcbf2_9ce4_8422_2325 ^ counter;
        for &b in entropy {
            acc = mix64(acc ^ u64::from(b));
        }
        for &b in nonce {
            acc = mix64(acc ^ u64::from(b));
        }
        mix64(acc ^ counter).to_le_bytes()
    }

    fn compute_tag(entropy: &[u8], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let mut acc: u64 = 0x517c_c1b7_2722_0a95;
        for &b in entropy {
            acc = mix64(acc ^ u64::from(b));
        }
        for &b in nonce {
            acc = mix64(acc ^ u64::from(b));
        }
        acc = mix64(acc ^ ciphertext.len() as u64);
        for &b in ciphertext {
            acc = mix64(acc ^ u64::from(b));
        }
        acc.to_le_bytes()
    }

    pub(crate) fn protect(host_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let entropy = entropy_for_host(host_id);
        let nonce = generate_nonce();
        let mut ciphertext = Vec::with_capacity(plaintext.len());
        for (idx, chunk) in plaintext.chunks(8).enumerate() {
            let block = keystream_block(&entropy, &nonce, idx as u64);
            for (i, &byte) in chunk.iter().enumerate() {
                ciphertext.push(byte ^ block[i]);
            }
        }
        let tag = compute_tag(&entropy, &nonce, &ciphertext);
        let mut out =
            Vec::with_capacity(FALLBACK_PREFIX.len() + NONCE_LEN + TAG_LEN + ciphertext.len());
        out.extend_from_slice(FALLBACK_PREFIX);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub(crate) fn unprotect(host_id: &str, blob: &[u8]) -> Result<Vec<u8>> {
        let payload = blob
            .strip_prefix(FALLBACK_PREFIX)
            .context("Unsupported fallback credential blob format")?;
        ensure!(
            payload.len() >= NONCE_LEN + TAG_LEN,
            "Truncated fallback credential blob"
        );
        let (nonce_slice, rest) = payload.split_at(NONCE_LEN);
        let (tag_slice, ciphertext) = rest.split_at(TAG_LEN);
        let nonce: [u8; NONCE_LEN] = nonce_slice.try_into().unwrap();
        let entropy = entropy_for_host(host_id);
        let expected_tag = compute_tag(&entropy, &nonce, ciphertext);
        let mut diff = 0u8;
        for (&a, &b) in tag_slice.iter().zip(expected_tag.iter()) {
            diff |= a ^ b;
        }
        ensure!(diff == 0, "Credential integrity check failed");

        let mut plaintext = Vec::with_capacity(ciphertext.len());
        for (idx, chunk) in ciphertext.chunks(8).enumerate() {
            let block = keystream_block(&entropy, &nonce, idx as u64);
            for (i, &byte) in chunk.iter().enumerate() {
                plaintext.push(byte ^ block[i]);
            }
        }
        Ok(plaintext)
    }
}
