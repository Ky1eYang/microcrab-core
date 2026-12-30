//! Dual-layer secret store (`VaultSecretStore`) and context-bound AEAD `VaultCipherBox` (`MCV1`).
//!
//! `PublicSecretHandles` remain in `Variables` (for user-submitted `request_secret` handles),
//! while `VaultSecretStore` holds LLM-unreadable true secret bytes for both `Client` and `Vault`
//! origins, pre-sealed deterministically into `SessionState::sealed_vault` on mutation/re-key so
//! `SessionState::serialize` never invokes RNG or AEAD lazily.
use crate::{Error, admission::variables::MAX_SECRET_VARIABLE_BYTES};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use microcrab_protocol::{format_vault_surrogate, valid_secret_key, valid_vault_kind};
use ring::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, OnceLock},
};

const BOX_MAGIC: &[u8; 4] = b"MCV1";
const KEK_KIND_PROCESS: u8 = 0x01;
const KEK_KIND_CALLER: u8 = 0x02;
const FINGERPRINT_LEN: usize = 8;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + 1 + FINGERPRINT_LEN + 2 + NONCE_LEN; // 27 bytes
const TAG_LEN: usize = 16;
const SALT_LEN: usize = 16;

const HKDF_INFO_PREFIX: &[u8] = b"mc-vault-box-v1\0";
const AAD_PREFIX: &[u8] = b"mc-vault-aad-v1\0";
const FP_MESSAGE: &[u8] = b"mc-vault-kek-fp-v1\0";
const SURROGATE_DOMAIN: &[u8] = b"mc-vault-surrogate-v1\0";
const SLOT_ID_DOMAIN: &[u8] = b"mc-vault-slot-v1\0";

const MAX_VAULT_ENTRIES: usize = 512;
const MAX_VAULT_TOTAL_RAW_BYTES: usize = 256 * 1024;
pub const MAX_VAULT_BOX_B64_BYTES: usize = 1024 * 1024;

/// Process-wide random 256-bit fallback KEK generated once in RAM on first use.
/// Never written to disk; exits with the OS process.
fn process_incarnation_kek() -> [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(|| {
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .expect("OS CSPRNG unavailable for Vault ProcessIncarnation KEK");
        bytes
    })
}

/// Exclusive key-encryption-key (KEK) source for sealing and opening `VaultCipherBox`.
/// When `CallerComposite` is supplied, it directly supersedes `ProcessIncarnation`.
#[derive(Clone, PartialEq, Eq)]
pub enum VaultKekSource {
    ProcessIncarnation([u8; 32]),
    CallerComposite([u8; 32]),
}

impl Default for VaultKekSource {
    fn default() -> Self {
        Self::ProcessIncarnation(process_incarnation_kek())
    }
}

impl fmt::Debug for VaultKekSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessIncarnation(_) => formatter
                .debug_tuple("ProcessIncarnation")
                .field(&"[REDACTED]")
                .finish(),
            Self::CallerComposite(_) => formatter
                .debug_tuple("CallerComposite")
                .field(&"[REDACTED]")
                .finish(),
        }
    }
}

impl VaultKekSource {
    fn kind_byte(&self) -> u8 {
        match self {
            Self::ProcessIncarnation(_) => KEK_KIND_PROCESS,
            Self::CallerComposite(_) => KEK_KIND_CALLER,
        }
    }

    fn key_bytes(&self) -> &[u8; 32] {
        match self {
            Self::ProcessIncarnation(bytes) | Self::CallerComposite(bytes) => bytes,
        }
    }

    /// 8-byte one-way HMAC fingerprint binding both raw KEK bytes and `kek_kind`.
    fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.key_bytes());
        let mut msg = Vec::with_capacity(FP_MESSAGE.len() + 1);
        msg.extend_from_slice(FP_MESSAGE);
        msg.push(self.kind_byte());
        let tag = hmac::sign(&key, &msg);
        let mut out = [0u8; FINGERPRINT_LEN];
        out.copy_from_slice(&tag.as_ref()[..FINGERPRINT_LEN]);
        out
    }

    fn meta(&self) -> (u8, [u8; FINGERPRINT_LEN]) {
        (self.kind_byte(), self.fingerprint())
    }
}

/// Session-scoped unlock and scope-binding context for `VaultCipherBox`.
#[derive(Clone)]
pub(crate) struct VaultUnlockContext {
    pub(crate) kek: VaultKekSource,
    pub(crate) owner_digest: Vec<u8>,
    pub(crate) session_id: String,
}

impl fmt::Debug for VaultUnlockContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultUnlockContext")
            .field("kek", &self.kek)
            .field("owner_digest_len", &self.owner_digest.len())
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl VaultUnlockContext {
    pub(crate) fn default_for_session(session_id: impl Into<String>) -> Self {
        Self {
            kek: VaultKekSource::default(),
            owner_digest: Vec::new(),
            session_id: session_id.into(),
        }
    }
}

/// O(1) unlock classification reported on recovery, caller unlock, and pre-dispatch expiry errors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultUnlockStatus {
    #[default]
    Unlocked,
    AwaitingCallerKey,
    CallerKeyMismatch,
    ExpiredProcessIncarnation,
    ScopeOrIntegrityMismatch,
}

impl VaultUnlockStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::AwaitingCallerKey => "awaiting_caller_key",
            Self::CallerKeyMismatch => "caller_key_mismatch",
            Self::ExpiredProcessIncarnation => "expired_process_incarnation",
            Self::ScopeOrIntegrityMismatch => "scope_or_integrity_mismatch",
        }
    }
}

/// Origin of a stored secret entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SecretOrigin {
    /// Submitted explicitly by the authenticated caller (e.g. `request_secret`); mirrored in `Variables`.
    Client,
    /// Captured blindly by an Agent tool call via `_into`; mirrored as an `owner: agent` secret handle.
    Agent,
    /// Automatically captured and masked by `vault`; never projected into model `<state>`.
    Vault,
}

/// Model-visible non-sensitive surrogate metadata projected into `<state>.vault_surrogates`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicVaultSurrogate {
    pub surrogate: String,
    pub kind: String,
    pub raw_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Validate an optional user-facing secret label used in `[label](secret:<surrogate>)`.
fn validate_secret_label(label: &str) -> Result<(), Error> {
    if label.is_empty() || label.len() > 64 {
        return Err(Error::config("secret label must be 1..=64 bytes"));
    }
    if label.trim() != label {
        return Err(Error::config(
            "secret label must not have leading or trailing whitespace",
        ));
    }
    if label
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'[' | b']' | b'(' | b')'))
    {
        return Err(Error::config(
            "secret label must not contain control characters or brackets",
        ));
    }
    Ok(())
}

/// One secret entry retained inside `VaultSecretStore` (never serialized in plaintext outside `MCV1`).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct VaultEntry {
    pub(crate) slot_id: String,
    pub(crate) kind: String,
    pub(crate) origin: SecretOrigin,
    pub(crate) surrogate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) label: Option<String>,
    pub(crate) raw_bytes: Vec<u8>,
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        self.raw_bytes.fill(0);
    }
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultEntry")
            .field("slot_id", &self.slot_id)
            .field("kind", &self.kind)
            .field("origin", &self.origin)
            .field("surrogate", &self.surrogate)
            .field("has_label", &self.label.is_some())
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

#[derive(Deserialize)]
struct CipherPayload {
    v: u8,
    salt: [u8; SALT_LEN],
    entries: Vec<VaultEntry>,
}

#[derive(Serialize)]
struct CipherPayloadRef<'a> {
    v: u8,
    salt: [u8; SALT_LEN],
    entries: Vec<&'a VaultEntry>,
}

struct ParsedHeader<'a> {
    header_bytes: &'a [u8],
    kek_kind: u8,
    kek_fingerprint: [u8; FINGERPRINT_LEN],
    entry_count: u16,
    nonce: [u8; NONCE_LEN],
    ciphertext: &'a [u8],
}

fn split_cipher_bytes(bytes: &[u8]) -> Result<ParsedHeader<'_>, ()> {
    if bytes.len() < HEADER_LEN + TAG_LEN {
        return Err(());
    }
    let header_bytes = &bytes[..HEADER_LEN];
    if &header_bytes[..4] != BOX_MAGIC {
        return Err(());
    }
    let kek_kind = header_bytes[4];
    if kek_kind != KEK_KIND_PROCESS && kek_kind != KEK_KIND_CALLER {
        return Err(());
    }
    let mut kek_fingerprint = [0u8; FINGERPRINT_LEN];
    kek_fingerprint.copy_from_slice(&header_bytes[5..5 + FINGERPRINT_LEN]);
    let count_offset = 5 + FINGERPRINT_LEN;
    let entry_count =
        u16::from_be_bytes([header_bytes[count_offset], header_bytes[count_offset + 1]]);
    if usize::from(entry_count) > MAX_VAULT_ENTRIES {
        return Err(());
    }
    let nonce_offset = count_offset + 2;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&header_bytes[nonce_offset..nonce_offset + NONCE_LEN]);
    Ok(ParsedHeader {
        header_bytes,
        kek_kind,
        kek_fingerprint,
        entry_count,
        nonce,
        ciphertext: &bytes[HEADER_LEN..],
    })
}

fn derive_box_key(
    kek: &VaultKekSource,
    nonce: &[u8; NONCE_LEN],
    owner_digest: &[u8],
    session_id: &str,
) -> Result<LessSafeKey, Error> {
    let owner_len = u16::try_from(owner_digest.len())
        .map_err(|_| Error::config("vault owner digest exceeds u16 length bound"))?;
    let mut info =
        Vec::with_capacity(HKDF_INFO_PREFIX.len() + 1 + 2 + owner_digest.len() + session_id.len());
    info.extend_from_slice(HKDF_INFO_PREFIX);
    info.push(kek.kind_byte());
    info.extend_from_slice(&owner_len.to_be_bytes());
    info.extend_from_slice(owner_digest);
    info.extend_from_slice(session_id.as_bytes());
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, nonce);
    let prk = salt.extract(kek.key_bytes());
    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, &CHACHA20_POLY1305)
        .map_err(|_| Error::config("vault HKDF expansion failed"))?;
    let mut raw_key = [0u8; 32];
    okm.fill(&mut raw_key)
        .map_err(|_| Error::config("vault HKDF key fill failed"))?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &raw_key)
        .map_err(|_| Error::config("vault AEAD key creation failed"))?;
    Ok(LessSafeKey::new(unbound))
}

fn build_aad(header: &[u8], owner_digest: &[u8], session_id: &str) -> Result<Vec<u8>, Error> {
    let owner_len = u16::try_from(owner_digest.len())
        .map_err(|_| Error::config("vault owner digest exceeds u16 length bound"))?;
    let mut aad = Vec::with_capacity(
        AAD_PREFIX.len() + header.len() + 2 + owner_digest.len() + session_id.len(),
    );
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&owner_len.to_be_bytes());
    aad.extend_from_slice(owner_digest);
    aad.extend_from_slice(session_id.as_bytes());
    Ok(aad)
}

fn fill_random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::config("OS CSPRNG unavailable for vault"))?;
    Ok(bytes)
}

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn decrypt_payload(
    parsed: &ParsedHeader<'_>,
    ctx: &VaultUnlockContext,
) -> Result<CipherPayload, Error> {
    let key = derive_box_key(&ctx.kek, &parsed.nonce, &ctx.owner_digest, &ctx.session_id)?;
    let aad = build_aad(parsed.header_bytes, &ctx.owner_digest, &ctx.session_id)?;
    let mut buf = ZeroizingBytes(parsed.ciphertext.to_vec());
    let nonce = Nonce::assume_unique_for_key(parsed.nonce);
    let plaintext = key
        .open_in_place(nonce, Aad::from(&aad), &mut buf.0)
        .map_err(|_| Error::config("vault payload failed scope or integrity verification"))?;
    let payload: CipherPayload = serde_json::from_slice(plaintext)
        .map_err(|_| Error::config("vault payload JSON is invalid"))?;
    if payload.v != 1
        || payload.entries.len() != usize::from(parsed.entry_count)
        || payload.entries.len() > MAX_VAULT_ENTRIES
    {
        return Err(Error::config("vault payload structure is invalid"));
    }
    Ok(payload)
}

fn valid_vault_entry(entry: &VaultEntry) -> bool {
    valid_secret_key(&entry.slot_id)
        && valid_vault_kind(&entry.kind)
        && microcrab_protocol::parse_vault_surrogate(&entry.surrogate)
            .is_some_and(|(k, _)| k == entry.kind)
        && !entry.raw_bytes.is_empty()
        && entry.raw_bytes.len() <= MAX_SECRET_VARIABLE_BYTES
}

fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(LUT[(byte >> 4) as usize] as char);
        out.push(LUT[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Dual-layer LLM-unreadable secret store.
///
/// Only `cached_box` (the pre-sealed `MCV1` base64url envelope) is ever serialized into `SessionState`.
/// Plaintext entries reside exclusively in RAM and inside the authenticated ciphertext envelope.
#[derive(Clone)]
pub(crate) struct VaultSecretStore {
    salt: [u8; SALT_LEN],
    salt_initialized: bool,
    entries: BTreeMap<String, VaultEntry>,
    by_surrogate: BTreeMap<String, String>,
    /// RAM-only overlay for auto-masked secrets discovered while the durable box is locked
    /// or corrupt. Never serialized into `cached_box` and never alters `status`.
    transient_salt: [u8; SALT_LEN],
    transient_salt_initialized: bool,
    transient_entries: BTreeMap<String, VaultEntry>,
    transient_by_surrogate: BTreeMap<String, String>,
    /// Tracks whether this session previously dropped an unrecoverable `ProcessIncarnation`
    /// box after restart so unresolved pre-restart surrogates keep reporting expiry.
    had_expired_process_box: bool,
    cached_box: Option<String>,
    cached_kek_meta: Option<(u8, [u8; FINGERPRINT_LEN])>,
    status: VaultUnlockStatus,
}

impl Default for VaultSecretStore {
    fn default() -> Self {
        Self {
            salt: [0u8; SALT_LEN],
            salt_initialized: false,
            entries: BTreeMap::new(),
            by_surrogate: BTreeMap::new(),
            transient_salt: [0u8; SALT_LEN],
            transient_salt_initialized: false,
            transient_entries: BTreeMap::new(),
            transient_by_surrogate: BTreeMap::new(),
            had_expired_process_box: false,
            cached_box: None,
            cached_kek_meta: None,
            status: VaultUnlockStatus::Unlocked,
        }
    }
}

impl fmt::Debug for VaultSecretStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultSecretStore")
            .field("entry_count", &self.entries.len())
            .field("transient_entry_count", &self.transient_entries.len())
            .field("has_cached_box", &self.cached_box.is_some())
            .field("had_expired_process_box", &self.had_expired_process_box)
            .field("status", &self.status)
            .finish()
    }
}

impl VaultSecretStore {
    pub(crate) fn from_sealed_box(sealed_box: Option<String>) -> Self {
        Self {
            cached_box: sealed_box,
            ..Self::default()
        }
    }

    pub(crate) fn sealed_box(&self) -> Option<&str> {
        self.cached_box.as_deref()
    }

    pub(crate) fn status(&self) -> VaultUnlockStatus {
        self.status
    }

    /// Status reported to `tool/secret.rs` when resolving an unknown/unregistered secret.
    /// Preserves `ExpiredProcessIncarnation` even after new post-restart secrets are sealed.
    pub(crate) fn effective_missing_secret_status(&self) -> VaultUnlockStatus {
        if self.status != VaultUnlockStatus::Unlocked {
            self.status
        } else if self.had_expired_process_box {
            VaultUnlockStatus::ExpiredProcessIncarnation
        } else {
            VaultUnlockStatus::Unlocked
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn has_projection_entries(&self) -> bool {
        !self.entries.is_empty() || !self.transient_entries.is_empty()
    }

    fn is_locked_or_corrupt(&self) -> bool {
        matches!(
            self.status,
            VaultUnlockStatus::AwaitingCallerKey
                | VaultUnlockStatus::CallerKeyMismatch
                | VaultUnlockStatus::ScopeOrIntegrityMismatch
        )
    }

    pub(crate) fn has_locked_box(&self) -> bool {
        self.cached_box.is_some()
            && matches!(
                self.status,
                VaultUnlockStatus::AwaitingCallerKey | VaultUnlockStatus::CallerKeyMismatch
            )
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &VaultEntry> {
        self.entries.values()
    }

    pub(crate) fn transient_entries(&self) -> impl Iterator<Item = &VaultEntry> {
        self.transient_entries.values()
    }

    /// Non-sensitive surrogate metadata safe to project into `<state>.vault_surrogates`
    /// and public session snapshots. Sorted deterministically by surrogate token.
    pub(crate) fn public_surrogates(&self) -> Vec<PublicVaultSurrogate> {
        let mut out: Vec<PublicVaultSurrogate> = self
            .entries
            .values()
            .chain(self.transient_entries.values())
            .map(|entry| PublicVaultSurrogate {
                surrogate: entry.surrogate.clone(),
                kind: entry.kind.clone(),
                raw_bytes: entry.raw_bytes.len(),
                label: entry.label.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.surrogate.cmp(&b.surrogate));
        out
    }

    #[cfg(test)]
    pub(crate) fn lookup_utf8(&self, slot_id: &str) -> Option<&str> {
        self.entries
            .get(slot_id)
            .and_then(|entry| std::str::from_utf8(&entry.raw_bytes).ok())
    }

    #[cfg(test)]
    pub(crate) fn lookup_surrogate(&self, surrogate: &str) -> Option<&VaultEntry> {
        let slot_id = self.by_surrogate.get(surrogate)?;
        self.entries.get(slot_id)
    }

    pub(crate) fn clear_all(&mut self) {
        self.salt = [0u8; SALT_LEN];
        self.salt_initialized = false;
        self.entries.clear();
        self.by_surrogate.clear();
        self.clear_transient();
        self.had_expired_process_box = false;
        self.cached_box = None;
        self.cached_kek_meta = None;
        self.status = VaultUnlockStatus::Unlocked;
    }

    fn clear_transient(&mut self) {
        self.transient_salt = [0u8; SALT_LEN];
        self.transient_salt_initialized = false;
        self.transient_entries.clear();
        self.transient_by_surrogate.clear();
    }

    fn reset_durable_state(&mut self) {
        self.salt = [0u8; SALT_LEN];
        self.salt_initialized = false;
        self.entries.clear();
        self.by_surrogate.clear();
        self.cached_kek_meta = None;
    }

    fn fail_integrity(&mut self) -> VaultUnlockStatus {
        self.reset_durable_state();
        self.status = VaultUnlockStatus::ScopeOrIntegrityMismatch;
        self.status
    }

    fn ensure_salt(&mut self) -> Result<[u8; SALT_LEN], Error> {
        if !self.salt_initialized {
            self.salt = fill_random()?;
            self.salt_initialized = true;
        }
        Ok(self.salt)
    }

    fn ensure_transient_salt(&mut self) -> Result<[u8; SALT_LEN], Error> {
        if !self.transient_salt_initialized {
            self.transient_salt = fill_random()?;
            self.transient_salt_initialized = true;
        }
        Ok(self.transient_salt)
    }

    fn derive_surrogate_with_salt(
        salt: &[u8; SALT_LEN],
        kind: &str,
        slot_id: &str,
        by_surrogate: &BTreeMap<String, String>,
        other_by_surrogate: Option<&BTreeMap<String, String>>,
    ) -> Result<String, Error> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
        for step in 0u32..1024 {
            let mut msg =
                Vec::with_capacity(SURROGATE_DOMAIN.len() + kind.len() + 1 + slot_id.len() + 4);
            msg.extend_from_slice(SURROGATE_DOMAIN);
            msg.extend_from_slice(kind.as_bytes());
            msg.push(0);
            msg.extend_from_slice(slot_id.as_bytes());
            if step > 0 {
                msg.extend_from_slice(&step.to_be_bytes());
            }
            let tag = hmac::sign(&key, &msg);
            let hex8 = hex_lower(&tag.as_ref()[..4]);
            let candidate = format_vault_surrogate(kind, &hex8)
                .ok_or_else(|| Error::config("invalid vault surrogate kind"))?;
            if other_by_surrogate.is_some_and(|other| other.contains_key(&candidate)) {
                continue;
            }
            match by_surrogate.get(&candidate) {
                None => return Ok(candidate),
                Some(owner) if owner == slot_id => return Ok(candidate),
                Some(_) => continue,
            }
        }
        Err(Error::config("unable to allocate unique vault surrogate"))
    }

    fn derive_vault_slot_id_with_salt(
        salt: &[u8; SALT_LEN],
        kind: &str,
        raw_bytes: &[u8],
        entries: &BTreeMap<String, VaultEntry>,
        other_entries: Option<&BTreeMap<String, VaultEntry>>,
    ) -> Result<String, Error> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
        for step in 0u32..1024 {
            let mut msg =
                Vec::with_capacity(SLOT_ID_DOMAIN.len() + kind.len() + 1 + raw_bytes.len() + 4);
            msg.extend_from_slice(SLOT_ID_DOMAIN);
            msg.extend_from_slice(kind.as_bytes());
            msg.push(0);
            msg.extend_from_slice(raw_bytes);
            if step > 0 {
                msg.extend_from_slice(&step.to_be_bytes());
            }
            let tag = hmac::sign(&key, &msg);
            let hex16 = hex_lower(&tag.as_ref()[..8]);
            let candidate = format!("mc_{kind}_{hex16}");
            if other_entries.is_some_and(|other| other.contains_key(&candidate)) {
                continue;
            }
            match entries.get(&candidate) {
                None => return Ok(candidate),
                Some(existing) if existing.raw_bytes == raw_bytes => return Ok(candidate),
                Some(_) => continue,
            }
        }
        Err(Error::config("unable to allocate unique vault slot ID"))
    }

    fn derive_surrogate(&mut self, kind: &str, slot_id: &str) -> Result<String, Error> {
        let salt = self.ensure_salt()?;
        Self::derive_surrogate_with_salt(
            &salt,
            kind,
            slot_id,
            &self.by_surrogate,
            Some(&self.transient_by_surrogate),
        )
    }

    fn derive_vault_slot_id(&mut self, kind: &str, raw_bytes: &[u8]) -> Result<String, Error> {
        let salt = self.ensure_salt()?;
        Self::derive_vault_slot_id_with_salt(
            &salt,
            kind,
            raw_bytes,
            &self.entries,
            Some(&self.transient_entries),
        )
    }

    fn total_raw_bytes(&self) -> usize {
        self.entries
            .values()
            .chain(self.transient_entries.values())
            .map(|e| e.raw_bytes.len())
            .sum()
    }

    fn total_entry_count(&self) -> usize {
        self.entries.len() + self.transient_entries.len()
    }

    fn check_add_capacity(&self, added_bytes: usize) -> Result<(), Error> {
        if self.total_entry_count() >= MAX_VAULT_ENTRIES {
            return Err(Error::config("vault secret entry limit exceeded"));
        }
        let new_total = self
            .total_raw_bytes()
            .checked_add(added_bytes)
            .ok_or_else(|| Error::config("vault total byte overflow"))?;
        if new_total > MAX_VAULT_TOTAL_RAW_BYTES {
            return Err(Error::config("vault total secret capacity exceeded"));
        }
        Ok(())
    }

    pub(crate) fn ensure_mutable_for_write(&self) -> Result<(), Error> {
        match self.status {
            VaultUnlockStatus::AwaitingCallerKey => Err(Error::tool(
                "vault cipher box is locked awaiting the caller composite key",
            )),
            VaultUnlockStatus::CallerKeyMismatch => Err(Error::tool(
                "vault cipher box is locked because the caller composite key did not match",
            )),
            VaultUnlockStatus::ScopeOrIntegrityMismatch => Err(Error::tool(
                "vault cipher box failed scope or integrity verification and cannot be overwritten",
            )),
            VaultUnlockStatus::Unlocked | VaultUnlockStatus::ExpiredProcessIncarnation => Ok(()),
        }
    }

    /// Upsert a caller-submitted (`SecretOrigin::Client`) or Agent `_into`-captured
    /// (`SecretOrigin::Agent`) secret value and re-seal. Preserves surrogate identity
    /// across value rotations and progressive streaming updates.
    pub(crate) fn upsert_named_secret(
        &mut self,
        slot_id: &str,
        raw_bytes: &[u8],
        origin: SecretOrigin,
        ctx: &VaultUnlockContext,
    ) -> Result<String, Error> {
        self.ensure_mutable_for_write()?;
        if !valid_secret_key(slot_id) {
            return Err(Error::config("invalid secret slot ID"));
        }
        if raw_bytes.is_empty() || raw_bytes.len() > MAX_SECRET_VARIABLE_BYTES {
            return Err(Error::config("secret value length must be 1..=8192 bytes"));
        }
        if let Some(existing) = self.entries.get(slot_id) {
            if existing.origin != origin {
                if origin == SecretOrigin::Agent && existing.origin == SecretOrigin::Client {
                    return Err(Error::VariableForbidden(
                        format!("cannot overwrite Client-owned secret {slot_id}").into(),
                    ));
                }
                return Err(Error::config("secret_key_conflict"));
            }
            if existing.raw_bytes == raw_bytes {
                return Ok(existing.surrogate.clone());
            }
            let new_total = self
                .total_raw_bytes()
                .saturating_sub(existing.raw_bytes.len())
                .checked_add(raw_bytes.len())
                .ok_or_else(|| Error::config("vault total byte overflow"))?;
            if new_total > MAX_VAULT_TOTAL_RAW_BYTES {
                return Err(Error::config("vault total secret capacity exceeded"));
            }
            let surrogate = existing.surrogate.clone();
            if let Some(entry) = self.entries.get_mut(slot_id) {
                entry.raw_bytes.fill(0);
                entry.raw_bytes = raw_bytes.to_vec();
            }
            self.seal(ctx)?;
            return Ok(surrogate);
        }
        self.check_add_capacity(raw_bytes.len())?;
        let kind = "sec";
        let surrogate = self.derive_surrogate(kind, slot_id)?;
        let label = validate_secret_label(slot_id)
            .ok()
            .map(|()| slot_id.to_owned());
        self.by_surrogate
            .insert(surrogate.clone(), slot_id.to_owned());
        self.entries.insert(
            slot_id.to_owned(),
            VaultEntry {
                slot_id: slot_id.to_owned(),
                kind: kind.to_owned(),
                origin,
                surrogate: surrogate.clone(),
                label,
                raw_bytes: raw_bytes.to_vec(),
            },
        );
        self.seal(ctx)?;
        Ok(surrogate)
    }

    /// Remove a named secret entry if `actor` has authority (`Client` may delete
    /// `Client` and `Agent` secrets; `Agent` may delete only `Agent` secrets).
    pub(crate) fn remove_secret_for_actor(
        &mut self,
        slot_id: &str,
        actor: microcrab_protocol::VariableRole,
        ctx: &VaultUnlockContext,
    ) -> Result<bool, Error> {
        use microcrab_protocol::VariableRole;
        let should_remove = self.entries.get(slot_id).is_some_and(|e| match actor {
            VariableRole::Client => matches!(e.origin, SecretOrigin::Client | SecretOrigin::Agent),
            VariableRole::Agent => e.origin == SecretOrigin::Agent,
            VariableRole::Runtime => false,
        });
        if !should_remove {
            return Ok(false);
        }
        self.ensure_mutable_for_write()?;
        if let Some(removed) = self.entries.remove(slot_id) {
            self.by_surrogate.remove(&removed.surrogate);
        }
        self.seal(ctx)?;
        Ok(true)
    }

    pub(crate) fn entry_origin(&self, slot_id: &str) -> Option<SecretOrigin> {
        self.entries.get(slot_id).map(|e| e.origin)
    }

    /// Atomically intern a batch of `SecretOrigin::Vault` secrets on a cloned store and seal once.
    /// When the durable box is locked or corrupt, interns into the RAM-only transient overlay so
    /// outbound `BeforeRound` masking still prevents leaks without disturbing `cached_box`/`status`.
    /// Returns `(slot_id, surrogate, inserted_new)` in input order.
    pub(crate) fn intern_vault_secrets_batch(
        &mut self,
        items: &[(&str, &[u8])],
        ctx: &VaultUnlockContext,
    ) -> Result<Vec<(String, String, bool)>, Error> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let transient = self.is_locked_or_corrupt();
        let mut staged = self.clone();
        let mut out = Vec::with_capacity(items.len());
        let mut any_inserted = false;
        for &(kind, raw_bytes) in items {
            if !valid_vault_kind(kind) {
                return Err(Error::config("invalid vault secret kind"));
            }
            if raw_bytes.is_empty() || raw_bytes.len() > MAX_SECRET_VARIABLE_BYTES {
                return Err(Error::config("secret value length must be 1..=8192 bytes"));
            }
            let existing = if transient {
                staged
                    .transient_entries
                    .values()
                    .find(|entry| entry.raw_bytes == raw_bytes)
            } else {
                staged
                    .entries
                    .values()
                    .find(|entry| entry.raw_bytes == raw_bytes)
            };
            if let Some(existing) = existing {
                out.push((existing.slot_id.clone(), existing.surrogate.clone(), false));
                continue;
            }
            staged.check_add_capacity(raw_bytes.len())?;
            let (slot_id, surrogate) = if transient {
                let salt = staged.ensure_transient_salt()?;
                let slot_id = Self::derive_vault_slot_id_with_salt(
                    &salt,
                    kind,
                    raw_bytes,
                    &staged.transient_entries,
                    Some(&staged.entries),
                )?;
                let surrogate = Self::derive_surrogate_with_salt(
                    &salt,
                    kind,
                    &slot_id,
                    &staged.transient_by_surrogate,
                    Some(&staged.by_surrogate),
                )?;
                (slot_id, surrogate)
            } else {
                let slot_id = staged.derive_vault_slot_id(kind, raw_bytes)?;
                let surrogate = staged.derive_surrogate(kind, &slot_id)?;
                (slot_id, surrogate)
            };
            let (target_by_surrogate, target_entries) = if transient {
                (
                    &mut staged.transient_by_surrogate,
                    &mut staged.transient_entries,
                )
            } else {
                (&mut staged.by_surrogate, &mut staged.entries)
            };
            target_by_surrogate.insert(surrogate.clone(), slot_id.clone());
            target_entries.insert(
                slot_id.clone(),
                VaultEntry {
                    slot_id: slot_id.clone(),
                    kind: kind.to_owned(),
                    origin: SecretOrigin::Vault,
                    surrogate: surrogate.clone(),
                    label: None,
                    raw_bytes: raw_bytes.to_vec(),
                },
            );
            any_inserted = true;
            out.push((slot_id, surrogate, true));
        }
        if any_inserted && !transient {
            staged.seal(ctx)?;
        }
        *self = staged;
        Ok(out)
    }

    /// Intern an auto-masked (`SecretOrigin::Vault`) secret, deduplicating identical bytes.
    /// When locked or corrupt, routes into the RAM-only transient overlay.
    /// Returns `(slot_id, surrogate, inserted_new)`.
    #[cfg(test)]
    pub(crate) fn intern_vault_secret(
        &mut self,
        kind: &str,
        raw_bytes: &[u8],
        ctx: &VaultUnlockContext,
    ) -> Result<(String, String, bool), Error> {
        let mut results = self.intern_vault_secrets_batch(&[(kind, raw_bytes)], ctx)?;
        Ok(results.pop().expect("single-item batch returns one item"))
    }

    /// Merge any RAM-only transient secrets captured while locked into the newly unlocked
    /// durable store, deduplicating identical raw bytes and sealing once if any entry was added.
    pub(crate) fn drain_transient_into_durable(
        &mut self,
        ctx: &VaultUnlockContext,
    ) -> Result<bool, Error> {
        if self.transient_entries.is_empty() {
            self.clear_transient();
            return Ok(false);
        }
        let drained = std::mem::take(&mut self.transient_entries);
        self.clear_transient();

        let mut merged_any = false;
        for (_, mut entry) in drained {
            if self
                .entries
                .values()
                .any(|existing| existing.raw_bytes == entry.raw_bytes)
            {
                continue;
            }
            if self.entries.len() >= MAX_VAULT_ENTRIES {
                break;
            }
            let Some(new_total) = self.total_raw_bytes().checked_add(entry.raw_bytes.len()) else {
                break;
            };
            if new_total > MAX_VAULT_TOTAL_RAW_BYTES {
                break;
            }
            let (slot_id, surrogate) = if self.entries.contains_key(&entry.slot_id)
                || self.by_surrogate.contains_key(&entry.surrogate)
            {
                let slot_id = self.derive_vault_slot_id(&entry.kind, &entry.raw_bytes)?;
                let surrogate = self.derive_surrogate(&entry.kind, &slot_id)?;
                (slot_id, surrogate)
            } else {
                (
                    std::mem::take(&mut entry.slot_id),
                    std::mem::take(&mut entry.surrogate),
                )
            };
            self.by_surrogate.insert(surrogate.clone(), slot_id.clone());
            self.entries.insert(
                slot_id.clone(),
                VaultEntry {
                    slot_id,
                    kind: std::mem::take(&mut entry.kind),
                    origin: entry.origin,
                    surrogate,
                    label: entry.label.take(),
                    raw_bytes: std::mem::take(&mut entry.raw_bytes),
                },
            );
            merged_any = true;
        }
        if merged_any {
            self.seal(ctx)?;
        }
        Ok(merged_any)
    }

    /// Re-seal `entries` into `cached_box` using `ctx` only when entries exist (otherwise clear box).
    fn seal(&mut self, ctx: &VaultUnlockContext) -> Result<(), Error> {
        if self.entries.is_empty() {
            self.cached_box = None;
            self.cached_kek_meta = None;
            self.status = VaultUnlockStatus::Unlocked;
            return Ok(());
        }
        let salt = self.ensure_salt()?;
        let payload = CipherPayloadRef {
            v: 1,
            salt,
            entries: self.entries.values().collect(),
        };
        let mut plaintext = ZeroizingBytes(serde_json::to_vec(&payload)?);
        let nonce_bytes: [u8; NONCE_LEN] = fill_random()?;
        let kek_kind = ctx.kek.kind_byte();
        let kek_fp = ctx.kek.fingerprint();
        let entry_count = u16::try_from(payload.entries.len())
            .map_err(|_| Error::config("vault entry count exceeds u16"))?;

        let mut header = [0u8; HEADER_LEN];
        header[..4].copy_from_slice(BOX_MAGIC);
        header[4] = kek_kind;
        header[5..5 + FINGERPRINT_LEN].copy_from_slice(&kek_fp);
        header[5 + FINGERPRINT_LEN..5 + FINGERPRINT_LEN + 2]
            .copy_from_slice(&entry_count.to_be_bytes());
        header[5 + FINGERPRINT_LEN + 2..HEADER_LEN].copy_from_slice(&nonce_bytes);

        let key = derive_box_key(&ctx.kek, &nonce_bytes, &ctx.owner_digest, &ctx.session_id)?;
        let aad = build_aad(&header, &ctx.owner_digest, &ctx.session_id)?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        key.seal_in_place_append_tag(nonce, Aad::from(&aad), &mut plaintext.0)
            .map_err(|_| Error::config("vault AEAD seal failed"))?;

        let mut wire = Vec::with_capacity(HEADER_LEN + plaintext.0.len());
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&plaintext.0);
        self.cached_box = Some(URL_SAFE_NO_PAD.encode(wire));
        self.cached_kek_meta = Some((kek_kind, kek_fp));
        self.status = VaultUnlockStatus::Unlocked;
        Ok(())
    }

    /// Attempt to open `cached_box` using `ctx` with O(1) header fingerprint fast-fail.
    ///
    /// On `AwaitingCallerKey` or `CallerKeyMismatch`, `cached_box` is preserved intact so a later
    /// `provide_caller_vault_key` call can unlock it in-place.
    pub(crate) fn unlock(&mut self, ctx: &VaultUnlockContext) -> VaultUnlockStatus {
        let Some(b64) = self.cached_box.clone() else {
            self.reset_durable_state();
            self.status = VaultUnlockStatus::Unlocked;
            return self.status;
        };
        if b64.len() > MAX_VAULT_BOX_B64_BYTES {
            return self.fail_integrity();
        }
        let Ok(raw) = URL_SAFE_NO_PAD.decode(b64.as_bytes()) else {
            return self.fail_integrity();
        };
        let Ok(parsed) = split_cipher_bytes(&raw) else {
            return self.fail_integrity();
        };

        // O(1) KEK-kind and 8-byte HMAC fingerprint check BEFORE any HKDF or AEAD work.
        let (ctx_kind, ctx_fp) = ctx.kek.meta();
        if parsed.kek_kind == KEK_KIND_CALLER && ctx_kind != KEK_KIND_CALLER {
            self.reset_durable_state();
            self.status = VaultUnlockStatus::AwaitingCallerKey;
            return self.status;
        }
        if parsed.kek_kind != ctx_kind || parsed.kek_fingerprint != ctx_fp {
            self.reset_durable_state();
            self.status = if parsed.kek_kind == KEK_KIND_CALLER {
                VaultUnlockStatus::CallerKeyMismatch
            } else {
                // ProcessIncarnation expired after restart: drop stale unrecoverable box.
                self.cached_box = None;
                self.had_expired_process_box = true;
                VaultUnlockStatus::ExpiredProcessIncarnation
            };
            return self.status;
        }

        let Ok(payload) = decrypt_payload(&parsed, ctx) else {
            return self.fail_integrity();
        };

        let mut next_entries = BTreeMap::new();
        let mut next_by_surrogate = BTreeMap::new();
        let mut total_bytes = 0usize;
        for entry in payload.entries {
            if !valid_vault_entry(&entry) {
                return self.fail_integrity();
            }
            total_bytes = total_bytes.saturating_add(entry.raw_bytes.len());
            if total_bytes > MAX_VAULT_TOTAL_RAW_BYTES
                || next_entries.contains_key(&entry.slot_id)
                || next_by_surrogate.contains_key(&entry.surrogate)
            {
                return self.fail_integrity();
            }
            next_by_surrogate.insert(entry.surrogate.clone(), entry.slot_id.clone());
            next_entries.insert(entry.slot_id.clone(), entry);
        }

        self.salt = payload.salt;
        self.salt_initialized = true;
        self.entries = next_entries;
        self.by_surrogate = next_by_surrogate;
        self.cached_kek_meta = Some((ctx_kind, ctx_fp));
        self.status = VaultUnlockStatus::Unlocked;
        self.status
    }

    /// Re-key an already-unlocked store onto a new `VaultUnlockContext` if KEK changed.
    /// Idempotent no-op when `(kek_kind, kek_fingerprint)` already matches `cached_kek_meta`.
    pub(crate) fn rekey_if_unlocked(&mut self, ctx: &VaultUnlockContext) -> Result<(), Error> {
        if self.status != VaultUnlockStatus::Unlocked {
            return Ok(());
        }
        if self.entries.is_empty() {
            self.cached_box = None;
            self.cached_kek_meta = None;
            return Ok(());
        }
        if self.cached_kek_meta == Some(ctx.kek.meta()) && self.cached_box.is_some() {
            return Ok(());
        }
        self.seal(ctx)
    }

    /// Merge a client-sealed `MCV1` delta envelope (encrypted under `CallerComposite` and
    /// bound to `(owner_digest, session_id)`) into the session's durable store without
    /// exposing plaintext on the wire or in request logs.
    pub(crate) fn merge_caller_sealed_delta(
        &mut self,
        delta_b64: &str,
        ctx: &VaultUnlockContext,
    ) -> Result<Vec<PublicVaultSurrogate>, Error> {
        if !matches!(ctx.kek, VaultKekSource::CallerComposite(_)) {
            return Err(Error::config(
                "caller-sealed vault delta requires an installed caller composite key",
            ));
        }
        self.ensure_mutable_for_write()?;
        if delta_b64.is_empty() || delta_b64.len() > MAX_VAULT_BOX_B64_BYTES {
            return Err(Error::config("vault delta size is out of bounds"));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(delta_b64.as_bytes())
            .map_err(|_| Error::config("vault delta is not valid base64url"))?;
        let parsed = split_cipher_bytes(&raw)
            .map_err(|()| Error::config("vault delta header is invalid"))?;
        let (ctx_kind, ctx_fp) = ctx.kek.meta();
        if parsed.kek_kind != KEK_KIND_CALLER || parsed.kek_kind != ctx_kind {
            return Err(Error::config(
                "vault delta must be sealed with CallerComposite",
            ));
        }
        if parsed.kek_fingerprint != ctx_fp {
            return Err(Error::tool(
                "vault delta caller key fingerprint does not match active session key",
            ));
        }
        let payload = decrypt_payload(&parsed, ctx)?;

        let mut staged = self.clone();
        let mut mutated = false;
        for mut entry in payload.entries {
            if !valid_vault_entry(&entry) {
                return Err(Error::config("vault delta contains an invalid entry"));
            }
            if let Some(label) = entry.label.as_deref() {
                validate_secret_label(label)?;
            }
            if let Some(existing) = staged.entries.get_mut(&entry.slot_id) {
                if existing.surrogate == entry.surrogate && existing.raw_bytes == entry.raw_bytes {
                    if entry.label.is_some() && existing.label != entry.label {
                        existing.label = entry.label.take();
                        mutated = true;
                    }
                    continue;
                }
                return Err(Error::config(
                    "vault delta slot_id conflicts with existing session secret",
                ));
            }
            if staged.by_surrogate.contains_key(&entry.surrogate) {
                return Err(Error::config(
                    "vault delta surrogate conflicts with existing session secret",
                ));
            }
            staged.check_add_capacity(entry.raw_bytes.len())?;
            entry.origin = SecretOrigin::Client;
            staged
                .by_surrogate
                .insert(entry.surrogate.clone(), entry.slot_id.clone());
            staged.entries.insert(entry.slot_id.clone(), entry);
            mutated = true;
        }
        if mutated {
            staged.seal(ctx)?;
            *self = staged;
        }
        Ok(self.public_surrogates())
    }

    pub(crate) fn all_secret_pairs(&self) -> Arc<Vec<(String, String)>> {
        Arc::new(
            self.entries
                .values()
                .filter_map(|entry| {
                    std::str::from_utf8(&entry.raw_bytes)
                        .ok()
                        .map(|val| (entry.slot_id.clone(), val.to_owned()))
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(kek: VaultKekSource, owner: &[u8], session_id: &str) -> VaultUnlockContext {
        VaultUnlockContext {
            kek,
            owner_digest: owner.to_vec(),
            session_id: session_id.to_owned(),
        }
    }

    #[test]
    fn round_trip_dedup_determinism_and_dirty_cache() {
        let context = ctx(
            VaultKekSource::ProcessIncarnation([7u8; 32]),
            b"owner-a",
            "sess-1",
        );
        let mut store = VaultSecretStore::default();
        let (slot1, sur1, new1) = store
            .intern_vault_secret("key", b"sk-proj-TestCanary1234567890", &context)
            .unwrap();
        assert!(new1);
        assert!(microcrab_protocol::parse_vault_surrogate(&sur1).is_some());
        let box1 = store.sealed_box().unwrap().to_owned();

        // Duplicate plaintext returns same slot & surrogate and leaves cached_box untouched.
        let (slot2, sur2, new2) = store
            .intern_vault_secret("key", b"sk-proj-TestCanary1234567890", &context)
            .unwrap();
        assert!(!new2);
        assert_eq!(slot1, slot2);
        assert_eq!(sur1, sur2);
        assert_eq!(store.sealed_box().unwrap(), box1);

        // Plaintext never appears in Debug or base64 sealed_box.
        assert!(!format!("{store:?}").contains("sk-proj-"));
        assert!(!box1.contains("sk-proj-"));

        // Simulated hibernation wakeup with same context restores exact entries & surrogate.
        let mut woken = VaultSecretStore::from_sealed_box(Some(box1));
        assert_eq!(woken.unlock(&context), VaultUnlockStatus::Unlocked);
        assert_eq!(
            woken.lookup_utf8(&slot1),
            Some("sk-proj-TestCanary1234567890")
        );
        assert_eq!(woken.lookup_surrogate(&sur1).unwrap().slot_id, slot1);
    }

    #[test]
    fn fast_fail_statuses_and_in_place_caller_unlock() {
        let caller_key = [0x42u8; 32];
        let wrong_key = [0x99u8; 32];
        let proc_ctx = ctx(
            VaultKekSource::ProcessIncarnation([0x11u8; 32]),
            b"o1",
            "s1",
        );
        let caller_ctx = ctx(VaultKekSource::CallerComposite(caller_key), b"o1", "s1");

        // 1. ProcessIncarnation restart expiry.
        let mut pstore = VaultSecretStore::default();
        pstore
            .upsert_named_secret(
                "API_KEY",
                b"super-secret-value",
                SecretOrigin::Client,
                &proc_ctx,
            )
            .unwrap();
        let pbox = pstore.sealed_box().unwrap().to_owned();
        let mut restarted = VaultSecretStore::from_sealed_box(Some(pbox));
        let other_proc = ctx(
            VaultKekSource::ProcessIncarnation([0x22u8; 32]),
            b"o1",
            "s1",
        );
        assert_eq!(
            restarted.unlock(&other_proc),
            VaultUnlockStatus::ExpiredProcessIncarnation
        );
        assert!(restarted.sealed_box().is_none());

        // 2. CallerComposite survives restart, awaits key under ProcessIncarnation, rejects wrong key.
        let mut cstore = VaultSecretStore::default();
        let sur = cstore
            .upsert_named_secret(
                "GH_TOKEN",
                b"ghp_secret_value_1234567890",
                SecretOrigin::Client,
                &caller_ctx,
            )
            .unwrap();
        let cbox = cstore.sealed_box().unwrap().to_owned();

        let mut woken = VaultSecretStore::from_sealed_box(Some(cbox.clone()));
        assert_eq!(
            woken.unlock(&other_proc),
            VaultUnlockStatus::AwaitingCallerKey
        );
        assert!(woken.sealed_box().is_some()); // Retained!

        let wrong_ctx = ctx(VaultKekSource::CallerComposite(wrong_key), b"o1", "s1");
        assert_eq!(
            woken.unlock(&wrong_ctx),
            VaultUnlockStatus::CallerKeyMismatch
        );
        assert!(woken.sealed_box().is_some()); // Still retained!

        // Correct key unlocks in-place even after restart.
        assert_eq!(woken.unlock(&caller_ctx), VaultUnlockStatus::Unlocked);
        assert_eq!(
            woken.lookup_utf8("GH_TOKEN"),
            Some("ghp_secret_value_1234567890")
        );
        assert_eq!(woken.lookup_surrogate(&sur).unwrap().slot_id, "GH_TOKEN");

        // 3. Cross-session / fork or cross-owner AAD failure.
        let mut forked = VaultSecretStore::from_sealed_box(Some(cbox.clone()));
        let fork_ctx = ctx(
            VaultKekSource::CallerComposite(caller_key),
            b"o1",
            "s2-fork",
        );
        assert_eq!(
            forked.unlock(&fork_ctx),
            VaultUnlockStatus::ScopeOrIntegrityMismatch
        );

        let mut other_owner = VaultSecretStore::from_sealed_box(Some(cbox));
        let owner_ctx = ctx(VaultKekSource::CallerComposite(caller_key), b"o2", "s1");
        assert_eq!(
            other_owner.unlock(&owner_ctx),
            VaultUnlockStatus::ScopeOrIntegrityMismatch
        );
    }

    #[test]
    fn rekey_upgrades_process_box_to_caller_composite_and_debug_redacts() {
        let pk = VaultKekSource::ProcessIncarnation([1u8; 32]);
        let ck = VaultKekSource::CallerComposite([2u8; 32]);
        assert!(!format!("{pk:?}").contains("1"));
        assert!(!format!("{ck:?}").contains("2"));

        let mut store = VaultSecretStore::default();
        store
            .intern_vault_secret("key", b"sk-ant-api03-ABCDEF1234567890", &ctx(pk, b"o", "s"))
            .unwrap();
        let before = store.sealed_box().unwrap().to_owned();
        store
            .rekey_if_unlocked(&ctx(ck.clone(), b"o", "s"))
            .unwrap();
        let after = store.sealed_box().unwrap().to_owned();
        assert_ne!(before, after);
        // Rekeying again with same key is a no-op.
        store
            .rekey_if_unlocked(&ctx(ck.clone(), b"o", "s"))
            .unwrap();
        assert_eq!(store.sealed_box().unwrap(), after);
        // New store unlocks with CallerComposite.
        let mut woken = VaultSecretStore::from_sealed_box(Some(after));
        assert_eq!(
            woken.unlock(&ctx(ck, b"o", "s")),
            VaultUnlockStatus::Unlocked
        );
    }

    #[test]
    fn locked_store_interns_transient_overlay_and_unlock_dedups_and_merges() {
        let caller_key = [0x55u8; 32];
        let caller_ctx = ctx(VaultKekSource::CallerComposite(caller_key), b"o", "s");
        let proc_ctx = ctx(VaultKekSource::ProcessIncarnation([0xeeu8; 32]), b"o", "s");

        let mut store = VaultSecretStore::default();
        let (orig_slot, orig_sur, _) = store
            .intern_vault_secret("key", b"sk-proj-ExistingCanary123456", &caller_ctx)
            .unwrap();
        let saved_box = store.sealed_box().unwrap().to_owned();

        let mut locked = VaultSecretStore::from_sealed_box(Some(saved_box.clone()));
        assert_eq!(
            locked.unlock(&proc_ctx),
            VaultUnlockStatus::AwaitingCallerKey
        );

        // Interning while locked populates transient overlay without mutating box or status.
        let (_t1, _ts1, inserted1) = locked
            .intern_vault_secret("key", b"sk-proj-ExistingCanary123456", &proc_ctx)
            .unwrap();
        let (_t2, _ts2, inserted2) = locked
            .intern_vault_secret("tok", b"ghp_NewWhileLocked1234567890", &proc_ctx)
            .unwrap();
        assert!(inserted1);
        assert!(inserted2);
        assert!(locked.is_empty());
        assert!(locked.has_projection_entries());
        assert_eq!(locked.sealed_box(), Some(saved_box.as_str()));
        assert_eq!(locked.status(), VaultUnlockStatus::AwaitingCallerKey);

        // Unlocking deduplicates the existing secret and merges the newly seen one.
        assert_eq!(locked.unlock(&caller_ctx), VaultUnlockStatus::Unlocked);
        assert!(locked.drain_transient_into_durable(&caller_ctx).unwrap());
        assert_eq!(locked.entries().count(), 2);
        assert_eq!(locked.transient_entries().count(), 0);
        assert_eq!(
            locked.lookup_utf8(&orig_slot),
            Some("sk-proj-ExistingCanary123456")
        );
        assert_eq!(
            locked.lookup_surrogate(&orig_sur).unwrap().slot_id,
            orig_slot
        );
        assert!(
            locked
                .entries()
                .any(|e| e.raw_bytes == b"ghp_NewWhileLocked1234567890")
        );
    }

    #[test]
    fn expired_process_incarnation_resets_salt_and_preserves_missing_secret_status() {
        let p1 = ctx(VaultKekSource::ProcessIncarnation([0x11u8; 32]), b"o", "s");
        let p2 = ctx(VaultKekSource::ProcessIncarnation([0x22u8; 32]), b"o", "s");

        let mut store = VaultSecretStore::default();
        let (_, old_sur, _) = store
            .intern_vault_secret("tok", b"ghp_ProcExpiryCanary1234567890", &p1)
            .unwrap();

        // Simulate in-memory restore without JSON round-trip.
        let mut cloned = store.clone();
        assert_eq!(
            cloned.unlock(&p2),
            VaultUnlockStatus::ExpiredProcessIncarnation
        );
        assert!(!cloned.salt_initialized);
        assert_eq!(
            cloned.effective_missing_secret_status(),
            VaultUnlockStatus::ExpiredProcessIncarnation
        );

        // Re-interning after restart uses a fresh salt and keeps expiry status for old surrogates.
        let (_, new_sur, _) = cloned
            .intern_vault_secret("tok", b"ghp_ProcExpiryCanary1234567890", &p2)
            .unwrap();
        assert_ne!(new_sur, old_sur);
        assert_eq!(cloned.status(), VaultUnlockStatus::Unlocked);
        assert_eq!(
            cloned.effective_missing_secret_status(),
            VaultUnlockStatus::ExpiredProcessIncarnation
        );
    }

    #[test]
    fn caller_sealed_delta_merges_validates_scope_and_projects_labels() {
        let key = [0x61u8; 32];
        let owner = b"owner-digest-32-bytes-0123456789";
        let context = ctx(VaultKekSource::CallerComposite(key), owner, "sess-delta");

        // Build a valid caller-sealed delta box holding one labeled Client entry.
        let mut client_tmp = VaultSecretStore::default();
        let slot_id = "mc_sec_0123456789abcdef";
        let surrogate = "mc_vault_sec_deadbeef";
        client_tmp.salt = [0x12u8; SALT_LEN];
        client_tmp.salt_initialized = true;
        client_tmp
            .by_surrogate
            .insert(surrogate.into(), slot_id.into());
        client_tmp.entries.insert(
            slot_id.into(),
            VaultEntry {
                slot_id: slot_id.into(),
                kind: "sec".into(),
                origin: SecretOrigin::Client,
                surrogate: surrogate.into(),
                label: Some("GEMINI_KEY".into()),
                raw_bytes: b"sk-test-client-delta-secret".to_vec(),
            },
        );
        client_tmp.seal(&context).unwrap();
        let delta_b64 = client_tmp.sealed_box().unwrap().to_owned();

        // Merge into an empty store.
        let mut target = VaultSecretStore::default();
        let surrogates = target
            .merge_caller_sealed_delta(&delta_b64, &context)
            .unwrap();
        assert_eq!(surrogates.len(), 1);
        assert_eq!(
            surrogates[0],
            PublicVaultSurrogate {
                surrogate: surrogate.into(),
                kind: "sec".into(),
                raw_bytes: b"sk-test-client-delta-secret".len(),
                label: Some("GEMINI_KEY".into()),
            }
        );
        assert_eq!(
            target.lookup_utf8(slot_id),
            Some("sk-test-client-delta-secret")
        );

        // Re-merging identical delta is idempotent.
        assert_eq!(
            target
                .merge_caller_sealed_delta(&delta_b64, &context)
                .unwrap()
                .len(),
            1
        );

        // Wrong session AAD fails closed.
        let wrong_sess = ctx(VaultKekSource::CallerComposite(key), owner, "other-sess");
        assert!(
            target
                .merge_caller_sealed_delta(&delta_b64, &wrong_sess)
                .is_err()
        );

        // ProcessIncarnation cannot accept caller-sealed deltas.
        let proc_ctx = ctx(
            VaultKekSource::ProcessIncarnation([0xaa; 32]),
            owner,
            "sess-delta",
        );
        assert!(
            target
                .merge_caller_sealed_delta(&delta_b64, &proc_ctx)
                .is_err()
        );

        // Label validation rejects brackets and control characters.
        assert!(validate_secret_label("API_KEY-1").is_ok());
        assert!(validate_secret_label("bad[label]").is_err());
        assert!(validate_secret_label("bad(label)").is_err());
        assert!(validate_secret_label(" padded").is_err());
    }

    #[test]
    fn agent_secret_origin_survives_mcv1_roundtrip_and_keeps_surrogate_on_update() {
        use microcrab_protocol::VariableRole;

        let context = ctx(
            VaultKekSource::CallerComposite([0x42; 32]),
            b"owner-a",
            "sess-1",
        );
        let mut store = VaultSecretStore::default();
        let surr_1 = store
            .upsert_named_secret("STREAM_KEY", b"part1", SecretOrigin::Agent, &context)
            .unwrap();
        let surr_2 = store
            .upsert_named_secret("STREAM_KEY", b"part1_part2", SecretOrigin::Agent, &context)
            .unwrap();
        assert_eq!(surr_1, surr_2);
        assert_eq!(store.entry_origin("STREAM_KEY"), Some(SecretOrigin::Agent));
        let sealed = store.sealed_box().unwrap().to_owned();

        let mut restored = VaultSecretStore::from_sealed_box(Some(sealed.clone()));
        assert_eq!(restored.unlock(&context), VaultUnlockStatus::Unlocked);
        assert_eq!(restored.sealed_box(), Some(sealed.as_str()));
        assert_eq!(
            restored.entry_origin("STREAM_KEY"),
            Some(SecretOrigin::Agent)
        );
        assert_eq!(restored.lookup_utf8("STREAM_KEY"), Some("part1_part2"));

        // Agent cannot overwrite Client secret; Client can delete Agent secret.
        store
            .upsert_named_secret("CLIENT_TOK", b"client-val", SecretOrigin::Client, &context)
            .unwrap();
        assert!(
            store
                .upsert_named_secret("CLIENT_TOK", b"hijack", SecretOrigin::Agent, &context)
                .is_err()
        );
        assert!(
            !store
                .remove_secret_for_actor("CLIENT_TOK", VariableRole::Agent, &context)
                .unwrap()
        );
        assert!(
            store
                .remove_secret_for_actor("STREAM_KEY", VariableRole::Client, &context)
                .unwrap()
        );
    }
}
