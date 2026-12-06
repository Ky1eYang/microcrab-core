//! Entropy (`__getrandom_v03_custom`) and wall-clock time backed by `session@0.6.0#eval-rhai`.
use std::{cell::RefCell, time::Duration};
use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;
use crate::microcrab::session::session::eval_rhai;

thread_local! {
    static ENTROPY_POOL: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn refill_entropy_pool(pool: &mut Vec<u8>) -> Result<(), getrandom::Error> {
    let json = eval_rhai("session::random_bytes(32)", None)
        .map_err(|_| getrandom::Error::UNEXPECTED)?;
    let hex: String = serde_json::from_str(&json)
        .map_err(|_| getrandom::Error::UNEXPECTED)?;
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(getrandom::Error::UNEXPECTED);
    }
    pool.reserve(32);
    for pair in bytes.chunks_exact(2) {
        let hi = decode_hex_nibble(pair[0]).ok_or(getrandom::Error::UNEXPECTED)?;
        let lo = decode_hex_nibble(pair[1]).ok_or(getrandom::Error::UNEXPECTED)?;
        pool.push((hi << 4) | lo);
    }
    Ok(())
}

/// Custom `getrandom` v0.3/v0.4 hook invoked synchronously by `rustls` and `ws_client`.
#[unsafe(no_mangle)]
pub unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    if len == 0 {
        return Ok(());
    }
    if dest.is_null() {
        return Err(getrandom::Error::UNEXPECTED);
    }
    let out = unsafe { std::slice::from_raw_parts_mut(dest, len) };
    ENTROPY_POOL.with(|cell| {
        let mut pool = cell.borrow_mut();
        let mut offset = 0usize;
        while offset < out.len() {
            if pool.is_empty() {
                refill_entropy_pool(&mut pool)?;
            }
            let take = (out.len() - offset).min(pool.len());
            let drain_start = pool.len() - take;
            out[offset..offset + take].copy_from_slice(&pool[drain_start..]);
            pool.truncate(drain_start);
            offset += take;
        }
        Ok(())
    })
}

pub fn random_bytes(buf: &mut [u8]) -> Result<(), ()> {
    getrandom::fill(buf).map_err(|_| ())
}

pub fn now_unix_ms() -> Result<u64, ()> {
    let json = eval_rhai("session::now_unix_ms()", None).map_err(|_| ())?;
    let ms: i64 = serde_json::from_str(&json).map_err(|_| ())?;
    u64::try_from(ms).map_err(|_| ())
}

#[derive(Debug)]
pub struct SessionTimeProvider;

impl TimeProvider for SessionTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        now_unix_ms()
            .ok()
            .map(|ms| UnixTime::since_unix_epoch(Duration::from_millis(ms)))
    }
}
