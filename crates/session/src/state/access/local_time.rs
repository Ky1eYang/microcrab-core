//! Platform-native local time formatting derived from a single SystemTime capture.
use crate::Error;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

/// Howard Hinnant's civil-from-epoch algorithm (days since 1970-01-01).
#[cfg(unix)]
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub(super) fn format_rfc3339_local(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    offset_secs: i64,
) -> Option<String> {
    if !(0..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
        || offset_secs.abs() >= 86_400
        || offset_secs % 60 != 0
    {
        return None;
    }
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs_minutes = offset_secs.abs() / 60;
    let offset_hours = abs_minutes / 60;
    let offset_minutes = abs_minutes % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{sign}{offset_hours:02}:{offset_minutes:02}"
    ))
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn format_local_time_platform(unix_secs: u64) -> Option<String> {
    let raw_time = libc::time_t::try_from(unix_secs).ok()?;
    let mut tm: libc::tm = unsafe {
        // SAFETY: `libc::tm` is a plain C struct where zero-initialization is valid
        // before passing a mutable pointer to `localtime_r`.
        std::mem::zeroed()
    };
    let result = unsafe {
        // SAFETY: Both `raw_time` and `tm` are stack-allocated and valid for the
        // duration of `localtime_r`, which writes into `tm` without global state.
        libc::localtime_r(&raw_time, &mut tm)
    };
    if result.is_null() {
        return None;
    }
    let year = tm.tm_year.checked_add(1900)?;
    let month = u32::try_from(tm.tm_mon.checked_add(1)?).ok()?;
    let day = u32::try_from(tm.tm_mday).ok()?;
    let hour = u32::try_from(tm.tm_hour).ok()?;
    let minute = u32::try_from(tm.tm_min).ok()?;
    let second = u32::try_from(tm.tm_sec).ok()?;
    let civil_second = i64::from(second.min(59));
    let local_civil_secs = days_from_civil(i64::from(year), month, day)
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + civil_second)?;
    let offset_secs = local_civil_secs.checked_sub(i64::try_from(unix_secs).ok()?)?;
    format_rfc3339_local(year, month, day, hour, minute, second, offset_secs)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn format_local_time_platform(unix_secs: u64) -> Option<String> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };

    const WINDOWS_UNIX_EPOCH_DELTA_SECS: u64 = 11_644_473_600;
    const TICKS_PER_SECOND: u64 = 10_000_000;

    let utc_ticks = unix_secs
        .checked_add(WINDOWS_UNIX_EPOCH_DELTA_SECS)?
        .checked_mul(TICKS_PER_SECOND)?;
    let utc_ft = FILETIME {
        dwLowDateTime: utc_ticks as u32,
        dwHighDateTime: (utc_ticks >> 32) as u32,
    };
    let mut utc_st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    let mut local_st = utc_st;
    let mut local_ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let ok = unsafe {
        // SAFETY: All `FILETIME` and `SYSTEMTIME` pointers refer to valid stack
        // structs for the synchronous kernel32 conversions; `null()` selects the
        // current system timezone without mutating global state.
        FileTimeToSystemTime(&utc_ft, &mut utc_st) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc_st, &mut local_st) != 0
            && SystemTimeToFileTime(&local_st, &mut local_ft) != 0
    };
    if !ok {
        return None;
    }
    let local_ticks =
        (u64::from(local_ft.dwHighDateTime) << 32) | u64::from(local_ft.dwLowDateTime);
    let delta_ticks = i128::from(local_ticks).checked_sub(i128::from(utc_ticks))?;
    let ticks_per_sec = i128::from(TICKS_PER_SECOND);
    if delta_ticks % ticks_per_sec != 0 {
        return None;
    }
    let offset_secs = i64::try_from(delta_ticks / ticks_per_sec).ok()?;
    format_rfc3339_local(
        i32::from(local_st.wYear),
        u32::from(local_st.wMonth),
        u32::from(local_st.wDay),
        u32::from(local_st.wHour),
        u32::from(local_st.wMinute),
        u32::from(local_st.wSecond),
        offset_secs,
    )
}

#[cfg(not(any(unix, windows)))]
fn format_local_time_platform(_unix_secs: u64) -> Option<String> {
    None
}

pub(super) fn build_time_value(
    now: SystemTime,
    convert: impl FnOnce(u64) -> Option<String>,
) -> Result<Value, Error> {
    let duration = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::config("system clock precedes Unix epoch"))?;
    let unix_millis = u64::try_from(duration.as_millis())
        .map_err(|_| crate::budget::reject(crate::LimitKind::Arithmetic, "system time overflow"))?;
    let unix_secs = duration.as_secs();
    Ok(match convert(unix_secs) {
        Some(local_time) => json!({
            "unix_millis": unix_millis,
            "local_time": local_time,
        }),
        None => json!({
            "unix_millis": unix_millis,
        }),
    })
}

pub(super) fn time_value_now() -> Result<Value, Error> {
    build_time_value(SystemTime::now(), format_local_time_platform)
}
