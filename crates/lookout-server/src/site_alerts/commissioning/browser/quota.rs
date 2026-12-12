//! A transport quota can arrive before the AS accepts a grant operation.
use lo_gnap_client::HttpResponse;
use std::time::{Instant, SystemTime};

const DEFAULT_DELAY: u64 = 5;

pub(super) enum Quota {
    Retry(u64),
    End,
    Denied,
}

pub(super) fn transport_only(response: &HttpResponse) -> bool {
    if response.body.is_empty() {
        return true;
    }
    let declared_json = response.headers.iter().any(|(name, bytes)| {
        name.eq_ignore_ascii_case("content-type")
            && std::str::from_utf8(bytes).is_ok_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
            })
    });
    let first = response
        .body
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace());
    !declared_json && !matches!(first, Some(b'{' | b'['))
}

pub(super) struct Cooldown {
    started: Instant,
    seconds: u64,
}

impl Cooldown {
    pub(super) fn from_response(response: &HttpResponse, wait: u64) -> Self {
        let now = SystemTime::now();
        let retry = response
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .filter_map(|(_, bytes)| retry_after(bytes, now))
            .max()
            .unwrap_or(DEFAULT_DELAY);
        Self {
            started: Instant::now(),
            seconds: retry.max(wait).max(1),
        }
    }

    pub(super) fn remaining(&self) -> u64 {
        self.seconds
            .saturating_sub(self.started.elapsed().as_secs())
    }
}

fn retry_after(value: &[u8], now: SystemTime) -> Option<u64> {
    let value = std::str::from_utf8(value).ok()?.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        // An oversized, valid decimal still requests a long wait.
        return Some(value.parse::<u64>().unwrap_or(u64::MAX));
    }
    let time = httpdate::parse_http_date(value).ok()?;
    let duration = time.duration_since(now).unwrap_or_default();
    Some(
        duration
            .as_secs()
            .saturating_add(u64::from(duration.subsec_nanos() > 0)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn decimal_or_http_date_is_a_lower_bound() {
        let now = UNIX_EPOCH + Duration::from_millis(1500);
        let date = httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(8));
        assert_eq!(retry_after(date.as_bytes(), now), Some(7));
        assert_eq!(retry_after(b"17", now), Some(17));
        assert_eq!(retry_after(b"", now), None);
        assert_eq!(retry_after(b"+3", now), None);
        assert_eq!(retry_after(b"18446744073709551616", now), Some(u64::MAX));
    }
}
