use jiff::civil::Date;
use jiff::Timestamp;

pub fn now_rfc3339() -> String {
    Timestamp::now().to_string()
}

pub fn today_utc() -> String {
    Timestamp::now()
        .in_tz("UTC")
        .map(|zoned| zoned.date().to_string())
        .unwrap_or_else(|_| Timestamp::now().strftime("%Y-%m-%d").to_string())
}

pub fn is_expired(expires_at: &str) -> bool {
    expires_at
        .parse::<Timestamp>()
        .map(|ts| ts <= Timestamp::now())
        .unwrap_or(true)
}

pub fn normalize_timestamp(value: &str) -> String {
    if let Ok(ts) = value.parse::<Timestamp>() {
        return ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    }
    if let Ok(date) = value.parse::<Date>() {
        return format!("{date}T00:00:00Z");
    }
    value.to_string()
}
