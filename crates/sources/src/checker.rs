use openlens_core::{Confidence, Evidence, Profile};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

/// Outcome of an email existence check against a signup or recovery endpoint.
pub enum Check {
    Exists,
    Missing,
    RateLimited,
}

/// Percent-encode for query strings. Emails are safe apart from reserved
/// characters, so this only escapes what a query param cannot hold.
pub fn qencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn random_string(len: usize) -> String {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
        .unwrap_or(0);
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            CHARS[((state >> 33) as usize) % CHARS.len()] as char
        })
        .collect()
}

/// Profiles from existence checks carry the email as the handle and the check
/// method as evidence. There is no real profile data behind these hits.
pub fn profile_for(
    id: &str,
    label: &str,
    email: &str,
    method: &str,
    endpoint: &str,
    snippet: &str,
    extra: Value,
) -> Profile {
    Profile {
        platform: id.to_owned(),
        handle: email.to_owned(),
        url: format!("https://{}", label_domain(label)),
        display_name: None,
        avatar_url: None,
        avatar_hash: None,
        bio: Some(format!("Account exists ({method})")),
        location: None,
        website: None,
        email: Some(email.to_owned()),
        followers: None,
        following: None,
        joined_at: None,
        last_active: None,
        extra,
        evidence: vec![Evidence {
            source: id.to_owned(),
            url: endpoint.to_owned(),
            snippet: Some(snippet.to_owned()),
            observed_at: chrono::Utc::now(),
        }],
        confidence: Confidence::Medium,
    }
}

fn label_domain(label: &str) -> &str {
    match label {
        "X / Twitter" => "x.com",
        "Spotify" => "spotify.com",
        "Pinterest" => "pinterest.com",
        "LastPass" => "lastpass.com",
        "Discord" => "discord.com",
        "Strava" => "strava.com",
        "Adobe" => "adobe.com",
        "Office 365" => "office.com",
        other => other,
    }
}
