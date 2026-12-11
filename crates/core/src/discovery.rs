//! Lead extraction and result aggregation for investigation workflows.
//!
//! A "lead" is an identifier discovered on a profile: a handle, an email, or
//! a phone number that is worth searching next. This mirrors the pivot step of
//! fingerprint.to-style Deep Search: profile links, @mentions, contact fields
//! and former usernames all become fresh queries, with a record of where they
//! came from.

use crate::model::{Profile, Query, QueryKind};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// A discovered identifier and the reason we decided to follow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lead {
    pub kind: QueryKind,
    pub value: String,
    /// Human-readable source of the lead, e.g. "GitHub profile link".
    pub via: String,
}

/// One or more platforms can be recognized from a profile URL. The table is
/// used to label leads and to reject generic paths that are not handles.
const PLATFORM_DOMAINS: &[(&str, &str)] = &[
    ("instagram.com", "Instagram"),
    ("tiktok.com", "TikTok"),
    ("twitter.com", "X / Twitter"),
    ("x.com", "X / Twitter"),
    ("github.com", "GitHub"),
    ("gitlab.com", "GitLab"),
    ("bitbucket.org", "Bitbucket"),
    ("reddit.com", "Reddit"),
    ("twitch.tv", "Twitch"),
    ("youtube.com", "YouTube"),
    ("youtu.be", "YouTube"),
    ("telegram.me", "Telegram"),
    ("t.me", "Telegram"),
    ("steamcommunity.com", "Steam"),
    ("venmo.com", "Venmo"),
    ("cash.app", "Cash App"),
    ("paypal.me", "PayPal"),
    ("linktr.ee", "Linktree"),
    ("carrd.co", "Carrd"),
    ("facebook.com", "Facebook"),
    ("linkedin.com", "LinkedIn"),
    ("pinterest.com", "Pinterest"),
    ("soundcloud.com", "SoundCloud"),
    ("spotify.com", "Spotify"),
    ("mastodon.", "Mastodon"),
    ("bsky.app", "Bluesky"),
    ("discord.gg", "Discord"),
    ("snapchat.com", "Snapchat"),
    ("medium.com", "Medium"),
    ("substack.com", "Substack"),
    ("vimeo.com", "Vimeo"),
    ("behance.net", "Behance"),
    ("dribbble.com", "Dribbble"),
    ("deviantart.com", "DeviantArt"),
    ("etsy.com", "Etsy"),
    ("ebay.com", "eBay"),
    ("amazon.com", "Amazon"),
    ("foursquare.com", "Foursquare"),
    ("yelp.com", "Yelp"),
    ("tripadvisor.com", "Tripadvisor"),
    ("strava.com", "Strava"),
    ("last.fm", "Last.fm"),
    ("goodreads.com", "Goodreads"),
    ("codewars.com", "Codewars"),
    ("leetcode.com", "LeetCode"),
    ("hackerrank.com", "HackerRank"),
    ("keybase.io", "Keybase"),
    ("stackoverflow.com", "Stack Overflow"),
    ("stackexchange.com", "Stack Exchange"),
    ("crates.io", "crates.io"),
    ("npmjs.com", "npm"),
    ("pypi.org", "PyPI"),
    ("docker.com", "Docker Hub"),
    ("modrinth.com", "Modrinth"),
    ("chess.com", "Chess.com"),
    ("lichess.org", "Lichess"),
    ("roblox.com", "Roblox"),
    ("osu.ppy.sh", "osu!"),
    ("wattpad.com", "Wattpad"),
    ("tumblr.com", "Tumblr"),
    ("wordpress.com", "WordPress"),
    ("blogger.com", "Blogger"),
    ("patreon.com", "Patreon"),
    ("gumroad.com", "Gumroad"),
    ("buymeacoffee.com", "Buy Me a Coffee"),
    ("ko-fi.com", "Ko-fi"),
    ("vk.com", "VK"),
    ("ok.ru", "OK"),
    ("duolingo.com", "Duolingo"),
    ("nike.com", "Nike"),
    ("adidas.com", "Adidas"),
    ("dev.to", "DEV"),
    ("speedrun.com", "Speedrun.com"),
    ("discogs.com", "Discogs"),
    ("unsplash.com", "Unsplash"),
    ("flickr.com", "Flickr"),
    ("gitee.com", "Gitee"),
    ("pastebin.com", "Pastebin"),
    ("hackernews.com", "Hacker News"),
    ("news.ycombinator.com", "Hacker News"),
];

/// Path segments that are never account names.
const RESERVED_SEGMENTS: &[&str] = &[
    "about", "login", "signup", "register", "explore", "search", "settings",
    "help", "support", "privacy", "terms", "home", "index", "api", "www",
    "user", "users", "u", "p", "post", "posts", "video", "videos", "watch",
    "channel", "channels", "playlist", "story", "stories", "photo", "photos",
    "status", "tweet", "reel", "reels", "groups", "pages", "apps", "topics",
    "tags", "tag", "categories", "category", "download", "jobs", "shop",
    "marketplace", "events", "messages", "notifications", "followers",
    "following", "edit", "profile", "profiles", "account", "accounts",
    "auth", "oauth", "static", "assets", "cdn", "images", "img", "files",
    "docs", "documentation", "blog", "news", "wiki", "forum", "forums",
    "community", "communities", "discover", "trending", "live",
    "site", "sites", "page", "pages", "web", "app", "mobile", "m", "en",
    "main", "feed", "id", "show", "view", "member", "members", "c",
    "stream", "game", "games", "play", "player", "players", "chat", "room",
    "lobby", "thread", "threads", "comment", "comments", "article",
    "articles", "author", "authors", "landing", "welcome", "new", "top",
    "best", "popular", "random", "trends", "all", "latest", "recent",
];

const FILE_EXTENSIONS: &[&str] = &[
    ".js", ".css", ".html", ".htm", ".php", ".asp", ".aspx", ".json",
    ".xml", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".pdf", ".txt", ".zip", ".mp4", ".mp3", ".woff", ".woff2",
];

const ROLE_MAILBOXES: &[&str] = &[
    "noreply", "no-reply", "donotreply", "support", "info", "admin",
    "contact", "help", "hello", "team", "sales", "billing", "security",
    "privacy", "abuse", "postmaster", "webmaster", "nobody", "mailer-daemon",
    "notifications", "newsletter", "feedback", "service", "office",
];

/// Free mailbox providers are useful for account checks but their domain is
/// not a personal infrastructure lead. Custom domains still fan out to DNS,
/// RDAP, certificate-transparency and archive sources.
const PUBLIC_MAIL_DOMAINS: &[&str] = &[
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "msn.com", "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com",
    "aol.com", "proton.me", "protonmail.com", "pm.me", "zoho.com", "gmx.com",
    "gmx.net", "mail.com", "yandex.com", "yandex.ru", "mail.ru", "qq.com",
    "163.com", "126.com", "fastmail.com", "tutanota.com", "tuta.io",
];

pub fn research_email_domain(email: &str) -> Option<String> {
    let domain = email.rsplit_once('@')?.1.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || !domain.contains('.')
        || PUBLIC_MAIL_DOMAINS.iter().any(|d| domain == *d)
    {
        return None;
    }
    Some(domain)
}

/// Extract a normalized hostname from either an absolute URL or a website
/// field such as `example.com/about`. No network request is performed.
pub fn domain_from_url(url: &str) -> Option<String> {
    let without_scheme = url
        .trim()
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url.trim());
    let authority = without_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map(|(_, host)| host).unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        return None; // IP literals are handled by QueryKind::Ip, not Domain.
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || !host.contains('.')
        || host.parse::<std::net::IpAddr>().is_ok()
        || !host.split('.').all(|part| {
            !part.is_empty()
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return None;
    }
    Some(host)
}

fn extra_str<'a>(profile: &'a Profile, key: &str) -> Option<&'a str> {
    profile.extra.get(key).and_then(Value::as_str)
}

fn extra_strings<'a>(profile: &'a Profile, key: &str) -> Vec<&'a str> {
    match profile.extra.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .collect(),
        Some(Value::String(s)) => vec![s.as_str()],
        _ => Vec::new(),
    }
}

fn platform_for(url: &str) -> Option<&'static str> {
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    PLATFORM_DOMAINS
        .iter()
        .find(|(domain, _)| host.contains(domain))
        .map(|(_, label)| *label)
}

fn looks_like_email(value: &str) -> bool {
    let value = value.trim().trim_matches(|c: char| c == '<' || c == '>' || c == '"');
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._-+".contains(c))
}

fn plausible_handle(value: &str) -> bool {
    let value = value.trim().trim_start_matches('@').trim_end_matches('/');
    if value.len() < 3 || value.len() > 40 {
        return false;
    }
    if value.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    if FILE_EXTENSIONS.iter().any(|ext| value.to_ascii_lowercase().ends_with(ext)) {
        return false;
    }
    if RESERVED_SEGMENTS.iter().any(|seg| value.eq_ignore_ascii_case(seg)) {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_-. ".contains(c))
}

fn handle_from_url(url: &str) -> Option<String> {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let path = without_scheme.split_once('/')?.1;
    let mut candidates: Vec<&str> = path
        .split(['/', '?', '#', '&', '='])
        .filter(|part| plausible_handle(part))
        .collect();

    // Prefer the first meaningful path segment (profile pages) over later
    // segments (post IDs, anchor links, tracking parameters).
    candidates.sort_by_key(|part| part.len());
    let handle = candidates.first().copied()?;
    Some(handle.trim_matches(|c: char| c == '@' || c == '.').to_owned())
}

fn find_emails(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || "()[]{}<>,\"';:|".contains(c)) {
        let token = token.trim().trim_matches('.');
        if looks_like_email(token) {
            let local = token.split('@').next().unwrap_or("").to_ascii_lowercase();
            if ROLE_MAILBOXES.iter().any(|r| local == *r) {
                continue;
            }
            out.push(token.to_owned());
        }
    }
    out
}

fn find_mentions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || b"._-".contains(&bytes[end]))
            {
                end += 1;
            }
            if let Some(handle) = text.get(start..end) {
                let dotted = handle.matches('.').count();
                if plausible_handle(handle) && dotted <= 1 {
                    out.push(handle.trim_end_matches('.').to_owned());
                }
            }
            i = end;
        }
        i += 1;
    }
    out
}

/// Extract every identifier worth pivoting on from one profile.
pub fn extract_leads(profile: &Profile) -> Vec<Lead> {
    let mut leads: Vec<Lead> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let platform = profile.platform.clone();

    let mut push = |kind: QueryKind, value: String, via: String, seen: &mut BTreeSet<String>| {
        let key = format!("{kind:?}:{}", value.to_ascii_lowercase());
        if seen.insert(key) {
            leads.push(Lead { kind, value, via });
        }
    };

    // Direct contact fields are the strongest leads.
    if let Some(email) = profile.email.as_deref() {
        if looks_like_email(email) {
            let local = email.split('@').next().unwrap_or("").to_ascii_lowercase();
            if !ROLE_MAILBOXES.contains(&local.as_str()) {
                push(
                    QueryKind::Email,
                    email.trim().to_owned(),
                    format!("{platform} email field"),
                    &mut seen,
                );
                if plausible_handle(&local) {
                    push(
                        QueryKind::Username,
                        local,
                        format!("{platform} email prefix"),
                        &mut seen,
                    );
                }
            }
        }
    }

    if let Some(email) = profile.email.as_deref() {
        if let Some(domain) = research_email_domain(email) {
            push(
                QueryKind::Domain,
                domain,
                format!("{platform} custom email domain"),
                &mut seen,
            );
        }
    }

    // Structured infrastructure and public-ledger leads emitted by the wider
    // research connectors. Values are validated before they enter the queue.
    for key in ["domain", "domains", "subdomains", "related_domains"] {
        for value in extra_strings(profile, key) {
            if let Some(domain) = domain_from_url(value) {
                push(
                    QueryKind::Domain,
                    domain,
                    format!("{platform} {key}"),
                    &mut seen,
                );
            }
        }
    }
    for key in ["ip", "ips", "ip_addresses", "resolved_ips"] {
        for value in extra_strings(profile, key) {
            if value.trim().parse::<std::net::IpAddr>().is_ok() {
                push(
                    QueryKind::Ip,
                    value.trim().to_owned(),
                    format!("{platform} {key}"),
                    &mut seen,
                );
            }
        }
    }
    for key in ["wallet", "wallets", "crypto_wallet", "crypto_wallets"] {
        for value in extra_strings(profile, key) {
            if QueryKind::detect(value) == QueryKind::CryptoWallet {
                push(
                    QueryKind::CryptoWallet,
                    value.trim().to_owned(),
                    format!("{platform} public wallet field"),
                    &mut seen,
                );
            }
        }
    }

    for phone in extra_strings(profile, "phones")
        .into_iter()
        .chain(extra_str(profile, "phone").into_iter())
    {
        let phone = phone.trim();
        if phone.len() >= 8 && phone.chars().all(|c| c.is_ascii_digit() || "+() -".contains(c)) {
            push(
                QueryKind::Phone,
                phone.to_owned(),
                format!("{platform} phone field"),
                &mut seen,
            );
        }
    }

    // Profile links: accounts, websites, link lists and former handles.
    let mut urls: Vec<String> = Vec::new();
    if let Some(accounts) = profile.extra.get("accounts").and_then(Value::as_array) {
        for account in accounts {
            if let Some(url) = account.get("url").and_then(Value::as_str) {
                urls.push(url.to_owned());
            }
            if let Some(name) = account.get("platform").and_then(Value::as_str) {
                urls.push(format!("https://{name}.com/{name}"));
            }
        }
    }
    if let Some(website) = profile.website.as_deref() {
        urls.push(website.to_owned());
    }
    for key in ["links", "profile_links", "social_links", "related_urls"] {
        for url in extra_strings(profile, key) {
            urls.push(url.to_owned());
        }
    }

    for url in urls {
        if !url.contains("://") && !url.contains('.') {
            continue;
        }
        let recognized_platform = platform_for(&url);
        let label = recognized_platform.unwrap_or("linked site");
        if recognized_platform.is_none() {
            if let Some(domain) = domain_from_url(&url) {
                push(
                    QueryKind::Domain,
                    domain,
                    format!("{platform} personal website hostname"),
                    &mut seen,
                );
            }
        }
        if let Some(handle) = handle_from_url(&url) {
            push(
                QueryKind::Username,
                handle,
                format!("{platform} {label} profile link"),
                &mut seen,
            );
        }
        for email in find_emails(&url) {
            push(
                QueryKind::Email,
                email,
                format!("{platform} {label} link"),
                &mut seen,
            );
        }
    }

    for key in ["former_usernames", "previous_usernames", "old_usernames", "aka"] {
        for value in extra_strings(profile, key) {
            if plausible_handle(&value) {
                push(
                    QueryKind::Username,
                    value.trim_start_matches('@').to_owned(),
                    format!("{platform} former username"),
                    &mut seen,
                );
            }
        }
    }

    // Bios and about text: @mentions and plain-text addresses.
    if let Some(bio) = profile.bio.as_deref() {
        for mention in find_mentions(bio) {
            push(
                QueryKind::Username,
                mention,
                format!("{platform} bio @mention"),
                &mut seen,
            );
        }
        for email in find_emails(bio) {
            push(
                QueryKind::Email,
                email,
                format!("{platform} bio email"),
                &mut seen,
            );
        }
    }

    // Rich, corroborated profiles can also pivot into public-record,
    // scholarly and exact-match web research by display name. Weak generic
    // page-title guesses are deliberately excluded to limit false identities.
    if profile.confidence != crate::Confidence::Weak {
        if let Some(name) = profile.display_name.as_deref() {
            let name = name.trim();
            if (4..=120).contains(&name.len())
                && name.contains(char::is_whitespace)
                && !name.to_ascii_lowercase().contains("redacted")
            {
                push(
                    QueryKind::Name,
                    name.to_owned(),
                    format!("{platform} corroborated display name"),
                    &mut seen,
                );
            }
        }
        for key in ["registrant_name", "owner_name", "author_name"] {
            for name in extra_strings(profile, key) {
                let name = name.trim();
                if (4..=120).contains(&name.len())
                    && name.contains(char::is_whitespace)
                    && !name.to_ascii_lowercase().contains("redacted")
                {
                    push(
                        QueryKind::Name,
                        name.to_owned(),
                        format!("{platform} {key}"),
                        &mut seen,
                    );
                }
            }
        }
    }

    leads
}

/// Turn a lead into a query.
pub fn lead_query(lead: &Lead) -> Query {
    Query::new(lead.kind.clone(), lead.value.clone())
}

/// Aggregated details gathered from every result card, like the summary boxes
/// on fingerprint.to: all photos, addresses, locations and handles in one place.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub total: usize,
    pub with_photo: usize,
    pub with_bio: usize,
    pub with_location: usize,
    pub avatars: Vec<String>,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub display_names: Vec<String>,
    pub locations: Vec<String>,
    pub usernames: Vec<String>,
    pub platforms: BTreeMap<String, usize>,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

fn push_unique(target: &mut Vec<String>, seen: &mut BTreeSet<String>, value: &str) {
    let value = value.trim();
    if !value.is_empty() && seen.insert(value.to_ascii_lowercase()) {
        target.push(value.to_owned());
    }
}

pub fn summarize(profiles: &[Profile]) -> Summary {
    let mut out = Summary {
        total: profiles.len(),
        ..Default::default()
    };

    let mut avatars = BTreeSet::new();
    let mut emails = BTreeSet::new();
    let mut phones = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut locations = BTreeSet::new();
    let mut usernames = BTreeSet::new();

    for profile in profiles {
        *out.platforms.entry(profile.platform.clone()).or_insert(0) += 1;
        if profile.avatar_url.is_some() {
            out.with_photo += 1;
        }
        if profile.bio.as_deref().is_some_and(|s| !s.is_empty()) {
            out.with_bio += 1;
        }
        if profile.location.as_deref().is_some_and(|s| !s.is_empty()) {
            out.with_location += 1;
        }

        if let Some(url) = profile.avatar_url.as_deref() {
            push_unique(&mut out.avatars, &mut avatars, url);
        }
        if let Some(email) = profile.email.as_deref() {
            push_unique(&mut out.emails, &mut emails, email);
        }
        for phone in extra_strings(profile, "phones")
            .into_iter()
            .chain(extra_str(profile, "phone").into_iter())
        {
            push_unique(&mut out.phones, &mut phones, phone);
        }
        if let Some(name) = profile.display_name.as_deref() {
            push_unique(&mut out.display_names, &mut names, name);
        }
        if let Some(location) = profile.location.as_deref() {
            push_unique(&mut out.locations, &mut locations, location);
        }
        push_unique(&mut out.usernames, &mut usernames, &profile.handle);

        for date in [profile.joined_at, profile.last_active] {
            if let Some(date) = date {
                out.first_seen = Some(out.first_seen.map_or(date, |old| old.min(date)));
                out.last_seen = Some(out.last_seen.map_or(date, |old| old.max(date)));
            }
        }
    }

    out
}

/// Stamp provenance information onto a profile discovered in a pivot layer.
pub fn stamp_discovery(profile: &mut Profile, origin: Option<&str>, depth: usize) {
    let mut extra = profile.extra.clone();
    if let Some(origin) = origin {
        extra["discovered_from"] = Value::String(origin.to_owned());
    }
    extra["depth"] = Value::from(depth);
    profile.extra = extra;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Evidence};
    use chrono::Utc;
    use serde_json::json;

    fn profile(extra: Value) -> Profile {
        Profile {
            platform: "GitHub".to_owned(),
            handle: "alice".to_owned(),
            url: "https://github.com/alice".to_owned(),
            display_name: Some("Alice".to_owned()),
            avatar_url: Some("https://example.com/a.jpg".to_owned()),
            avatar_hash: None,
            bio: Some("Reach me at alice@example.com, find me @alice_art".to_owned()),
            location: Some("Portland, OR".to_owned()),
            website: Some("https://linktr.ee/alice".to_owned()),
            email: Some("alice@example.com".to_owned()),
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra,
            evidence: Vec::<Evidence>::new(),
            confidence: Confidence::Weak,
        }
    }

    #[test]
    fn extracts_links_mentions_and_emails() {
        let leads = extract_leads(&profile(json!({
            "accounts": [
                {"platform": "instagram", "url": "https://instagram.com/alice_art"}
            ],
            "former_usernames": ["oldalice"]
        })));

        assert!(leads.iter().any(|l| l.kind == QueryKind::Username && l.value == "alice_art"));
        assert!(leads.iter().any(|l| l.kind == QueryKind::Username && l.value == "alice"));
        assert!(leads.iter().any(|l| l.kind == QueryKind::Username && l.value == "oldalice"));
        assert!(leads.iter().any(|l| l.kind == QueryKind::Email && l.value == "alice@example.com"));
    }

    #[test]
    fn skips_role_inboxes_and_generic_paths() {
        let mut p = profile(json!({}));
        p.email = Some("noreply@example.com".to_owned());
        p.bio = Some("see /about and /explore, email support@example.com".to_owned());
        p.website = Some("https://example.com/about".to_owned());
        let leads = extract_leads(&p);
        assert!(!leads.iter().any(|l| l.value.contains("noreply") || l.value.contains("support")));
        assert!(!leads.iter().any(|l| l.value == "about" || l.value == "explore"));
    }

    #[test]
    fn ignores_generic_path_segments_but_keeps_the_handle() {
        let mut p = profile(json!({}));
        p.website = Some("https://neocities.org/site/torvalds".to_owned());
        let leads = extract_leads(&p);
        assert!(leads.iter().any(|l| l.value == "torvalds"));
        assert!(!leads.iter().any(|l| l.value == "site"));
    }

    #[test]
    fn normalizes_research_domains() {
        assert_eq!(
            domain_from_url("https://user:pass@WWW.Example.COM:8443/about?x=1#y"),
            Some("www.example.com".to_owned())
        );
        assert_eq!(domain_from_url("example.com/path"), Some("example.com".to_owned()));
        assert_eq!(domain_from_url("https://192.0.2.1/"), None);
        assert_eq!(research_email_domain("alice@example.com"), Some("example.com".to_owned()));
        assert_eq!(research_email_domain("alice@gmail.com"), None);
    }

    #[test]
    fn extracts_infrastructure_and_wallet_leads() {
        let mut p = profile(json!({
            "domain": "personal.example",
            "ips": ["192.0.2.10", "not-an-ip"],
            "crypto_wallets": ["0x1234567890abcdef1234567890abcdef12345678"],
        }));
        p.website = Some("https://personal.example/about".to_owned());
        let leads = extract_leads(&p);
        assert!(leads.iter().any(|lead| lead.kind == QueryKind::Domain && lead.value == "personal.example"));
        assert!(leads.iter().any(|lead| lead.kind == QueryKind::Ip && lead.value == "192.0.2.10"));
        assert!(leads.iter().any(|lead| lead.kind == QueryKind::CryptoWallet));
        assert!(!leads.iter().any(|lead| lead.value == "not-an-ip"));
    }

    #[test]
    fn summary_aggregates_unique_values_and_dates() {
        let mut p = profile(json!({}));
        p.joined_at = DateTime::from_timestamp(1_000_000, 0).map(|d| d.with_timezone(&Utc));
        let summary = summarize(&[p.clone(), p]);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.avatars.len(), 1);
        assert_eq!(summary.emails, vec!["alice@example.com"]);
        assert_eq!(summary.locations, vec!["Portland, OR"]);
        assert!(summary.first_seen.is_some());
        assert_eq!(summary.platforms["GitHub"], 2);
    }
}
