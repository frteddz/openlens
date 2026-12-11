#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Ctx, Enricher, Profile};
use reqwest::Client;
use std::collections::HashSet;

/// WHOIS enrichment: when a discovered profile carries a personal website,
/// pull the registrant record via RDAP — name, email, phone, address, dates.
pub struct WhoisEnricher {
    domains: super::domain_lookup::DomainLookup,
}

impl WhoisEnricher {
    pub fn new() -> Self {
        Self {
            domains: super::domain_lookup::DomainLookup::new("whois", "WHOIS (RDAP)"),
        }
    }
}

impl Default for WhoisEnricher {
    fn default() -> Self {
        Self::new()
    }
}

/// Reduce a URL to its registrable host (drop scheme, path, and a leading
/// `www.`) so `https://blog.example.com/about` becomes `example.com`.
fn registrable_domain(url: &str) -> Option<String> {
    let host = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url)
        .split(['/', '?', '#'])
        .next()?
        .trim()
        .to_lowercase();
    if host.is_empty() || !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let without_www = host.strip_prefix("www.").unwrap_or(&host);
    Some(without_www.to_owned())
}

/// Domains that belong to platforms, not to the person. A profile linking to
/// `github.com/<handle>` says nothing new about domain registration, so the
/// WHOIS enricher must skip them.
const PLATFORM_DOMAINS: &[&str] = &[
    "github.com", "gitlab.com", "x.com", "twitter.com", "linkedin.com",
    "instagram.com", "tiktok.com", "facebook.com", "reddit.com", "medium.com",
    "dev.to", "ko-fi.com", "patreon.com", "huggingface.co", "pinterest.com",
    "youtube.com", "mastodon.social", "t.me", "telegram.me", "discord.gg",
    "discord.com", "spotify.com", "open.spotify.com", "linktr.ee", "carrd.co",
    "about.me", "gravatar.com", "wordpress.com", "blogspot.com", "tumblr.com",
    "twitch.tv", "stackoverflow.com", "stackexchange.com", "npmjs.com",
    "pypi.org", "crates.io", "docker.com", "hub.docker.com", "keybase.io",
    "lichess.org", "chess.com", "steamcommunity.com", "steampowered.com",
    "bsky.app", "threads.net", "substack.com", "mail.ru", "vk.com",
    "ok.ru", "dzen.ru", "pikabu.ru", "habr.com", "dou.ua", "person.jetbrains.space",
];

fn is_platform_domain(domain: &str) -> bool {
    PLATFORM_DOMAINS
        .iter()
        .any(|p| domain == *p || domain.ends_with(&format!(".{p}")))
}

#[async_trait]
impl Enricher for WhoisEnricher {
    fn id(&self) -> &'static str {
        "whois"
    }

    fn label(&self) -> &'static str {
        "WHOIS domain enrichment"
    }

    fn accepts(&self, profile: &Profile) -> bool {
        profile
            .website
            .as_deref()
            .and_then(registrable_domain)
            .is_some_and(|d| !is_platform_domain(&d))
    }

    async fn enrich(&self, profile: &Profile, _ctx: &Ctx) -> Result<Vec<Profile>> {
        let Some(domain) = profile.website.as_deref().and_then(registrable_domain) else {
            return Ok(Vec::new());
        };
        if is_platform_domain(&domain) {
            return Ok(Vec::new());
        }
        // One WHOIS record per domain per process, even when several profiles
        // in the same sweep point at the same site.
        if SEEN_DOMAINS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&domain)
        {
            return Ok(Vec::new());
        }
        SEEN_DOMAINS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(domain.clone());

        Ok(self.domains.lookup_domain_records(&domain).await)
    }
}

/// Domains already looked up this process (avoids duplicate WHOIS records when
/// multiple profiles share a website).
static SEEN_DOMAINS: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

/// Reverse-image enrichment: when a discovered profile has an avatar, search
/// Google Images for other pages using the same photo.
pub struct ImageEnricher {
    client: Client,
}

impl ImageEnricher {
    pub fn new() -> Self {
        Self {
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
                .build()
                .unwrap(),
        }
    }
}

impl Default for ImageEnricher {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Enricher for ImageEnricher {
    fn id(&self) -> &'static str {
        "imagesearch"
    }

    fn label(&self) -> &'static str {
        "Avatar reverse-image enrichment"
    }

    fn accepts(&self, profile: &Profile) -> bool {
        profile
            .avatar_url
            .as_deref()
            .is_some_and(|u| u.starts_with("http"))
    }

    async fn enrich(&self, profile: &Profile, _ctx: &Ctx) -> Result<Vec<Profile>> {
        let Some(image_url) = profile.avatar_url.clone() else {
            return Ok(Vec::new());
        };

        let search_url = format!(
            "https://www.google.com/searchbyimage?image_url={}",
            urlencoding::encode(&image_url)
        );
        let Ok(resp) = self.client.get(&search_url).send().await else {
            return Ok(Vec::new());
        };
        let Ok(html) = resp.text().await else {
            return Ok(Vec::new());
        };

        let matches =
            super::image_search::ImageSearch::parse_google_images(&html, &image_url);

        // Fresh evidence timestamps for anything the parser produced.
        let mut profiles = Vec::new();
        for mut p in matches {
            if p.evidence.is_empty() {
                p.evidence.push(openlens_core::Evidence {
                    source: "Google Images".to_owned(),
                    url: search_url.clone(),
                    snippet: None,
                    observed_at: Utc::now(),
                });
            }
            profiles.push(p);
        }
        Ok(profiles)
    }
}

pub fn default_enrichers() -> Vec<std::sync::Arc<dyn Enricher>> {
    vec![
        std::sync::Arc::new(WhoisEnricher::new()),
        std::sync::Arc::new(ImageEnricher::new()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Network test: `cargo test -p openlens-sources rdap_live -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "hits the network"]
    async fn rdap_live_enrichment() {
        let e = WhoisEnricher::new();
        let p = Profile {
            platform: "github".into(),
            handle: "sindresorhus".into(),
            url: "https://github.com/sindresorhus".into(),
            display_name: None,
            avatar_url: None,
            avatar_hash: None,
            bio: None,
            location: None,
            website: Some("https://sindresorhus.com".into()),
            email: None,
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: serde_json::json!({}),
            evidence: vec![],
            confidence: openlens_core::Confidence::Medium,
        };
        assert!(e.accepts(&p), "accepts must see the website");
        let out = e.enrich(&p, &Ctx::default()).await.unwrap();
        println!("enriched profiles: {}", out.len());
        for prof in &out {
            println!("- {} | {}", prof.platform, prof.handle);
            println!("  bio: {}", prof.bio.as_deref().unwrap_or(""));
        }
        assert!(!out.is_empty(), "expected at least one RDAP record");
    }
}
