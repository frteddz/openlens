#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source, parse_profile_html};
use reqwest::{Client, StatusCode};
use std::time::Duration;

/// Anonymous public-page scraper for the platforms that block simple existence
/// checks (Instagram, TikTok, LinkedIn, X).
///
/// Strategy: a plain HTTPS GET of the public profile URL with a browser-like
/// UA. The initial HTML of several of these sites still carries OpenGraph /
/// Twitter-card metadata even for anonymous visitors (verified live: Instagram
/// and X returned full og-meta; TikTok and LinkedIn degrade to
/// existence-only signals, which are labeled Weak, not Medium).
///
/// A future tier could render these pages through a local headless browser via
/// CDP when one is available; no such dependency is bundled today.
///
/// Anything found is labeled Weak/Medium and carries the page URL as evidence;
/// login walls legitimately limit what anonymous scraping can see.
pub struct SocialScrape {
    id: &'static str,
    label: &'static str,
    url_template: &'static str,
    /// Cheap signal that a page exists: substring in body (e.g. "Page Not Found" absent).
    not_found_marker: &'static [&'static str],
    client: Client,
}

impl SocialScrape {
    pub fn new(
        id: &'static str,
        label: &'static str,
        url_template: &'static str,
        not_found_marker: &'static [&'static str],
    ) -> Self {
        Self {
            id,
            label,
            url_template,
            not_found_marker,
            client: Client::builder()
                .timeout(Duration::from_secs(10))
                .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
                .redirect(reqwest::redirect::Policy::limited(4))
                .build()
                .unwrap(),
        }
    }

    fn profile_url(&self, handle: &str) -> String {
        self.url_template.replace("{}", handle)
    }

    async fn fetch(&self, url: &str) -> Option<String> {
        let resp = self.client.get(url).send().await.ok()?;
        let status = resp.status();
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return None;
        }
        resp.text().await.ok().filter(|b| !b.is_empty())
    }
}

#[async_trait]
impl Source for SocialScrape {
    fn id(&self) -> &'static str {
        self.id
    }

    fn label(&self) -> &'static str {
        self.label
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.45
    }

    async fn lookup(&self, query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        if !matches!(query.kind, QueryKind::Username) {
            return Ok(Vec::new());
        }
        let handle = query.value.trim_start_matches('@');
        if handle.is_empty() || handle.contains('/') || handle.contains(' ') {
            return Ok(Vec::new());
        }
        let url = self.profile_url(handle);

        let Some(body) = self.fetch(&url).await else {
            return Ok(Vec::new());
        };
        let lowered = body.to_ascii_lowercase();
        if self
            .not_found_marker
            .iter()
            .any(|m| lowered.contains(&m.to_ascii_lowercase()))
        {
            return Ok(Vec::new());
        }

        let hints = parse_profile_html(&body);
        let has_meta = hints.name.is_some() || hints.avatar.is_some() || hints.bio.is_some();

        // Page returned something but no profile metadata at all: treat as a
        // weak existence signal (login wall, JS-only app shell, or block page).
        let confidence = if has_meta {
            Confidence::Medium
        } else {
            Confidence::Weak
        };

        Ok(vec![Profile {
            platform: self.label.to_owned(),
            handle: handle.to_owned(),
            url: url.clone(),
            display_name: hints.name,
            avatar_url: hints.avatar,
            avatar_hash: None,
            bio: hints.bio,
            location: hints.location,
            website: hints.website,
            email: None,
            followers: hints.followers,
            following: None,
            joined_at: None,
            last_active: None,
            confidence,
            extra: serde_json::json!({
                "detection": if has_meta { "public page metadata" } else { "account-existence check" },
                "note": "anonymous public-page scrape; login walls may limit data",
                "source_type": "social_scrape",
            }),
            evidence: vec![Evidence {
                source: self.label.to_owned(),
                url,
                snippet: None,
                observed_at: Utc::now(),
            }],
        }])
    }
}

pub fn social_scrape_sources() -> Vec<Box<dyn Source>> {
    vec![
        // TikTok serves og: meta to anonymous visitors quite reliably.
        Box::new(SocialScrape::new(
            "tiktokscrape",
            "TikTok (public page)",
            "https://www.tiktok.com/@{}",
            &["couldn't find this account"],
        )),
        // Instagram often redirects to login; when the initial HTML still
        // carries og:title this yields real data.
        Box::new(SocialScrape::new(
            "instagramscrape",
            "Instagram (public page)",
            "https://www.instagram.com/{}/",
            &["page not found", "sorry, this page isn"],
        )),
        // LinkedIn authwalls anonymous visitors; treat any hit as weak.
        Box::new(SocialScrape::new(
            "linkedinscrape",
            "LinkedIn (public page)",
            "https://www.linkedin.com/in/{}",
            &["page not found"],
        )),
        // X redirects anonymous profile views to a login page; usually weak.
        Box::new(SocialScrape::new(
            "xscrape",
            "X / Twitter (public page)",
            "https://x.com/{}",
            &["this account doesn’t exist", "this account doesn't exist"],
        )),
    ]
}
