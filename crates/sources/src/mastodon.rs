use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

use crate::helper::get_json;

const INSTANCE: &str = "mastodon.social";

#[derive(Debug, Deserialize)]
struct MastodonAccount {
    username: String,
    display_name: Option<String>,
    note: Option<String>,
    url: Option<String>,
    avatar: Option<String>,
    created_at: Option<String>,
    followers_count: Option<u64>,
    following_count: Option<u64>,
    statuses_count: Option<u64>,
}

pub struct Mastodon;

#[async_trait]
impl Source for Mastodon {
    fn id(&self) -> &'static str {
        "mastodon"
    }

    fn label(&self) -> &'static str {
        "Mastodon"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.85
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        // Federated lookups across every instance would need a directory, so
        // this connector only checks mastodon.social for now.
        let acct = query.value.trim_start_matches('@').to_lowercase();
        let api_url = format!(
            "https://{INSTANCE}/api/v1/accounts/lookup?acct={acct}"
        );
        let account: Option<MastodonAccount> = get_json(ctx, &api_url).await?;

        let Some(account) = account else {
            return Ok(Vec::new());
        };

        let created_at = account.created_at.as_deref().and_then(|s| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
        });
        let bio = account.note.map(|n| strip_html(&n)).filter(|s| !s.is_empty());

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: account.username.clone(),
            url: account
                .url
                .unwrap_or_else(|| format!("https://{INSTANCE}/@{}", account.username)),
            display_name: account.display_name.filter(|s| !s.is_empty()),
            avatar_url: account.avatar,
            avatar_hash: None,
            bio,
            location: None,
            website: None,
            email: None,
            followers: account.followers_count,
            following: account.following_count,
            joined_at: created_at,
            last_active: None,
            extra: json!({ "posts": account.statuses_count, "instance": INSTANCE }),
            evidence: vec![Evidence {
                source: self.id().to_owned(),
                url: api_url,
                snippet: None,
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Weak,
        }])
    }
}

fn strip_html(note: &str) -> String {
    let mut out = String::with_capacity(note.len());
    let mut in_tag = false;
    for ch in note.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.trim().to_owned()
}

impl Mastodon {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Mastodon {
    fn default() -> Self {
        Self::new()
    }
}
