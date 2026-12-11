use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

use crate::helper::get_json;

const MAX_RESULTS: usize = 5;

#[derive(Debug, Deserialize)]
struct SearchResponse {
    #[serde(default)]
    data: Vec<SearchHit>,
}

#[derive(Debug, Clone, Deserialize)]
struct SearchHit {
    id: u64,
    name: String,
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    #[serde(rename = "hasVerifiedBadge")]
    has_verified_badge: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct UserDetails {
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    created: Option<String>,
    #[serde(rename = "isBanned")]
    is_banned: Option<bool>,
}

pub struct Roblox;

#[async_trait]
impl Source for Roblox {
    fn id(&self) -> &'static str {
        "roblox"
    }

    fn label(&self) -> &'static str {
        "Roblox"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.8
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let search_url = format!(
            "https://users.roblox.com/v1/users/search?keyword={}",
            query.value
        );
        let search: Option<SearchResponse> = get_json(ctx, &search_url).await?;

        let Some(search) = search else {
            return Ok(Vec::new());
        };

        // Exact matches come first, then close spellings, capped so a common
        // name does not flood the graph.
        let exact: Vec<SearchHit> = search
            .data
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(&query.value))
            .cloned()
            .collect();
        let mut hits: Vec<SearchHit> = exact;
        if hits.is_empty() {
            hits = search.data.into_iter().take(MAX_RESULTS).collect();
        }

        let mut profiles = Vec::new();
        for hit in hits.into_iter().take(MAX_RESULTS) {
            let detail_url = format!("https://users.roblox.com/v1/users/{}", hit.id);
            let detail: Option<UserDetails> = match get_json(ctx, &detail_url).await {
                Ok(detail) => detail,
                Err(_) => None,
            };

            let joined_at = detail
                .as_ref()
                .and_then(|d| d.created.as_deref())
                .and_then(|s| {
                    DateTime::parse_from_rfc3339(s)
                        .ok()
                        .map(|d| d.with_timezone(&Utc))
                });

            profiles.push(Profile {
                platform: self.id().to_owned(),
                handle: hit.name.clone(),
                url: format!("https://www.roblox.com/users/{}/profile", hit.id),
                display_name: detail
                    .as_ref()
                    .and_then(|d| d.display_name.clone())
                    .or(hit.display_name),
                avatar_url: None,
                avatar_hash: None,
                bio: None,
                location: None,
                website: None,
                email: None,
                followers: None,
                following: None,
                joined_at,
                last_active: None,
                extra: json!({
                    "roblox_id": hit.id,
                    "verified_badge": hit.has_verified_badge,
                    "banned": detail.as_ref().and_then(|d| d.is_banned),
                }),
                evidence: vec![Evidence {
                    source: self.id().to_owned(),
                    url: detail_url,
                    snippet: Some(format!("roblox id {}", hit.id)),
                    observed_at: Utc::now(),
                }],
                confidence: if hit.name.eq_ignore_ascii_case(&query.value) {
                    Confidence::Medium
                } else {
                    Confidence::Weak
                },
            });
        }

        Ok(profiles)
    }
}

impl Roblox {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Roblox {
    fn default() -> Self {
        Self::new()
    }
}
