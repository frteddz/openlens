use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

use crate::helper::get_json;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BskyProfile {
    handle: String,
    display_name: Option<String>,
    description: Option<String>,
    avatar: Option<String>,
    created_at: Option<String>,
    followers_count: Option<u64>,
    follows_count: Option<u64>,
    posts_count: Option<u64>,
}

pub struct Bluesky;

#[async_trait]
impl Source for Bluesky {
    fn id(&self) -> &'static str {
        "bluesky"
    }

    fn label(&self) -> &'static str {
        "Bluesky"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.85
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let handle = query.value.trim_start_matches('@');
        let api_url = format!(
            "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={handle}"
        );
        let profile: Option<BskyProfile> = get_json(ctx, &api_url).await?;

        let Some(profile) = profile else {
            return Ok(Vec::new());
        };

        let created_at = profile.created_at.as_deref().and_then(|s| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
        });
        let bio = profile.description.filter(|s| !s.is_empty());

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: profile.handle.clone(),
            url: format!("https://bsky.app/profile/{}", profile.handle),
            display_name: profile.display_name,
            avatar_url: profile.avatar,
            avatar_hash: None,
            bio,
            location: None,
            website: None,
            email: None,
            followers: profile.followers_count,
            following: profile.follows_count,
            joined_at: created_at,
            last_active: None,
            extra: json!({ "posts": profile.posts_count }),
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

impl Bluesky {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Bluesky {
    fn default() -> Self {
        Self::new()
    }
}
