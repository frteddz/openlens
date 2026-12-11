use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

use crate::helper::get_json;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LichessProfile {
    bio: Option<String>,
    real_name: Option<String>,
    links: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LichessUser {
    username: String,
    url: Option<String>,
    created_at: i64,
    seen_at: Option<i64>,
    profile: Option<LichessProfile>,
    verified: Option<bool>,
}

pub struct Lichess;

#[async_trait]
impl Source for Lichess {
    fn id(&self) -> &'static str {
        "lichess"
    }

    fn label(&self) -> &'static str {
        "Lichess"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.85
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let api_url = format!("https://lichess.org/api/user/{}", query.value);
        let user: Option<LichessUser> = get_json(ctx, &api_url).await?;

        let Some(user) = user else {
            return Ok(Vec::new());
        };

        let bio = user.profile.as_ref().and_then(|p| p.bio.clone());
        let links = user.profile.as_ref().and_then(|p| p.links.clone());
        let joined_at = DateTime::from_timestamp_millis(user.created_at);
        let last_active = user.seen_at.and_then(DateTime::from_timestamp_millis);
        let snippet = bio
            .clone()
            .or_else(|| user.profile.as_ref().and_then(|p| p.real_name.clone()));

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: user.username.clone(),
            url: user.url.unwrap_or_else(|| {
                format!("https://lichess.org/@/{}", user.username)
            }),
            display_name: user.profile.as_ref().and_then(|p| p.real_name.clone()),
            avatar_url: None,
            avatar_hash: None,
            bio,
            location: None,
            website: None,
            email: None,
            followers: None,
            following: None,
            joined_at,
            last_active,
            extra: json!({
                "verified": user.verified,
                "links": links,
            }),
            evidence: vec![Evidence {
                source: self.id().to_owned(),
                url: api_url,
                snippet,
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Weak,
        }])
    }
}

impl Lichess {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Lichess {
    fn default() -> Self {
        Self::new()
    }
}
