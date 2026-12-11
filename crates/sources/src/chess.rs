use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

use crate::helper::get_json;

#[derive(Debug, Deserialize)]
struct ChessUser {
    username: String,
    name: Option<String>,
    avatar: Option<String>,
    url: Option<String>,
    followers: Option<u64>,
    location: Option<String>,
    title: Option<String>,
    twitch_url: Option<String>,
    country: Option<String>,
    joined: Option<i64>,
    last_online: Option<i64>,
    verified: Option<bool>,
}

pub struct ChessCom;

#[async_trait]
impl Source for ChessCom {
    fn id(&self) -> &'static str {
        "chesscom"
    }

    fn label(&self) -> &'static str {
        "Chess.com"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.85
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let api_url = format!("https://api.chess.com/pub/player/{}", query.value);
        let user: Option<ChessUser> = get_json(ctx, &api_url).await?;

        let Some(user) = user else {
            return Ok(Vec::new());
        };

        let joined_at = user.joined.and_then(|s| DateTime::from_timestamp(s, 0));
        let last_active = user.last_online.and_then(|s| DateTime::from_timestamp(s, 0));
        let snippet = user.title.clone().or_else(|| user.location.clone());

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: user.username.clone(),
            url: user.url.unwrap_or_else(|| {
                format!("https://www.chess.com/member/{}", user.username)
            }),
            display_name: user.name,
            avatar_url: user.avatar,
            avatar_hash: None,
            bio: None,
            location: user.location,
            website: user.twitch_url,
            email: None,
            followers: user.followers,
            following: None,
            joined_at,
            last_active,
            extra: json!({
                "title": user.title,
                "country": user.country,
                "verified": user.verified,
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

impl ChessCom {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ChessCom {
    fn default() -> Self {
        Self::new()
    }
}
