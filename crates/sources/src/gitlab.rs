use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

use crate::helper::get_json;

#[derive(Debug, Deserialize)]
struct GlUser {
    username: String,
    name: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    public_email: Option<String>,
    web_url: Option<String>,
    avatar_url: Option<String>,
    created_at: Option<String>,
}

pub struct GitLab;

#[async_trait]
impl Source for GitLab {
    fn id(&self) -> &'static str {
        "gitlab"
    }

    fn label(&self) -> &'static str {
        "GitLab"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.8
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let api_url = format!(
            "https://gitlab.com/api/v4/users?username={}",
            query.value
        );
        let users: Option<Vec<GlUser>> = get_json(ctx, &api_url).await?;

        let Some(users) = users else {
            return Ok(Vec::new());
        };

        Ok(users
            .into_iter()
            .take(1)
            .map(|user| {
                let joined_at = user.created_at.as_deref().and_then(|s| {
                    DateTime::parse_from_rfc3339(s)
                        .ok()
                        .map(|d| d.with_timezone(&Utc))
                });
                let bio = user.bio.filter(|s| !s.is_empty());
                let email = user.public_email.filter(|s| !s.is_empty());
                let snippet = bio.clone().or_else(|| user.location.clone());

                Profile {
                    platform: self.id().to_owned(),
                    handle: user.username.clone(),
                    url: user.web_url.unwrap_or_else(|| {
                        format!("https://gitlab.com/{}", user.username)
                    }),
                    display_name: user.name,
                    avatar_url: user.avatar_url,
                    avatar_hash: None,
                    bio,
                    location: user.location,
                    website: None,
                    email,
                    followers: None,
                    following: None,
                    joined_at,
                    last_active: None,
                    extra: json!({}),
                    evidence: vec![Evidence {
                        source: self.id().to_owned(),
                        url: api_url.clone(),
                        snippet,
                        observed_at: Utc::now(),
                    }],
                    confidence: Confidence::Weak,
                }
            })
            .collect())
    }
}

impl GitLab {
    pub fn new() -> Self {
        Self
    }
}

impl Default for GitLab {
    fn default() -> Self {
        Self::new()
    }
}
