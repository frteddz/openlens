use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

use crate::helper::get_json;

#[derive(Debug, Deserialize)]
struct Wrapper {
    user: CrateUser,
}

#[derive(Debug, Deserialize)]
struct CrateUser {
    login: String,
    name: Option<String>,
    avatar: Option<String>,
    url: Option<String>,
    created_at: Option<String>,
}

pub struct CratesIo;

#[async_trait]
impl Source for CratesIo {
    fn id(&self) -> &'static str {
        "cratesio"
    }

    fn label(&self) -> &'static str {
        "crates.io"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.8
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let api_url = format!("https://crates.io/api/v1/users/{}", query.value);
        let wrapper: Option<Wrapper> = get_json(ctx, &api_url).await?;

        let Some(wrapper) = wrapper else {
            return Ok(Vec::new());
        };
        let user = wrapper.user;

        let joined_at = user.created_at.as_deref().and_then(|s| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
        });

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: user.login.clone(),
            url: format!("https://crates.io/users/{}", user.login),
            display_name: user.name,
            avatar_url: user.avatar,
            avatar_hash: None,
            bio: None,
            location: None,
            website: user.url.filter(|s| !s.is_empty()),
            email: None,
            followers: None,
            following: None,
            joined_at,
            last_active: None,
            extra: json!({}),
            evidence: vec![Evidence {
                source: self.id().to_owned(),
                url: api_url,
                snippet: Some("crates.io user profile".to_owned()),
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Weak,
        }])
    }
}

impl CratesIo {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CratesIo {
    fn default() -> Self {
        Self::new()
    }
}
