use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct HnUser {
    username: String,
    #[serde(default)]
    about: Option<String>,
    karma: Option<i64>,
}

pub struct HackerNews;

#[async_trait]
impl Source for HackerNews {
    fn id(&self) -> &'static str {
        "hackernews"
    }

    fn label(&self) -> &'static str {
        "Hacker News"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.85
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let api_url = format!(
            "https://hn.algolia.com/api/v1/users/{}",
            query.value
        );
        let response = ctx
            .http
            .get(&api_url)
            .send()
            .await
            .context("hacker news request failed")?;

        // Algolia answers 404 for a handle it has never seen. That is a normal
        // miss, not a connector failure.
        if response.status().as_u16() == 404 {
            return Ok(Vec::new());
        }

        let user: HnUser = response
            .error_for_status()
            .context("hacker news returned an error")?
            .json()
            .await
            .context("could not parse hacker news user")?;

        let bio = user.about.filter(|s| !s.is_empty());
        let snippet = bio
            .clone()
            .or_else(|| user.karma.map(|k| format!("{} karma", k)));
        let profile_url = format!(
            "https://news.ycombinator.com/user?id={}",
            user.username
        );

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: user.username.clone(),
            url: profile_url,
            display_name: None,
            avatar_url: None,
            avatar_hash: None,
            bio,
            location: None,
            website: None,
            email: None,
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({ "karma": user.karma }),
            evidence: vec![Evidence {
                source: self.id().to_owned(),
                url: api_url,
                snippet,
                observed_at: Utc::now(),
            }],
            // A bare handle match is weak until something corroborates it.
            confidence: Confidence::Weak,
        }])
    }
}

impl HackerNews {
    pub fn new() -> Self {
        Self
    }
}

impl Default for HackerNews {
    fn default() -> Self {
        Self::new()
    }
}

