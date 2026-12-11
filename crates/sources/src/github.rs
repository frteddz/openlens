use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct GhUser {
    login: String,
    name: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    blog: Option<String>,
    email: Option<String>,
    followers: Option<u64>,
    following: Option<u64>,
    created_at: Option<String>,
    avatar_url: Option<String>,
    html_url: Option<String>,
    public_repos: Option<u64>,
}

pub struct GitHub;

#[async_trait]
impl Source for GitHub {
    fn id(&self) -> &'static str {
        "github"
    }

    fn label(&self) -> &'static str {
        "GitHub"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.9
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let api_url = format!("https://api.github.com/users/{}", query.value);
        let response = ctx
            .http
            .get(&api_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .context("github request failed")?;

        if response.status().as_u16() == 404 {
            return Ok(Vec::new());
        }

        let user: GhUser = response
            .error_for_status()
            .context("github returned an error")?
            .json()
            .await
            .context("could not parse github user")?;

        let joined_at = user.created_at.as_deref().and_then(|s| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
        });
        let website = user.blog.filter(|s| !s.is_empty());
        let email = user.email.filter(|s| !s.is_empty());
        let bio = user.bio.filter(|s| !s.is_empty());
        let snippet = bio
            .clone()
            .or_else(|| user.location.clone())
            .or_else(|| Some(format!("{} public repos", user.public_repos.unwrap_or(0))));

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: user.login.clone(),
            url: user.html_url.unwrap_or_else(|| {
                format!("https://github.com/{}", user.login)
            }),
            display_name: user.name,
            avatar_url: user.avatar_url,
            avatar_hash: None,
            bio,
            location: user.location,
            website,
            email,
            followers: user.followers,
            following: user.following,
            joined_at,
            last_active: None,
            extra: json!({ "public_repos": user.public_repos }),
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

impl GitHub {
    pub fn new() -> Self {
        Self
    }
}

impl Default for GitHub {
    fn default() -> Self {
        Self::new()
    }
}
