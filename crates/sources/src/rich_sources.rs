use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;

/// A rich data source that delegates lookup to an async closure.
pub struct RichSource {
    id: &'static str,
    label: &'static str,
    supports: &'static [QueryKind],
    trust: f32,
    lookup_fn: Box<dyn Fn(Query, Ctx) -> Pin<Box<dyn Future<Output = Result<Vec<Profile>>> + Send>> + Send + Sync>,
}

#[async_trait]
impl Source for RichSource {
    fn id(&self) -> &'static str {
        self.id
    }

    fn label(&self) -> &'static str {
        self.label
    }

    fn supports(&self) -> &'static [QueryKind] {
        self.supports
    }

    fn trust(&self) -> f32 {
        self.trust
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        (self.lookup_fn)(query.clone(), ctx.clone()).await
    }
}

impl RichSource {
    pub fn new(
        id: &'static str,
        label: &'static str,
        supports: &'static [QueryKind],
        trust: f32,
        lookup_fn: Box<dyn Fn(Query, Ctx) -> Pin<Box<dyn Future<Output = Result<Vec<Profile>>> + Send>> + Send + Sync>,
    ) -> Self {
        Self {
            id,
            label,
            supports,
            trust,
            lookup_fn,
        }
    }
}

/// All rich data sources.
pub fn rich_sources() -> Vec<Box<dyn Source>> {
    vec![
        Box::new(RichSource::new(
            "npm",
            "npm",
            &[QueryKind::Username],
            0.7,
            Box::new(|query, ctx| {
                Box::pin(async move {
                    let username = &query.value;
                    let url = format!("https://registry.npmjs.org/{}", username);
                    let url_clone = url.clone();
                    let response = ctx
                        .http
                        .get(&url)
                        .send()
                        .await
                        .context("npm request failed")?;

                    if response.status().as_u16() == 404 {
                        return Ok(Vec::new());
                    }

                    #[derive(Deserialize)]
                    struct NpmUser {
                        name: Option<String>,
                        email: Option<String>,
                        created: Option<String>,
                        modified: Option<String>,
                        gravatar: Option<String>,
                    }

                    let user: NpmUser = response
                        .error_for_status()
                        .context("npm returned an error")?
                        .json()
                        .await
                        .context("could not parse npm user")?;

                    let created_at = user.created.as_deref().and_then(|s| {
                        DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc))
                    });

                    Ok(vec![Profile {
                        platform: "npm".to_owned(),
                        handle: username.clone(),
                        url: format!("https://www.npmjs.com/{}", username),
                        display_name: user.name,
                        avatar_url: user
                            .gravatar
                            .map(|g| format!("https://gravatar.com/avatar/{}", g)),
                        avatar_hash: None,
                        bio: None,
                        location: None,
                        website: None,
                        email: user.email,
                        followers: None,
                        following: None,
                        joined_at: created_at,
                        last_active: user.modified.as_deref().and_then(|s| {
                            DateTime::parse_from_rfc3339(s)
                                .ok()
                                .map(|d| d.with_timezone(&Utc))
                        }),
                        extra: json!({}),
                        evidence: vec![Evidence {
                            source: "npm".to_owned(),
                            url: url_clone,
                            snippet: Some(format!("npm package/user: {}", username)),
                            observed_at: Utc::now(),
                        }],
                        confidence: Confidence::Weak,
                    }])
                })
            }),
        )),
        Box::new(RichSource::new(
            "pypi",
            "PyPI",
            &[QueryKind::Username],
            0.7,
            Box::new(|query, ctx| {
                Box::pin(async move {
                    let username = &query.value;
                    let url = format!("https://pypi.org/user/{}/", username);
                    let url_clone = url.clone();
                    let response = ctx
                        .http
                        .get(&url)
                        .send()
                        .await
                        .context("PyPI request failed")?;

                    if response.status().as_u16() == 404 {
                        return Ok(Vec::new());
                    }

                    let body = response.text().await.unwrap_or_default();
                    let found = body.contains("user-profile") || body.contains(username);

                    if !found {
                        return Ok(Vec::new());
                    }

                    Ok(vec![Profile {
                        platform: "pypi".to_owned(),
                        handle: username.clone(),
                        url,
                        display_name: None,
                        avatar_url: None,
                        avatar_hash: None,
                        bio: None,
                        location: None,
                        website: None,
                        email: None,
                        followers: None,
                        following: None,
                        joined_at: None,
                        last_active: None,
                        extra: json!({}),
                        evidence: vec![Evidence {
                            source: "pypi".to_owned(),
                            url: url_clone,
                            snippet: Some(format!("PyPI user: {}", username)),
                            observed_at: Utc::now(),
                        }],
                        confidence: Confidence::Weak,
                    }])
                })
            }),
        )),
        Box::new(RichSource::new(
            "dockerhub",
            "Docker Hub",
            &[QueryKind::Username],
            0.7,
            Box::new(|query, ctx| {
                Box::pin(async move {
                    let username = &query.value;
                    let url = format!("https://hub.docker.com/v2/users/{}/", username);
                    let url_clone = url.clone();
                    let response = ctx
                        .http
                        .get(&url)
                        .send()
                        .await
                        .context("Docker Hub request failed")?;

                    if response.status().as_u16() == 404 {
                        return Ok(Vec::new());
                    }

                    #[derive(Deserialize)]
                    struct DockerUser {
                        username: Option<String>,
                        name: Option<String>,
                        url: Option<String>,
                    }

                    let user: DockerUser = response
                        .error_for_status()
                        .context("Docker Hub returned an error")?
                        .json()
                        .await
                        .context("could not parse Docker Hub user")?;

                    Ok(vec![Profile {
                        platform: "dockerhub".to_owned(),
                        handle: user.username.unwrap_or_else(|| username.clone()),
                        url: user
                            .url
                            .unwrap_or_else(|| format!("https://hub.docker.com/u/{}", username)),
                        display_name: user.name,
                        avatar_url: None,
                        avatar_hash: None,
                        bio: None,
                        location: None,
                        website: None,
                        email: None,
                        followers: None,
                        following: None,
                        joined_at: None,
                        last_active: None,
                        extra: json!({}),
                        evidence: vec![Evidence {
                            source: "dockerhub".to_owned(),
                            url: url_clone,
                            snippet: Some(format!("Docker Hub user: {}", username)),
                            observed_at: Utc::now(),
                        }],
                        confidence: Confidence::Weak,
                    }])
                })
            }),
        )),
        Box::new(RichSource::new(
            "stackoverflow",
            "Stack Exchange",
            &[QueryKind::Username],
            0.8,
            Box::new(|query, ctx| {
                Box::pin(async move {
                    let username = &query.value;
                    let url = format!(
                        "https://api.stackexchange.com/2.3/users?inname={}&site=stackoverflow&filter=withbody",
                        username
                    );
                    let response = ctx
                        .http
                        .get(&url)
                        .send()
                        .await
                        .context("Stack Exchange request failed")?;

                    #[derive(Deserialize)]
                    struct SeResponse {
                        items: Vec<SeUser>,
                    }

                    #[derive(Deserialize)]
                    struct SeUser {
                        account_id: Option<u64>,
                        display_name: Option<String>,
                        profile_image: Option<String>,
                        link: Option<String>,
                        location: Option<String>,
                        website_url: Option<String>,
                        reputation: Option<u64>,
                        creation_date: Option<u64>,
                        last_access_date: Option<u64>,
                    }

                    let data: SeResponse = response
                        .error_for_status()
                        .context("Stack Exchange returned an error")?
                        .json()
                        .await
                        .context("could not parse Stack Exchange response")?;

                    if data.items.is_empty() {
                        return Ok(Vec::new());
                    }

                    let user = &data.items[0];

                    let joined_at = user.creation_date.and_then(|ts| {
                        DateTime::from_timestamp(ts as i64, 0)
                            .map(|d| d.with_timezone(&Utc))
                    });
                    let last_active = user.last_access_date.and_then(|ts| {
                        DateTime::from_timestamp(ts as i64, 0)
                            .map(|d| d.with_timezone(&Utc))
                    });

                    Ok(vec![Profile {
                        platform: "stackexchange".to_owned(),
                        handle: user
                            .display_name
                            .clone()
                            .unwrap_or_else(|| username.clone()),
                        url: user.link.clone().unwrap_or_else(|| {
                            format!(
                                "https://stackoverflow.com/users/{}",
                                user.account_id.unwrap_or(0)
                            )
                        }),
                        display_name: user.display_name.clone(),
                        avatar_url: user.profile_image.clone(),
                        avatar_hash: None,
                        bio: None,
                        location: user.location.clone(),
                        website: user.website_url.clone(),
                        email: None,
                        followers: None,
                        following: None,
                        joined_at,
                        last_active,
                        extra: json!({
                            "reputation": user.reputation,
                            "account_id": user.account_id
                        }),
                        evidence: vec![Evidence {
                            source: "stackexchange".to_owned(),
                            url: url.clone(),
                            snippet: Some(format!("Stack Overflow user: {}", username)),
                            observed_at: Utc::now(),
                        }],
                        confidence: Confidence::Medium,
                    }])
                })
            }),
        )),
        Box::new(RichSource::new(
            "reddit",
            "Reddit",
            &[QueryKind::Username],
            0.6,
            Box::new(|query, ctx| {
                Box::pin(async move {
                    let username = &query.value;
                    let url = format!("https://www.reddit.com/user/{}/about.json", username);
                    let url_clone = url.clone();
                    let response = ctx
                        .http
                        .get(&url)
                        .header("User-Agent", "openlens/0.1.0")
                        .send()
                        .await
                        .context("Reddit request failed")?;

                    if response.status().as_u16() == 404 {
                        return Ok(Vec::new());
                    }

                    #[derive(Deserialize)]
                    struct RedditResponse {
                        data: RedditUser,
                    }

                    #[derive(Deserialize)]
                    struct RedditUser {
                        name: Option<String>,
                        display_name: Option<String>,
                        created_utc: Option<f64>,
                        icon_img: Option<String>,
                    }

                    let data: RedditResponse = response
                        .error_for_status()
                        .context("Reddit returned an error")?
                        .json()
                        .await
                        .context("could not parse Reddit response")?;

                    let created_at = data.data.created_utc.and_then(|ts| {
                        DateTime::from_timestamp(ts as i64, 0)
                            .map(|d| d.with_timezone(&Utc))
                    });

                    Ok(vec![Profile {
                        platform: "reddit".to_owned(),
                        handle: data.data.name.clone().unwrap_or_else(|| username.clone()),
                        url: format!("https://www.reddit.com/user/{}", username),
                        display_name: data.data.display_name,
                        avatar_url: data.data.icon_img,
                        avatar_hash: None,
                        bio: None,
                        location: None,
                        website: None,
                        email: None,
                        followers: None,
                        following: None,
                        joined_at: created_at,
                        last_active: None,
                        extra: json!({}),
                        evidence: vec![Evidence {
                            source: "reddit".to_owned(),
                            url: url_clone,
                            snippet: Some(format!("Reddit user: {}", username)),
                            observed_at: Utc::now(),
                        }],
                        confidence: Confidence::Weak,
                    }])
                })
            }),
        )),
        Box::new(RichSource::new(
            "keybase",
            "Keybase",
            &[QueryKind::Username],
            0.8,
            Box::new(|query, ctx| {
                Box::pin(async move {
                    let username = &query.value;
                    let url = format!(
                        "https://keybase.io/_/api/1.0/user/exists.json?username={}",
                        username
                    );
                    let url_clone = url.clone();
                    let response = ctx
                        .http
                        .get(&url)
                        .send()
                        .await
                        .context("Keybase request failed")?;

                    if response.status().as_u16() == 404 {
                        return Ok(Vec::new());
                    }

                    #[derive(Deserialize)]
                    struct KeybaseResponse {
                        code: Option<i64>,
                        error: Option<String>,
                        them: Option<KeybaseUser>,
                    }

                    #[derive(Deserialize)]
                    struct KeybaseUser {
                        username: Option<String>,
                        profile_url: Option<String>,
                    }

                    let data: KeybaseResponse = response
                        .error_for_status()
                        .context("Keybase returned an error")?
                        .json()
                        .await
                        .context("could not parse Keybase response")?;

                    if data.code != Some(200) || data.error.is_some() {
                        return Ok(Vec::new());
                    }

                    let user = data
                        .them
                        .ok_or_else(|| anyhow::anyhow!("Keybase user not found"))?;

                    Ok(vec![Profile {
                        platform: "keybase".to_owned(),
                        handle: user.username.clone().unwrap_or_else(|| username.clone()),
                        url: user
                            .profile_url
                            .clone()
                            .unwrap_or_else(|| format!("https://keybase.io/{}", username)),
                        display_name: None,
                        avatar_url: None,
                        avatar_hash: None,
                        bio: None,
                        location: None,
                        website: None,
                        email: None,
                        followers: None,
                        following: None,
                        joined_at: None,
                        last_active: None,
                        extra: json!({}),
                        evidence: vec![Evidence {
                            source: "keybase".to_owned(),
                            url: url_clone,
                            snippet: Some(format!("Keybase user: {}", username)),
                            observed_at: Utc::now(),
                        }],
                        confidence: Confidence::Medium,
                    }])
                })
            }),
        )),
    ]
}