//! Extra enriched profile sources with public, key-free APIs.
//!
//! These sit alongside the primary API sources and the WhatsMyName sweep. Each
//! one returns real display names, avatars, bios and locations where the
//! platform publishes them.

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;

/// A source backed by an async closure, for compact API adapters.
pub struct ApiSource {
    id: &'static str,
    label: &'static str,
    lookup_fn: Box<
        dyn Fn(Query, Ctx) -> Pin<Box<dyn Future<Output = Result<Vec<Profile>>> + Send>>
            + Send
            + Sync,
    >,
}

#[async_trait]
impl Source for ApiSource {
    fn id(&self) -> &'static str {
        self.id
    }
    fn label(&self) -> &'static str {
        self.label
    }
    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }
    fn trust(&self) -> f32 {
        0.8
    }
    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        (self.lookup_fn)(query.clone(), ctx.clone()).await
    }
}

fn api(
    id: &'static str,
    label: &'static str,
    f: impl Fn(Query, Ctx) -> Pin<Box<dyn Future<Output = Result<Vec<Profile>>> + Send>>
        + Send
        + Sync
        + 'static,
) -> Box<dyn Source> {
    Box::new(ApiSource {
        id,
        label,
        lookup_fn: Box::new(f),
    })
}

async fn get_json<T: DeserializeOwned>(ctx: &Ctx, url: &str) -> Result<Option<T>> {
    let response = ctx
        .http
        .get(url)
        .send()
        .await
        .with_context(|| format!("request failed: {url}"))?;
    if response.status().as_u16() == 404 {
        return Ok(None);
    }
    let response = response
        .error_for_status()
        .with_context(|| format!("source returned an error: {url}"))?;
    Ok(Some(
        response
            .json()
            .await
            .with_context(|| format!("could not parse response: {url}"))?,
    ))
}

#[derive(Deserialize)]
struct DevToUser {
    username: Option<String>,
    name: Option<String>,
    summary: Option<String>,
    location: Option<String>,
    website_url: Option<String>,
    profile_image: Option<String>,
    joined_at: Option<String>,
    github_username: Option<String>,
    twitter_username: Option<String>,
}

#[derive(Deserialize)]
struct CodewarsUser {
    username: Option<String>,
    name: Option<String>,
    clan: Option<String>,
    honor: Option<u64>,
    leaderboard_position: Option<u64>,
    skills: Option<Vec<String>>,
    code_challenges: Option<CodeChallenges>,
    ranks: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CodeChallenges {
    total_authored: Option<u64>,
    total_completed: Option<u64>,
}

#[derive(Deserialize)]
struct VimeoUser {
    id: Option<u64>,
    display_name: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    url: Option<String>,
    profile_url: Option<String>,
    created_on: Option<String>,
    portrait_huge: Option<String>,
    total_videos_uploaded: Option<u64>,
    total_contacts: Option<u64>,
}

#[derive(Deserialize)]
struct SpeedrunUser {
    id: Option<String>,
    names: Option<SpeedrunNames>,
    location: Option<SpeedrunLocation>,
    signup: Option<String>,
    weblink: Option<String>,
    twitch: Option<String>,
    twitter: Option<String>,
    youtube: Option<String>,
    assets: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct SpeedrunNames {
    international: Option<String>,
}

#[derive(Deserialize)]
struct SpeedrunLocation {
    country: Option<SpeedrunCountry>,
}

#[derive(Deserialize)]
struct SpeedrunCountry {
    names: Option<SpeedrunNames>,
    code: Option<String>,
}

#[derive(Deserialize)]
struct ModrinthUser {
    id: Option<String>,
    username: Option<String>,
    name: Option<String>,
    avatar_url: Option<String>,
    bio: Option<String>,
    created: Option<String>,
    email: Option<String>,
}

fn parse_rfc3339(value: Option<&str>) -> Option<DateTime<Utc>> {
    value
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn parse_human_date(value: Option<&str>) -> Option<DateTime<Utc>> {
    let value = value?;
    for format in ["%b %d, %Y", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(date) = chrono::NaiveDateTime::parse_from_str(value, format) {
            return Some(date.and_utc());
        }
        if let Ok(date) = chrono::NaiveDate::parse_from_str(value, format) {
            return Some(date.and_hms_opt(0, 0, 0)?.and_utc());
        }
    }
    parse_rfc3339(Some(value))
}

fn make_profile(
    platform: &str,
    handle: String,
    url: String,
    display_name: Option<String>,
    avatar_url: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    website: Option<String>,
    email: Option<String>,
    joined_at: Option<DateTime<Utc>>,
    extra: serde_json::Value,
    api_url: String,
    confidence: Confidence,
) -> Profile {
    Profile {
        platform: platform.to_owned(),
        handle,
        url,
        display_name,
        avatar_url,
        avatar_hash: None,
        bio,
        location,
        website,
        email,
        followers: None,
        following: None,
        joined_at,
        last_active: None,
        extra,
        evidence: vec![Evidence {
            source: platform.to_owned(),
            url: api_url,
            snippet: Some(format!("Public {platform} profile API")),
            observed_at: Utc::now(),
        }],
        confidence,
    }
}

/// Public API sources not covered by the primary 12 or the generic sweep.
pub fn enriched_sources() -> Vec<Box<dyn Source>> {
    vec![
        api("devto", "DEV", |query, ctx| {
            Box::pin(async move {
                let username = &query.value;
                let api_url = format!("https://dev.to/api/users/by_username?url={username}");
                let Some(user): Option<DevToUser> = get_json(&ctx, &api_url).await? else {
                    return Ok(Vec::new());
                };
                let mut extra = json!({});
                if let Some(gh) = user.github_username.as_deref() {
                    extra["github_username"] = json!(gh);
                }
                if let Some(tw) = user.twitter_username.as_deref() {
                    extra["twitter_username"] = json!(tw);
                }
                Ok(vec![make_profile(
                    "DEV",
                    user.username.unwrap_or_else(|| username.clone()),
                    format!("https://dev.to/{username}"),
                    user.name,
                    user.profile_image,
                    user.summary,
                    user.location,
                    user.website_url,
                    None,
                    parse_human_date(user.joined_at.as_deref()),
                    extra,
                    api_url,
                    Confidence::Medium,
                )])
            })
        }),
        api("codewars", "Codewars", |query, ctx| {
            Box::pin(async move {
                let username = &query.value;
                let api_url = format!("https://www.codewars.com/api/v1/users/{username}");
                let Some(user): Option<CodewarsUser> = get_json(&ctx, &api_url).await? else {
                    return Ok(Vec::new());
                };
                let extra = json!({
                    "honor": user.honor,
                    "clan": user.clan,
                    "leaderboard_position": user.leaderboard_position,
                    "skills": user.skills,
                    "ranks": user.ranks,
                    "challenges_authored": user.code_challenges.as_ref().and_then(|c| c.total_authored),
                    "challenges_completed": user.code_challenges.as_ref().and_then(|c| c.total_completed),
                });
                Ok(vec![make_profile(
                    "Codewars",
                    user.username.unwrap_or_else(|| username.clone()),
                    format!("https://www.codewars.com/users/{username}"),
                    user.name,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    extra,
                    api_url,
                    Confidence::Medium,
                )])
            })
        }),
        api("vimeo", "Vimeo", |query, ctx| {
            Box::pin(async move {
                let username = &query.value;
                let api_url = format!("https://vimeo.com/api/v2/{username}/info.json");
                let Some(user): Option<VimeoUser> = get_json(&ctx, &api_url).await? else {
                    return Ok(Vec::new());
                };
                let extra = json!({
                    "vimeo_id": user.id,
                    "videos_uploaded": user.total_videos_uploaded,
                    "contacts": user.total_contacts,
                    "profile_url": user.profile_url,
                });
                Ok(vec![make_profile(
                    "Vimeo",
                    username.clone(),
                    user.profile_url
                        .unwrap_or_else(|| format!("https://vimeo.com/{username}")),
                    user.display_name,
                    user.portrait_huge,
                    user.bio,
                    user.location,
                    user.url.filter(|u| !u.is_empty()),
                    None,
                    parse_human_date(user.created_on.as_deref()),
                    extra,
                    api_url,
                    Confidence::Medium,
                )])
            })
        }),
        api("speedrun", "Speedrun.com", |query, ctx| {
            Box::pin(async move {
                let username = &query.value;
                let api_url = format!("https://www.speedrun.com/api/v1/users?name={username}");
                let Some(response): Option<serde_json::Value> = get_json(&ctx, &api_url).await? else {
                    return Ok(Vec::new());
                };
                let Some(user) = response
                    .get("data")
                    .and_then(|d| d.as_array())
                    .and_then(|d| d.first())
                    .cloned()
                else {
                    return Ok(Vec::new());
                };
                let user: SpeedrunUser = serde_json::from_value(user)?;
                let country = user
                    .location
                    .as_ref()
                    .and_then(|l| l.country.as_ref())
                    .and_then(|c| c.names.as_ref())
                    .and_then(|n| n.international.clone());
                let extra = json!({
                    "speedrun_id": user.id,
                    "country_code": user.location.as_ref().and_then(|l| l.country.as_ref()).and_then(|c| c.code.clone()),
                    "twitch": user.twitch,
                    "twitter": user.twitter,
                    "youtube": user.youtube,
                    "assets": user.assets,
                });
                let avatar = user
                    .assets
                    .as_ref()
                    .and_then(|a| a.get("icon"))
                    .and_then(|i| i.get("uri"))
                    .and_then(|u| u.as_str())
                    .map(str::to_owned);
                Ok(vec![make_profile(
                    "Speedrun.com",
                    user.names.as_ref().and_then(|n| n.international.clone()).unwrap_or_else(|| username.clone()),
                    user.weblink.unwrap_or_else(|| format!("https://www.speedrun.com/users/{username}")),
                    user.names.as_ref().and_then(|n| n.international.clone()),
                    avatar,
                    None,
                    country,
                    None,
                    None,
                    parse_rfc3339(user.signup.as_deref()),
                    extra,
                    api_url,
                    Confidence::Medium,
                )])
            })
        }),
        api("modrinth", "Modrinth", |query, ctx| {
            Box::pin(async move {
                let username = &query.value;
                let api_url = format!("https://api.modrinth.com/v2/user/{username}");
                let Some(user): Option<ModrinthUser> = get_json(&ctx, &api_url).await? else {
                    return Ok(Vec::new());
                };
                let extra = json!({
                    "modrinth_id": user.id,
                    "role": user.name,
                });
                Ok(vec![make_profile(
                    "Modrinth",
                    user.username.unwrap_or_else(|| username.clone()),
                    format!("https://modrinth.com/user/{username}"),
                    user.name,
                    user.avatar_url,
                    user.bio,
                    None,
                    None,
                    user.email,
                    parse_rfc3339(user.created.as_deref()),
                    extra,
                    api_url,
                    Confidence::Medium,
                )])
            })
        }),
    ]
}
