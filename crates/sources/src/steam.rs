use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use quick_xml::de::from_str;
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct SteamXml {
    #[serde(rename = "steamID64")]
    steam_id64: Option<String>,
    #[serde(rename = "steamID")]
    steam_id: Option<String>,
    #[serde(rename = "customURL")]
    custom_url: Option<String>,
    #[serde(rename = "avatarFull")]
    avatar_full: Option<String>,
    #[serde(rename = "onlineState")]
    online_state: Option<String>,
    #[serde(rename = "location")]
    location: Option<String>,
    #[serde(rename = "memberSince")]
    member_since: Option<String>,
    error: Option<String>,
}

pub struct Steam;

#[async_trait]
impl Source for Steam {
    fn id(&self) -> &'static str {
        "steam"
    }

    fn label(&self) -> &'static str {
        "Steam"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.8
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let vanity = query.value.trim_start_matches('/');
        let api_url = format!("https://steamcommunity.com/id/{vanity}/?xml=1");

        let response = ctx
            .http
            .get(&api_url)
            .send()
            .await
            .context("steam request failed")?;
        let body = response
            .error_for_status()
            .context("steam returned an error")?
            .text()
            .await
            .context("could not read steam response")?;

        let parsed: SteamXml = from_str(&body).context("could not parse steam xml")?;
        if parsed.error.is_some() || parsed.steam_id64.is_none() {
            return Ok(Vec::new());
        }

        let handle = parsed
            .custom_url
            .clone()
            .or_else(|| Some(vanity.to_owned()))
            .unwrap_or_default();

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle,
            url: format!("https://steamcommunity.com/id/{vanity}/"),
            display_name: parsed.steam_id,
            avatar_url: parsed.avatar_full,
            avatar_hash: None,
            bio: None,
            location: parsed.location,
            website: None,
            email: None,
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "steam_id64": parsed.steam_id64,
                "online_state": parsed.online_state,
                "member_since": parsed.member_since,
            }),
            evidence: vec![Evidence {
                source: self.id().to_owned(),
                url: api_url,
                snippet: None,
                observed_at: chrono::Utc::now(),
            }],
            confidence: Confidence::Weak,
        }])
    }
}

impl Steam {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Steam {
    fn default() -> Self {
        Self::new()
    }
}
