use anyhow::Result;
use async_trait::async_trait;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use hex;
use md5::{Digest, Md5};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct Wrapper {
    #[serde(default)]
    entry: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    hash: Option<String>,
    preferred_username: Option<String>,
    display_name: Option<String>,
    about_me: Option<String>,
    current_location: Option<String>,
    thumbnail_url: Option<String>,
    profile_url: Option<String>,
    #[serde(default)]
    accounts: Vec<Account>,
}

#[derive(Debug, Deserialize)]
struct Account {
    url: Option<String>,
    #[serde(rename = "shortname")]
    shortname: Option<String>,
}

pub struct Gravatar;

#[async_trait]
impl Source for Gravatar {
    fn id(&self) -> &'static str {
        "gravatar"
    }

    fn label(&self) -> &'static str {
        "Gravatar"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.9
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let mut hasher = Md5::new();
        hasher.update(query.value.trim().to_lowercase());
        let hash = hex::encode(hasher.finalize());

        let api_url = format!("https://www.gravatar.com/{hash}.json");
        let wrapper: Option<Wrapper> = crate::helper::get_json(ctx, &api_url).await?;

        let Some(entry) = wrapper.and_then(|w| w.entry.into_iter().next()) else {
            return Ok(Vec::new());
        };

        let username = entry.preferred_username.unwrap_or_else(|| hash.clone());
        let profile_url = entry
            .profile_url
            .clone()
            .unwrap_or_else(|| format!("https://gravatar.com/{username}"));
        let bio = entry.about_me.filter(|s| !s.is_empty());

        // Gravatar hands us linked accounts for free, which is the strongest
        // identity signal we get from an email query.
        let accounts: Vec<_> = entry
            .accounts
            .iter()
            .filter_map(|a| {
                Some(json!({
                    "platform": a.shortname.clone()?,
                    "url": a.url.clone()?,
                }))
            })
            .collect();

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: username,
            url: profile_url,
            display_name: entry.display_name,
            avatar_url: entry.thumbnail_url,
            avatar_hash: entry.hash,
            bio: bio.clone(),
            location: entry.current_location,
            website: None,
            email: Some(query.value.clone()),
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({ "accounts": accounts }),
            evidence: vec![Evidence {
                source: self.id().to_owned(),
                url: api_url,
                snippet: bio,
                observed_at: chrono::Utc::now(),
            }],
            confidence: Confidence::Medium,
        }])
    }
}

impl Gravatar {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Gravatar {
    fn default() -> Self {
        Self::new()
    }
}
