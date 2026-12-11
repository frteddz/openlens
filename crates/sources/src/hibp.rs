use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source, SourceMode};
use serde_json::json;

/// Have I Been Pwned: checks which breaches an email appeared in.
/// Requires an API key from haveibeenpwned.com (free tier available).
pub struct HIBP;

#[async_trait]
impl Source for HIBP {
    fn id(&self) -> &'static str {
        "hibp"
    }

    fn label(&self) -> &'static str {
        "Have I Been Pwned"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.9
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let Ok(api_key) = std::env::var("OPENLENS_HIBP_API_KEY") else {
            return Ok(Vec::new());
        };
        if api_key.trim().is_empty() {
            return Ok(Vec::new());
        }
        let email = &query.value;
        let encoded = urlencoding::encode(email);
        let url = format!(
            "https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}?truncateResponse=false"
        );

        let response = ctx
            .http
            .get(&url)
            .header("User-Agent", "openlens")
            .header("hibp-api-key", api_key.trim())
            .send()
            .await;

        let Ok(response) = response else {
            return Ok(Vec::new());
        };

        if response.status().as_u16() == 404 {
            return Ok(Vec::new());
        }

        if !response.status().is_success() {
            // No API key or rate limited — skip silently
            return Ok(Vec::new());
        }

        let breaches: Vec<serde_json::Value> = response
            .json()
            .await
            .context("could not parse HIBP response")?;

        if breaches.is_empty() {
            return Ok(Vec::new());
        }

        let breach_names: Vec<String> = breaches
            .iter()
            .filter_map(|b| b.get("Name").and_then(|n| n.as_str()).map(|s| s.to_owned()))
            .collect();

        let breach_dates: Vec<String> = breaches
            .iter()
            .filter_map(|b| b.get("BreachDate").and_then(|d| d.as_str()).map(|s| s.to_owned()))
            .collect();

        Ok(vec![Profile {
            platform: "hibp".to_owned(),
            handle: email.clone(),
            url: format!("https://haveibeenpwned.com/account/{}", email),
            display_name: None,
            avatar_url: None,
            avatar_hash: None,
            bio: Some(format!(
                "Appeared in {} breach(es): {}",
                breach_names.len(),
                breach_names.join(", ")
            )),
            location: None,
            website: None,
            email: Some(email.clone()),
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "breaches": breach_names,
                "breach_dates": breach_dates
            }),
            evidence: vec![Evidence {
                source: "hibp".to_owned(),
                url,
                snippet: Some(format!("Found in {} breach(es)", breach_names.len())),
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Strong,
        }])
    }

    fn mode(&self) -> SourceMode {
        SourceMode::Automatic
    }
}

impl HIBP {
    pub fn new() -> Self {
        Self
    }
}

impl Default for HIBP {
    fn default() -> Self {
        Self::new()
    }
}