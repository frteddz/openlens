use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};
use serde_json::Value;

use crate::checker::{profile_for, qencode};

pub struct SpotifyCheck;

#[async_trait]
impl Source for SpotifyCheck {
    fn id(&self) -> &'static str {
        "spotify"
    }

    fn label(&self) -> &'static str {
        "Spotify"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.7
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let email = &query.value;
        let endpoint = format!(
            "https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&email={}",
            qencode(email)
        );

        let json: Value = ctx
            .http
            .get(&endpoint)
            .send()
            .await
            .context("spotify check failed")?
            .error_for_status()
            .context("spotify check returned an error")?
            .json()
            .await
            .context("could not parse spotify check")?;

        // Status 1 means the address is free, 20 means it is taken. Anything
        // else is a rate limit or a server complaint, not evidence.
        match json.get("status").and_then(Value::as_i64) {
            Some(20) => Ok(vec![profile_for(
                self.id(),
                self.label(),
                email,
                "signup validation",
                &endpoint,
                "signup validation reports the email as registered",
                serde_json::json!({}),
            )]),
            _ => Ok(Vec::new()),
        }
    }
}

impl SpotifyCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SpotifyCheck {
    fn default() -> Self {
        Self::new()
    }
}
