use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};
use serde_json::Value;

use crate::checker::{profile_for, qencode};

pub struct TwitterCheck;

#[async_trait]
impl Source for TwitterCheck {
    fn id(&self) -> &'static str {
        "twitter"
    }

    fn label(&self) -> &'static str {
        "X / Twitter"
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
            "https://api.twitter.com/i/users/email_available.json?email={}",
            qencode(email)
        );

        let json: Value = ctx
            .http
            .get(&endpoint)
            .send()
            .await
            .context("twitter check failed")?
            .error_for_status()
            .context("twitter check returned an error")?
            .json()
            .await
            .context("could not parse twitter check")?;

        if json.get("taken").and_then(Value::as_bool) == Some(true) {
            return Ok(vec![profile_for(
                self.id(),
                self.label(),
                email,
                "signup availability",
                &endpoint,
                "availability endpoint reports the email as taken",
                serde_json::json!({}),
            )]);
        }

        Ok(Vec::new())
    }
}

impl TwitterCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TwitterCheck {
    fn default() -> Self {
        Self::new()
    }
}
