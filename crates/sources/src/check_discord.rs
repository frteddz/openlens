use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};
use serde_json::Value;

use crate::checker::{profile_for, random_string};

pub struct DiscordCheck;

#[async_trait]
impl Source for DiscordCheck {
    fn id(&self) -> &'static str {
        "discord"
    }

    fn label(&self) -> &'static str {
        "Discord"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.7
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let email = &query.value;
        let endpoint = "https://discord.com/api/v8/auth/register".to_owned();

        // The register endpoint rejects the request on email collision before
        // any account is created, which is what makes this a safe probe.
        let body = serde_json::json!({
            "fingerprint": "",
            "email": email,
            "username": random_string(20),
            "password": random_string(20),
            "invite": Value::Null,
            "consent": true,
            "date_of_birth": "",
            "gift_code_sku_id": Value::Null,
            "captcha_key": Value::Null,
        });

        let json: Value = ctx
            .http
            .post(&endpoint)
            .header("Content-Type", "application/json")
            .header("Origin", "https://discord.com")
            .json(&body)
            .send()
            .await
            .context("discord check failed")?
            .json()
            .await
            .context("could not parse discord check")?;

        let email_error = json
            .pointer("/errors/email/_errors/0/code")
            .and_then(Value::as_str)
            .unwrap_or("");

        if email_error == "EMAIL_ALREADY_REGISTERED" {
            return Ok(vec![profile_for(
                self.id(),
                self.label(),
                email,
                "signup validation",
                &endpoint,
                "register endpoint reports the email as already registered",
                serde_json::json!({}),
            )]);
        }

        Ok(Vec::new())
    }
}

impl DiscordCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DiscordCheck {
    fn default() -> Self {
        Self::new()
    }
}
