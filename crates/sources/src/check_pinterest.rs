use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};
use serde_json::Value;

use crate::checker::{profile_for, qencode};

pub struct PinterestCheck;

#[async_trait]
impl Source for PinterestCheck {
    fn id(&self) -> &'static str {
        "pinterest"
    }

    fn label(&self) -> &'static str {
        "Pinterest"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.7
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let email = &query.value;
        let data = format!(
            r#"{{"options": {{"email": "{}"}}, "context": {{}}}}"#,
            email
        );
        let endpoint = format!(
            "https://www.pinterest.com/_ngjs/resource/EmailExistsResource/get/?source_url=%2F&data={}",
            qencode(&data)
        );

        let json: Value = ctx
            .http
            .get(&endpoint)
            .send()
            .await
            .context("pinterest check failed")?
            .error_for_status()
            .context("pinterest check returned an error")?
            .json()
            .await
            .context("could not parse pinterest check")?;

        let data = json.pointer("/resource_response/data");
        // A string containing source_field is their rate limit signal.
        if data.and_then(Value::as_str).is_some_and(|s| s.contains("source_field")) {
            return Ok(Vec::new());
        }

        if data.is_some_and(|v| !v.is_null()) {
            return Ok(vec![profile_for(
                self.id(),
                self.label(),
                email,
                "signup validation",
                &endpoint,
                "email existence resource reports the email as registered",
                serde_json::json!({}),
            )]);
        }

        Ok(Vec::new())
    }
}

impl PinterestCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for PinterestCheck {
    fn default() -> Self {
        Self::new()
    }
}
