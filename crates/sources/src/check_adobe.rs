use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};
use serde_json::{json, Value};

use crate::checker::profile_for;

pub struct AdobeCheck;

#[async_trait]
impl Source for AdobeCheck {
    fn id(&self) -> &'static str {
        "adobe"
    }

    fn label(&self) -> &'static str {
        "Adobe"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.7
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let email = &query.value;
        let endpoint = "https://auth.services.adobe.com/signin/v1/authenticationstate".to_owned();

        let response = ctx
            .http
            .post(&endpoint)
            .header("X-IMS-CLIENTID", "adobedotcom2")
            .header("Origin", "https://auth.services.adobe.com")
            .json(&json!({ "username": email, "accountType": "individual" }))
            .send()
            .await
            .context("adobe check failed")?;

        let state_header = response
            .headers()
            .get("x-ims-authentication-state-encrypted")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_owned());
        let json: Value = response
            .json()
            .await
            .context("could not parse adobe authentication state")?;

        // An errorCode here means Adobe does not know this address at all.
        if json.get("errorCode").is_some() {
            return Ok(Vec::new());
        }

        let mut extra = json!({});
        if let Some(state) = state_header {
            if let Ok(challenges) = ctx
                .http
                .get("https://auth.services.adobe.com/signin/v2/challenges?purpose=passwordRecovery")
                .header("X-IMS-CLIENTID", "adobedotcom2")
                .header("X-IMS-Authentication-State-Encrypted", state)
                .send()
                .await
            {
                if let Ok(challenges) = challenges.json::<Value>().await {
                    extra = json!({
                        "recovery_email": challenges.get("secondaryEmail"),
                        "recovery_phone": challenges.get("securityPhoneNumber"),
                    });
                }
            }
        }

        Ok(vec![profile_for(
            self.id(),
            self.label(),
            email,
            "recovery flow",
            &endpoint,
            "account recovery accepts the email as an existing Adobe ID",
            extra,
        )])
    }
}

impl AdobeCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AdobeCheck {
    fn default() -> Self {
        Self::new()
    }
}
