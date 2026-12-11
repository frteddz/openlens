use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};

use crate::checker::{profile_for, qencode};

pub struct StravaCheck;

#[async_trait]
impl Source for StravaCheck {
    fn id(&self) -> &'static str {
        "strava"
    }

    fn label(&self) -> &'static str {
        "Strava"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.7
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let email = &query.value;
        let signup_page = "https://www.strava.com/register/free?cta=sign-up&element=button&source=website_show";

        let page = ctx
            .http
            .get(signup_page)
            .send()
            .await
            .context("strava check failed")?
            .error_for_status()
            .context("strava signup page returned an error")?
            .text()
            .await
            .context("could not read strava signup page")?;

        // The signup page embeds the CSRF token in a meta tag.
        let token = page
            .split(r#"<meta name="csrf-token" content=""#)
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .context("could not find strava csrf token")?;

        let endpoint = format!(
            "https://www.strava.com/athletes/email_unique?email={}",
            qencode(email)
        );

        let body = ctx
            .http
            .get(&endpoint)
            .header("X-CSRF-Token", token)
            .header("X-Requested-With", "XMLHttpRequest")
            .send()
            .await
            .context("strava availability check failed")?
            .error_for_status()
            .context("strava availability check returned an error")?
            .text()
            .await
            .context("could not read strava availability check")?;

        // "false" means the email is not unique, so an account has it.
        if body.trim() == "false" {
            return Ok(vec![profile_for(
                self.id(),
                self.label(),
                email,
                "signup validation",
                &endpoint,
                "email uniqueness check reports the email as registered",
                serde_json::json!({}),
            )]);
        }

        Ok(Vec::new())
    }
}

impl StravaCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for StravaCheck {
    fn default() -> Self {
        Self::new()
    }
}
