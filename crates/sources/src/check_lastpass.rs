use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};

use crate::checker::{profile_for, qencode};

pub struct LastPassCheck;

#[async_trait]
impl Source for LastPassCheck {
    fn id(&self) -> &'static str {
        "lastpass"
    }

    fn label(&self) -> &'static str {
        "LastPass"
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
            "https://lastpass.com/create_account.php?check=avail&skipcontent=1&mistype=1&username={}",
            qencode(email)
        );

        let body = ctx
            .http
            .get(&endpoint)
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Referer", "https://lastpass.com/")
            .send()
            .await
            .context("lastpass check failed")?
            .error_for_status()
            .context("lastpass check returned an error")?
            .text()
            .await
            .context("could not read lastpass check")?;

        // "no" means the username is taken, "ok" means it is free.
        if body.trim() == "no" {
            return Ok(vec![profile_for(
                self.id(),
                self.label(),
                email,
                "username availability",
                &endpoint,
                "availability check reports the email as registered",
                serde_json::json!({}),
            )]);
        }

        Ok(Vec::new())
    }
}

impl LastPassCheck {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LastPassCheck {
    fn default() -> Self {
        Self::new()
    }
}
