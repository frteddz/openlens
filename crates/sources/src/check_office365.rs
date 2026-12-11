use anyhow::{Context, Result};
use async_trait::async_trait;
use openlens_core::{Ctx, Profile, Query, QueryKind, Source};
use reqwest::redirect::Policy;
use std::sync::OnceLock;

use crate::checker::{profile_for, random_string};

pub struct Office365Check;

fn no_redirect_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .expect("failed to build redirect-free client")
    })
}

#[async_trait]
impl Source for Office365Check {
    fn id(&self) -> &'static str {
        "office365"
    }

    fn label(&self) -> &'static str {
        "Office 365"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.7
    }

    async fn lookup(&self, query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        let email = &query.value;
        let user_agent = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.12026; Pro)";
        let client = no_redirect_client();

        let probe = |address: &str| {
            let url = format!(
                "https://outlook.office365.com/autodiscover/autodiscover.json/v1.0/{address}?Protocol=Autodiscoverv1"
            );
            client
                .get(&url)
                .header("User-Agent", user_agent)
                .header("Accept", "application/json")
                .send()
            };

        // A garbage local part proves the tenant answers for this domain. If
        // it does, a 200 for the real address means a live mailbox.
        let decoy = format!("{}@{}", random_string(30), email.split('@').nth(1).unwrap_or("invalid"));
        let decoy_ok = matches!(probe(&decoy).await, Ok(r) if r.status().as_u16() == 200);
        if decoy_ok {
            return Ok(Vec::new());
        }

        let response = probe(email)
            .await
            .context("office365 check failed")?;

        if response.status().as_u16() == 200 {
            let endpoint = format!(
                "https://outlook.office365.com/autodiscover/autodiscover.json/v1.0/{}?Protocol=Autodiscoverv1",
                email
            );
            return Ok(vec![profile_for(
                self.id(),
                self.label(),
                email,
                "autodiscover",
                &endpoint,
                "autodiscover resolves a mailbox for this address",
                serde_json::json!({}),
            )]);
        }

        Ok(Vec::new())
    }
}

impl Office365Check {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Office365Check {
    fn default() -> Self {
        Self::new()
    }
}
