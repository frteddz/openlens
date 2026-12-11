use anyhow::Result;
use async_trait::async_trait;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct IpWhois {
    ip: String,
    success: bool,
    #[serde(default)]
    message: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    connection: Option<Connection>,
}

#[derive(Debug, Deserialize)]
struct Connection {
    asn: Option<i64>,
    org: Option<String>,
    isp: Option<String>,
}

pub struct IpLookup;

#[async_trait]
impl Source for IpLookup {
    fn id(&self) -> &'static str {
        "ipwhois"
    }

    fn label(&self) -> &'static str {
        "IP Lookup"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Ip]
    }

    fn trust(&self) -> f32 {
        0.7
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let api_url = format!("https://ipwho.is/{}", query.value);
        let info: Option<IpWhois> = crate::helper::get_json(ctx, &api_url).await?;

        let Some(info) = info else {
            return Ok(Vec::new());
        };
        if !info.success {
            anyhow::bail!(
                "ip lookup failed: {}",
                info.message.unwrap_or_else(|| "unknown".to_owned())
            );
        }

        let connection = info.connection.unwrap_or(Connection {
            asn: None,
            org: None,
            isp: None,
        });
        let snippet = connection.org.clone().or_else(|| info.country.clone());

        Ok(vec![Profile {
            platform: self.id().to_owned(),
            handle: info.ip,
            url: api_url.clone(),
            display_name: None,
            avatar_url: None,
            avatar_hash: None,
            bio: None,
            location: {
                let parts: Vec<&str> = [info.city.as_deref(), info.region.as_deref(), info.country.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect();
                if parts.is_empty() { None } else { Some(parts.join(", ")) }
            },
            website: None,
            email: None,
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "asn": connection.asn,
                "org": connection.org,
                "isp": connection.isp,
                "latitude": info.latitude,
                "longitude": info.longitude,
            }),
            evidence: vec![Evidence {
                source: self.id().to_owned(),
                url: api_url,
                snippet,
                observed_at: chrono::Utc::now(),
            }],
            confidence: Confidence::Medium,
        }])
    }
}

impl IpLookup {
    pub fn new() -> Self {
        Self
    }
}

impl Default for IpLookup {
    fn default() -> Self {
        Self::new()
    }
}
