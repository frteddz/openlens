#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use reqwest::Client;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

/// IANA RDAP bootstrap: maps TLDs to their registry RDAP base URLs, so
/// lookups hit the authoritative server directly instead of the (flaky)
/// rdap.org redirector. Fetched once per process.
static BOOTSTRAP: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();

async fn rdap_base_urls(client: &Client, tld: &str) -> Vec<String> {
    if let Some(map) = BOOTSTRAP.get() {
        return map.get(tld).cloned().unwrap_or_default();
    }
    let Ok(resp) = client
        .get("https://data.iana.org/rdap/dns.json")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(data) = resp.json::<Value>().await else {
        return Vec::new();
    };
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(services) = data.get("services").and_then(Value::as_array) {
        for entry in services {
            let (Some(tlds), Some(urls)) = (
                entry
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(Value::as_array),
                entry.get(1).and_then(Value::as_array),
            ) else {
                continue;
            };
            let urls: Vec<String> = urls
                .iter()
                .filter_map(Value::as_str)
                .map(|u| {
                    if u.ends_with('/') {
                        u.to_owned()
                    } else {
                        format!("{u}/")
                    }
                })
                .collect();
            for tld in tlds.iter().filter_map(Value::as_str) {
                map.entry(tld.to_ascii_lowercase())
                    .or_default()
                    .extend(urls.iter().cloned());
            }
        }
    }
    let _ = BOOTSTRAP.set(map);
    BOOTSTRAP
        .get()
        .and_then(|m| m.get(tld))
        .cloned()
        .unwrap_or_default()
}

/// Domain registration lookups via RDAP — the modern, key-free successor to
/// WHOIS. Registrant name/contact, registration and expiry dates, nameservers.
///
/// `https://rdap.org/domain/{domain}` redirects to the responsible registry's
/// RDAP endpoint, so every gTLD/ccTLD that publishes RDAP works with one URL.
pub struct DomainLookup {
    id: &'static str,
    label: &'static str,
    client: Client,
}

impl DomainLookup {
    pub fn new(id: &'static str, label: &'static str) -> Self {
        Self {
            id,
            label,
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .user_agent("OpenLens/0.1 (OSINT research)")
                .build()
                .unwrap(),
        }
    }

    async fn rdap_lookup(&self, domain: &str) -> Option<Value> {
        let tld = domain.rsplit('.').next()?;
        let mut urls = rdap_base_urls(&self.client, tld).await;
        // rdap.org redirects to the right registry for everything it knows.
        urls.push("https://rdap.org/domain/".to_owned());
        for base in urls {
            let url = if base.ends_with("domain/") || base.ends_with("/domain/") {
                format!("{base}{domain}")
            } else {
                format!("{base}domain/{domain}")
            };
            let Ok(resp) = self.client.get(&url).send().await else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            if let Ok(data) = resp.json::<Value>().await {
                return Some(data);
            }
        }
        None
    }

    async fn wayback_lookup(&self, domain: &str) -> Option<String> {
        let url = format!("https://archive.org/wayback/available?url={domain}");
        let resp: Value = self.client.get(&url).send().await.ok()?.json().await.ok()?;
        resp.pointer("/archived_snapshots/closest/url")
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// Extract a profile from an RDAP domain response. The registrant entity
    /// (role `registrant`) carries a vCard with name, email, phone, address.
    pub fn parse_rdap(data: &Value, domain: &str) -> Vec<Profile> {
        let event_date = |action: &str| {
            data.get("events")
                .and_then(Value::as_array)
                .and_then(|events| {
                    events.iter().find(|e| {
                        e.get("eventAction").and_then(Value::as_str) == Some(action)
                    })
                })
                .and_then(|e| e.get("eventDate"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let created_date = event_date("registration");
        let expires_date = event_date("expiration");

        let mut registrant_name = None;
        let mut registrant_email = None;
        let mut registrant_phone = None;
        let mut registrant_address = None;

        for entity in data
            .get("entities")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let roles = entity.get("roles").and_then(Value::as_array);
            let is_registrant = roles
                .map(|r| r.iter().any(|v| v.as_str() == Some("registrant")))
                .unwrap_or(false);
            if !is_registrant {
                continue;
            }
            if let Some((_, fields)) = entity
                .get("vcardArray")
                .and_then(|v| v.as_array())
                .and_then(|a| a.get(1))
                .and_then(Value::as_array)
                .map(|fields| ((), fields))
            {
                for field in fields {
                    let Some(key) = field
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                    else {
                        continue;
                    };
                    let value = field.get(3).and_then(Value::as_str);
                    match key {
                        "fn" => registrant_name = value.map(str::to_owned),
                        "email" => registrant_email = value.map(str::to_owned),
                        "tel" => registrant_phone = value.map(str::to_owned),
                        "adr" => {
                            // adr value is an array of address components.
                            registrant_address = field
                                .get(3)
                                .and_then(Value::as_array)
                                .map(|parts| {
                                    parts
                                        .iter()
                                        .filter_map(|p| p.as_str())
                                        .filter(|s| !s.is_empty())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .filter(|s| !s.is_empty());
                        }
                        _ => {}
                    }
                }
            }
        }

        let nameservers: Vec<String> = data
            .get("nameservers")
            .and_then(Value::as_array)
            .map(|ns| {
                ns.iter()
                    .filter_map(|n| n.get("ldhName").and_then(Value::as_str))
                    .map(|s| s.to_owned())
                    .collect()
            })
            .unwrap_or_default();

        // Redacted or missing registrant info is common (GDPR); the domain
        // record itself is still useful evidence.
        if registrant_name.is_none()
            && registrant_email.is_none()
            && nameservers.is_empty()
            && created_date.is_none()
        {
            return Vec::new();
        }

        let handle = registrant_name.clone().unwrap_or_else(|| domain.to_owned());
        let bio = format!(
            "Domain: {} | Registered: {} | Expires: {}{}",
            domain,
            created_date.as_deref().unwrap_or("unknown"),
            expires_date.as_deref().unwrap_or("unknown"),
            nameservers
                .first()
                .map(|ns| format!(" | NS: {ns}"))
                .unwrap_or_default()
        );

        vec![Profile {
            platform: "WHOIS".to_owned(),
            handle,
            url: format!("https://rdap.org/domain/{domain}"),
            display_name: registrant_name.clone(),
            avatar_url: None,
            avatar_hash: None,
            bio: Some(bio),
            location: registrant_address.clone(),
            website: Some(format!("https://{domain}")),
            email: registrant_email.clone(),
            followers: None,
            following: None,
            joined_at: created_date.as_ref().and_then(|d| {
                chrono::DateTime::parse_from_rfc3339(d)
                    .ok()
                    .map(|dt| dt.with_timezone(&Utc))
            }),
            last_active: None,
            confidence: Confidence::Medium,
            extra: serde_json::json!({
                "domain": domain,
                "registrant_name": registrant_name,
                "registrant_email": registrant_email,
                "registrant_phone": registrant_phone,
                "registrant_address": registrant_address,
                "created_date": created_date,
                "expires_date": expires_date,
                "nameservers": nameservers,
                "source_type": "domain_lookup",
            }),
            evidence: vec![Evidence {
                source: "RDAP".to_owned(),
                url: format!("https://rdap.org/domain/{domain}"),
                snippet: None,
                observed_at: Utc::now(),
            }],
        }]
    }
}

#[async_trait]
impl Source for DomainLookup {
    fn id(&self) -> &'static str {
        self.id
    }

    fn label(&self) -> &'static str {
        self.label
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Domain, QueryKind::Email]
    }

    fn trust(&self) -> f32 {
        0.6
    }

    async fn lookup(&self, query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        let domain = match query.kind {
            QueryKind::Domain => Some(query.value.trim().to_ascii_lowercase()),
            QueryKind::Email => openlens_core::research_email_domain(&query.value),
            _ => None,
        };
        let Some(domain) = domain else {
            return Ok(Vec::new());
        };
        Ok(self.lookup_domain_records(&domain).await)
    }
}

/// Enricher hook implementation lives in `enrichers.rs`; this shared client
/// helper is used by both.
impl DomainLookup {
    pub async fn lookup_domain_records(&self, domain: &str) -> Vec<Profile> {
        match self.rdap_lookup(domain).await {
            Some(data) => Self::parse_rdap(&data, domain),
            None => Vec::new(),
        }
    }
}

/// Specialized source for looking up one specific domain.
pub struct DomainSource {
    domain: String,
    inner: DomainLookup,
}

impl DomainSource {
    pub fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            inner: DomainLookup::new("domain", "WHOIS Domain"),
        }
    }
}

#[async_trait]
impl Source for DomainSource {
    fn id(&self) -> &'static str {
        "domain"
    }

    fn label(&self) -> &'static str {
        "WHOIS Domain"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.6
    }

    async fn lookup(&self, _query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        Ok(self.inner.lookup_domain_records(&self.domain).await)
    }
}

pub fn lookup_domain(domain: &str) -> DomainSource {
    DomainSource::new(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_rdap_registrant_and_events() {
        let data = json!({
            "events": [
                {"eventAction": "registration", "eventDate": "2003-01-09T13:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-01-09T13:00:00Z"}
            ],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
            "entities": [
                {"roles": ["registrar"]},
                {"roles": ["registrant"], "vcardArray": ["vcard", [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "Jane Doe"],
                    ["email", {}, "text", "jane@example.com"],
                    ["tel", {}, "text", "+1.5555555555"],
                    ["adr", {}, "text", ["123 Main St", "Springfield", "IL", "62701", "US"]]
                ]]}
            ]
        });
        let profiles = DomainLookup::parse_rdap(&data, "example.com");
        assert_eq!(profiles.len(), 1);
        let p = &profiles[0];
        assert_eq!(p.display_name.as_deref(), Some("Jane Doe"));
        assert_eq!(p.email.as_deref(), Some("jane@example.com"));
        assert_eq!(p.location.as_deref(), Some("123 Main St, Springfield, IL, 62701, US"));
        assert!(p.joined_at.is_some());
        assert_eq!(
            (p.extra)["nameservers"][0],
            json!("NS1.EXAMPLE.COM")
        );
    }

    #[test]
    fn redacted_rdap_still_yields_domain_record() {
        let data = json!({
            "events": [{"eventAction": "registration", "eventDate": "2020-05-01T00:00:00Z"}],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
            "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "REDACTED FOR PRIVACY"]
            ]]}]
        });
        let profiles = DomainLookup::parse_rdap(&data, "example.org");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].handle, "REDACTED FOR PRIVACY");
    }
}
