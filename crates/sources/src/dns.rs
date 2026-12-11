use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{
    domain_from_url, Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::task::JoinSet;

/// Aggressive, key-free DNS and email-security research using DNS-over-HTTPS.
/// Covers A/AAAA, MX, NS, TXT/SPF, CAA, DMARC and the DNSSEC AD flag.
pub struct DnsLookup;

async fn resolve(client: reqwest::Client, name: String, record_type: &'static str) -> Option<Value> {
    let google = format!(
        "https://dns.google/resolve?name={}&type={record_type}",
        urlencoding::encode(&name)
    );
    if let Ok(response) = client.get(&google).send().await {
        if response.status().is_success() {
            if let Ok(data) = response.json::<Value>().await {
                return Some(data);
            }
        }
    }

    // Independent DoH fallback; `accept` is required by Cloudflare's JSON API.
    let cloudflare = format!(
        "https://cloudflare-dns.com/dns-query?name={}&type={record_type}",
        urlencoding::encode(&name)
    );
    let response = client
        .get(&cloudflare)
        .header("accept", "application/dns-json")
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.json::<Value>().await.ok()
}

fn answers(data: &Value) -> Vec<String> {
    data.get("Answer")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|answer| answer.get("data").and_then(Value::as_str))
        .map(|value| value.trim().trim_matches('"').to_owned())
        .filter(|value| !value.is_empty())
        .collect()
}

fn mail_provider(mx_records: &[String]) -> Option<&'static str> {
    let records = mx_records.join(" ").to_ascii_lowercase();
    [
        ("google", "Google Workspace"),
        ("outlook", "Microsoft 365"),
        ("office365", "Microsoft 365"),
        ("protonmail", "Proton Mail"),
        ("icloud", "iCloud Mail"),
        ("yahoo", "Yahoo Mail"),
        ("zoho", "Zoho Mail"),
        ("fastmail", "Fastmail"),
        ("migadu", "Migadu"),
    ]
    .into_iter()
    .find_map(|(needle, provider)| records.contains(needle).then_some(provider))
}

#[async_trait]
impl Source for DnsLookup {
    fn id(&self) -> &'static str {
        "dns"
    }

    fn label(&self) -> &'static str {
        "DNS / mail security (Google + Cloudflare)"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Email, QueryKind::Domain, QueryKind::Url]
    }

    fn trust(&self) -> f32 {
        0.9
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let domain = match query.kind {
            QueryKind::Email => query
                .value
                .rsplit_once('@')
                .map(|(_, domain)| domain.to_ascii_lowercase()),
            QueryKind::Domain => Some(query.value.trim().trim_end_matches('.').to_ascii_lowercase()),
            QueryKind::Url => domain_from_url(&query.value),
            _ => None,
        };
        let Some(domain) = domain.filter(|domain| !domain.is_empty()) else {
            return Ok(Vec::new());
        };

        let mut requests: JoinSet<(&'static str, &'static str, Option<Value>)> = JoinSet::new();
        for (name, record_type) in [
            (domain.clone(), "A"),
            (domain.clone(), "AAAA"),
            (domain.clone(), "MX"),
            (domain.clone(), "NS"),
            (domain.clone(), "TXT"),
            (domain.clone(), "CAA"),
            (format!("_dmarc.{domain}"), "TXT"),
        ] {
            let client = ctx.http.clone();
            requests.spawn(async move {
                let key = if name.starts_with("_dmarc.") {
                    "DMARC"
                } else {
                    record_type
                };
                let value = resolve(client, name, record_type).await;
                (key, record_type, value)
            });
        }

        let mut records: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
        let mut dnssec_validated = false;
        let mut nxdomain = false;
        let mut successful_responses = 0usize;
        while let Some(result) = requests.join_next().await {
            let Ok((key, _, data)) = result else {
                continue;
            };
            let Some(data) = data else {
                continue;
            };
            successful_responses += 1;
            nxdomain |= data.get("Status").and_then(Value::as_i64) == Some(3);
            dnssec_validated |= data.get("AD").and_then(Value::as_bool).unwrap_or(false);
            records.insert(key, answers(&data));
        }

        if successful_responses == 0 {
            anyhow::bail!("both DNS-over-HTTPS providers failed for {domain}");
        }
        if nxdomain && records.values().all(Vec::is_empty) {
            return Ok(Vec::new());
        }
        if records.values().all(Vec::is_empty) {
            return Ok(Vec::new());
        }

        let empty = Vec::new();
        let ips: Vec<String> = records
            .get("A")
            .unwrap_or(&empty)
            .iter()
            .chain(records.get("AAAA").unwrap_or(&empty))
            .take(16)
            .cloned()
            .collect();
        let mx_records = records.get("MX").cloned().unwrap_or_default();
        let nameservers = records.get("NS").cloned().unwrap_or_default();
        let txt_records = records.get("TXT").cloned().unwrap_or_default();
        let spf: Vec<String> = txt_records
            .iter()
            .filter(|record| record.to_ascii_lowercase().starts_with("v=spf1"))
            .cloned()
            .collect();
        let dmarc = records.get("DMARC").cloned().unwrap_or_default();
        let caa = records.get("CAA").cloned().unwrap_or_default();
        let provider = mail_provider(&mx_records);
        let evidence_url = format!(
            "https://dns.google/resolve?name={}&type=ANY",
            urlencoding::encode(&domain)
        );

        let summary = format!(
            "{} A/AAAA · {} MX · {} NS · SPF {} · DMARC {}{}",
            ips.len(),
            mx_records.len(),
            nameservers.len(),
            if spf.is_empty() { "absent" } else { "present" },
            if dmarc.is_empty() { "absent" } else { "present" },
            provider.map(|p| format!(" · {p}")).unwrap_or_default()
        );

        Ok(vec![Profile {
            platform: "DNS".to_owned(),
            handle: domain.clone(),
            url: evidence_url.clone(),
            display_name: Some(domain.clone()),
            avatar_url: None,
            avatar_hash: None,
            bio: Some(summary.clone()),
            location: None,
            website: Some(format!("https://{domain}")),
            email: (query.kind == QueryKind::Email).then(|| query.value.clone()),
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "source_type": "dns",
                "domain": domain,
                "ips": ips,
                "mx_records": mx_records,
                "nameservers": nameservers,
                "txt_records": txt_records,
                "spf": spf,
                "dmarc": dmarc,
                "caa": caa,
                "mail_provider": provider,
                "dnssec_validated": dnssec_validated,
                "records": records,
            }),
            evidence: vec![Evidence {
                source: "Google Public DNS / Cloudflare DNS".to_owned(),
                url: evidence_url,
                snippet: Some(summary),
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Strong,
        }])
    }
}

impl DnsLookup {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DnsLookup {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_mail_provider() {
        assert_eq!(
            mail_provider(&["10 aspmx.l.google.com.".to_owned()]),
            Some("Google Workspace")
        );
        assert_eq!(mail_provider(&[]), None);
    }

    #[test]
    fn parses_doh_answers() {
        let data = json!({"Answer": [{"data": "192.0.2.1"}, {"data": "\"v=spf1 -all\""}]});
        assert_eq!(answers(&data), vec!["192.0.2.1", "v=spf1 -all"]);
    }
}
