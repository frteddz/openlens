//! Optional, explicitly configured API connectors.
//!
//! No connector in this module runs until its credentials are present in the
//! environment. Secrets are never copied into evidence, errors or exports.

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::future::Future;
use std::pin::Pin;

const RESEARCH_INPUTS: &[QueryKind] = &[
    QueryKind::Username,
    QueryKind::Email,
    QueryKind::Phone,
    QueryKind::Ip,
    QueryKind::Domain,
    QueryKind::Url,
    QueryKind::Name,
    QueryKind::Keyword,
    QueryKind::CryptoWallet,
];

#[derive(Debug, Clone, Copy)]
enum Auth {
    None,
    Header(&'static str),
}

#[derive(Clone, Copy)]
struct SimpleSpec {
    id: &'static str,
    label: &'static str,
    env: &'static str,
    supports: &'static [QueryKind],
    auth: Auth,
    build_url: fn(&Query, &str) -> Option<String>,
    evidence: fn(&Query) -> String,
    breach_metadata_only: bool,
}

impl SimpleSpec {
    const fn new(
        id: &'static str,
        label: &'static str,
        env: &'static str,
        supports: &'static [QueryKind],
        auth: Auth,
        build_url: fn(&Query, &str) -> Option<String>,
        evidence: fn(&Query) -> String,
    ) -> Self {
        Self {
            id,
            label,
            env,
            supports,
            auth,
            build_url,
            evidence,
            breach_metadata_only: false,
        }
    }

    const fn breach_metadata_only(mut self) -> Self {
        self.breach_metadata_only = true;
        self
    }
}

type LookupFuture = Pin<Box<dyn Future<Output = Result<Vec<Profile>>> + Send>>;
type LookupFn = dyn Fn(Query, Ctx) -> LookupFuture + Send + Sync;

struct KeyedSource {
    id: &'static str,
    label: &'static str,
    supports: &'static [QueryKind],
    lookup_fn: Box<LookupFn>,
}

#[async_trait]
impl Source for KeyedSource {
    fn id(&self) -> &'static str {
        self.id
    }
    fn label(&self) -> &'static str {
        self.label
    }
    fn supports(&self) -> &'static [QueryKind] {
        self.supports
    }
    fn trust(&self) -> f32 {
        0.85
    }
    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        (self.lookup_fn)(query.clone(), ctx.clone()).await
    }
}

#[derive(Debug, Serialize)]
pub struct KeyedConnectorInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub env_vars: Vec<&'static str>,
    pub inputs: Vec<&'static str>,
    pub configured: bool,
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn encoded(value: &str) -> String {
    urlencoding::encode(value).into_owned()
}

fn service_evidence(base: &str, query: &Query) -> String {
    format!("{}{}", base, encoded(&query.value))
}

fn simple_specs() -> Vec<SimpleSpec> {
    vec![
        SimpleSpec::new(
            "virustotal",
            "VirusTotal",
            "OPENLENS_VIRUSTOTAL_API_KEY",
            &[QueryKind::Ip, QueryKind::Domain, QueryKind::Url],
            Auth::Header("x-apikey"),
            |query, _| {
                let path = match query.kind {
                    QueryKind::Ip => format!("ip_addresses/{}", encoded(&query.value)),
                    QueryKind::Domain => format!("domains/{}", encoded(&query.value)),
                    QueryKind::Url => format!("urls/{}", base64_url(query.value.as_bytes())),
                    _ => return None,
                };
                Some(format!("https://www.virustotal.com/api/v3/{path}"))
            },
            |query| {
                let kind = match query.kind {
                    QueryKind::Ip => "ip-address",
                    QueryKind::Domain => "domain",
                    _ => "url",
                };
                let id = if query.kind == QueryKind::Url {
                    base64_url(query.value.as_bytes())
                } else {
                    encoded(&query.value)
                };
                format!("https://www.virustotal.com/gui/{kind}/{id}/detection")
            },
        ),
        SimpleSpec::new(
            "abuseipdb",
            "AbuseIPDB",
            "OPENLENS_ABUSEIPDB_API_KEY",
            &[QueryKind::Ip],
            Auth::Header("Key"),
            |query, _| {
                (query.kind == QueryKind::Ip).then(|| {
                    format!(
                        "https://api.abuseipdb.com/api/v2/check?ipAddress={}&maxAgeInDays=90",
                        encoded(&query.value)
                    )
                })
            },
            |query| service_evidence("https://www.abuseipdb.com/check/", query),
        ),
        SimpleSpec::new(
            "shodan",
            "Shodan",
            "OPENLENS_SHODAN_API_KEY",
            &[QueryKind::Ip, QueryKind::Domain],
            Auth::None,
            |query, key| match query.kind {
                QueryKind::Ip => Some(format!(
                    "https://api.shodan.io/shodan/host/{}?key={}",
                    encoded(&query.value),
                    encoded(key)
                )),
                QueryKind::Domain => Some(format!(
                    "https://api.shodan.io/dns/domain/{}?key={}",
                    encoded(&query.value),
                    encoded(key)
                )),
                _ => None,
            },
            |query| match query.kind {
                QueryKind::Ip => service_evidence("https://www.shodan.io/host/", query),
                _ => service_evidence("https://www.shodan.io/search?query=hostname%3A", query),
            },
        ),
        SimpleSpec::new(
            "securitytrails",
            "SecurityTrails",
            "OPENLENS_SECURITYTRAILS_API_KEY",
            &[QueryKind::Domain],
            Auth::Header("APIKEY"),
            |query, _| {
                (query.kind == QueryKind::Domain).then(|| {
                    format!(
                        "https://api.securitytrails.com/v1/domain/{}/subdomains",
                        encoded(&query.value)
                    )
                })
            },
            |query| service_evidence("https://securitytrails.com/domain/", query),
        ),
        SimpleSpec::new(
            "greynoise",
            "GreyNoise Community",
            "OPENLENS_GREYNOISE_API_KEY",
            &[QueryKind::Ip],
            Auth::Header("key"),
            |query, _| {
                (query.kind == QueryKind::Ip).then(|| {
                    format!(
                        "https://api.greynoise.io/v3/community/{}",
                        encoded(&query.value)
                    )
                })
            },
            |query| service_evidence("https://viz.greynoise.io/ip/", query),
        ),
        SimpleSpec::new(
            "ipqualityscore",
            "IPQualityScore",
            "OPENLENS_IPQUALITYSCORE_API_KEY",
            &[QueryKind::Email, QueryKind::Phone, QueryKind::Ip, QueryKind::Url],
            Auth::None,
            |query, key| {
                let product = match query.kind {
                    QueryKind::Email => "email",
                    QueryKind::Phone => "phone",
                    QueryKind::Ip => "ip",
                    QueryKind::Url => "url",
                    _ => return None,
                };
                Some(format!(
                    "https://ipqualityscore.com/api/json/{product}/{}/{}",
                    encoded(key),
                    encoded(&query.value)
                ))
            },
            |_| "https://www.ipqualityscore.com/".to_owned(),
        ),
        SimpleSpec::new(
            "hunter",
            "Hunter.io Domain Search",
            "OPENLENS_HUNTER_API_KEY",
            &[QueryKind::Domain],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Domain).then(|| {
                    format!(
                        "https://api.hunter.io/v2/domain-search?domain={}&limit=10&api_key={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |query| service_evidence("https://hunter.io/search/", query),
        ),
        SimpleSpec::new(
            "numverify",
            "Numverify",
            "OPENLENS_NUMVERIFY_API_KEY",
            &[QueryKind::Phone],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Phone).then(|| {
                    format!(
                        "https://apilayer.net/api/validate?number={}&access_key={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |_| "https://numverify.com/".to_owned(),
        ),
        SimpleSpec::new(
            "abstract_phone",
            "Abstract Phone Validation",
            "OPENLENS_ABSTRACT_PHONE_API_KEY",
            &[QueryKind::Phone],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Phone).then(|| {
                    format!(
                        "https://phonevalidation.abstractapi.com/v1/?phone={}&api_key={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |_| "https://www.abstractapi.com/phone-validation-api".to_owned(),
        ),
        SimpleSpec::new(
            "abstract_email",
            "Abstract Email Validation",
            "OPENLENS_ABSTRACT_EMAIL_API_KEY",
            &[QueryKind::Email],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Email).then(|| {
                    format!(
                        "https://emailvalidation.abstractapi.com/v1/?email={}&api_key={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |_| "https://www.abstractapi.com/email-verification-validation-api".to_owned(),
        ),
        SimpleSpec::new(
            "zerobounce",
            "ZeroBounce",
            "OPENLENS_ZEROBOUNCE_API_KEY",
            &[QueryKind::Email],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Email).then(|| {
                    format!(
                        "https://api.zerobounce.net/v2/validate?email={}&api_key={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |_| "https://www.zerobounce.net/".to_owned(),
        ),
        SimpleSpec::new(
            "kickbox",
            "Kickbox",
            "OPENLENS_KICKBOX_API_KEY",
            &[QueryKind::Email],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Email).then(|| {
                    format!(
                        "https://api.kickbox.com/v2/verify?email={}&apikey={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |_| "https://kickbox.com/".to_owned(),
        ),
        SimpleSpec::new(
            "emailable",
            "Emailable",
            "OPENLENS_EMAILABLE_API_KEY",
            &[QueryKind::Email],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Email).then(|| {
                    format!(
                        "https://api.emailable.com/v1/verify?email={}&api_key={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |_| "https://emailable.com/".to_owned(),
        ),
        SimpleSpec::new(
            "opencorporates",
            "OpenCorporates",
            "OPENLENS_OPENCORPORATES_API_KEY",
            &[QueryKind::Name, QueryKind::Keyword],
            Auth::None,
            |query, key| {
                matches!(query.kind, QueryKind::Name | QueryKind::Keyword).then(|| {
                    format!(
                        "https://api.opencorporates.com/v0.4/companies/search?q={}&per_page=20&api_token={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |query| service_evidence("https://opencorporates.com/companies?q=", query),
        ),
        SimpleSpec::new(
            "etherscan",
            "Etherscan",
            "OPENLENS_ETHERSCAN_API_KEY",
            &[QueryKind::CryptoWallet],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::CryptoWallet && query.value.starts_with("0x")).then(|| {
                    format!(
                        "https://api.etherscan.io/v2/api?chainid=1&module=account&action=balance&address={}&tag=latest&apikey={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |query| service_evidence("https://etherscan.io/address/", query),
        ),
        SimpleSpec::new(
            "leakcheck",
            "LeakCheck (metadata only)",
            "OPENLENS_LEAKCHECK_API_KEY",
            &[QueryKind::Email, QueryKind::Username, QueryKind::Phone, QueryKind::Domain],
            Auth::None,
            |query, key| {
                let query_type = match query.kind {
                    QueryKind::Email => "email",
                    QueryKind::Username => "username",
                    QueryKind::Phone => "phone",
                    QueryKind::Domain => "domain",
                    _ => return None,
                };
                Some(format!(
                    "https://leakcheck.io/api?check={}&type={query_type}&key={}",
                    encoded(&query.value),
                    encoded(key)
                ))
            },
            |_| "https://leakcheck.io/".to_owned(),
        )
        .breach_metadata_only(),
        SimpleSpec::new(
            "peopledatalabs",
            "People Data Labs",
            "OPENLENS_PEOPLEDATALABS_API_KEY",
            &[QueryKind::Email, QueryKind::Phone, QueryKind::Name],
            Auth::Header("X-Api-Key"),
            |query, _| {
                let parameter = match query.kind {
                    QueryKind::Email => "email",
                    QueryKind::Phone => "phone",
                    QueryKind::Name => "name",
                    _ => return None,
                };
                Some(format!(
                    "https://api.peopledatalabs.com/v5/person/enrich?{parameter}={}",
                    encoded(&query.value)
                ))
            },
            |_| "https://www.peopledatalabs.com/".to_owned(),
        ),
        SimpleSpec::new(
            "whoisxml",
            "WhoisXML API",
            "OPENLENS_WHOISXML_API_KEY",
            &[QueryKind::Domain],
            Auth::None,
            |query, key| {
                (query.kind == QueryKind::Domain).then(|| {
                    format!(
                        "https://www.whoisxmlapi.com/whoisserver/WhoisService?domainName={}&outputFormat=JSON&apiKey={}",
                        encoded(&query.value),
                        encoded(key)
                    )
                })
            },
            |query| service_evidence("https://www.whoisxmlapi.com/whois?domainName=", query),
        ),
    ]
}

fn base64_url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        }
    }
    out
}

fn sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase().replace(['-', ' '], "_");
    [
        "api_key", "apikey", "access_key", "auth_token", "authorization", "secret",
        "password", "passwd", "credential", "private_key", "session", "cookie",
    ]
    .iter()
    .any(|needle| key.contains(needle))
}

fn sanitized(value: &Value, depth: usize) -> Value {
    if depth > 7 {
        return Value::String("[truncated]".to_owned());
    }
    match value {
        Value::String(value) => Value::String(value.chars().take(2_000).collect()),
        Value::Array(items) => Value::Array(items.iter().take(64).map(|v| sanitized(v, depth + 1)).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| !sensitive_key(key))
                .take(100)
                .map(|(key, value)| (key.clone(), sanitized(value, depth + 1)))
                .collect(),
        ),
        _ => value.clone(),
    }
}

fn metadata_only(value: &Value) -> Value {
    let mut out = Map::new();
    for key in ["success", "found", "fields", "sources", "breaches", "message"] {
        if let Some(value) = value.get(key) {
            out.insert(key.to_owned(), sanitized(value, 0));
        }
    }
    Value::Object(out)
}

fn primitive_paths(value: &Value, prefix: &str, depth: usize, out: &mut Vec<String>) {
    if out.len() >= 14 || depth > 3 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, value) in map.iter().take(40) {
                if sensitive_key(key) || matches!(key.as_str(), "last_analysis_results" | "result" | "records") {
                    continue;
                }
                let path = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
                primitive_paths(value, &path, depth + 1, out);
                if out.len() >= 14 {
                    break;
                }
            }
        }
        Value::Array(items) => {
            if items.len() <= 6 {
                for (index, value) in items.iter().enumerate() {
                    primitive_paths(value, &format!("{prefix}[{index}]"), depth + 1, out);
                }
            }
        }
        Value::String(value) if !value.is_empty() => out.push(format!("{prefix}: {}", value.chars().take(160).collect::<String>())),
        Value::Number(value) => out.push(format!("{prefix}: {value}")),
        Value::Bool(value) => out.push(format!("{prefix}: {value}")),
        _ => {}
    }
}

fn summary(value: &Value) -> String {
    let mut fields = Vec::new();
    primitive_paths(value, "", 0, &mut fields);
    if fields.is_empty() {
        "Configured API returned a record".to_owned()
    } else {
        fields.join(" · ")
    }
}

async fn response_json(response: reqwest::Response, label: &str) -> Result<Option<Value>> {
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if response.status() == reqwest::StatusCode::NO_CONTENT {
        return Ok(None);
    }
    let status = response.status();
    if !status.is_success() {
        // Do not include the request URL: several vendors put keys in it.
        anyhow::bail!("{label} returned HTTP {status}");
    }
    response
        .json::<Value>()
        .await
        .map(Some)
        .with_context(|| format!("could not parse {label} JSON response"))
}

fn json_profile(spec: &SimpleSpec, query: &Query, data: Value) -> Profile {
    let brief = summary(&data);
    let data = if spec.breach_metadata_only {
        metadata_only(&data)
    } else {
        sanitized(&data, 0)
    };
    Profile {
        platform: spec.label.to_owned(),
        handle: query.value.clone(),
        url: (spec.evidence)(query),
        display_name: Some(spec.label.to_owned()),
        avatar_url: None,
        avatar_hash: None,
        bio: Some(brief.clone()),
        location: None,
        website: None,
        email: (query.kind == QueryKind::Email).then(|| query.value.clone()),
        followers: None,
        following: None,
        joined_at: None,
        last_active: None,
        extra: json!({
            "source_type": "configured_api",
            "detection": "official_api_response",
            "query_kind": query.kind.as_str(),
            "data": data,
        }),
        evidence: vec![Evidence {
            source: spec.label.to_owned(),
            url: (spec.evidence)(query),
            snippet: Some(brief),
            observed_at: Utc::now(),
        }],
        confidence: Confidence::Medium,
    }
}

fn simple_source(spec: SimpleSpec, api_key: String) -> Box<dyn Source> {
    Box::new(KeyedSource {
        id: spec.id,
        label: spec.label,
        supports: spec.supports,
        lookup_fn: Box::new(move |query, ctx| {
            let api_key = api_key.clone();
            Box::pin(async move {
                let Some(url) = (spec.build_url)(&query, &api_key) else {
                    return Ok(Vec::new());
                };
                let mut request = ctx.http.get(url);
                request = match spec.auth {
                    Auth::None => request,
                    Auth::Header(header) => request.header(header, api_key.trim()),
                };
                let Some(data) = response_json(request.send().await.context(spec.label)?, spec.label).await? else {
                    return Ok(Vec::new());
                };
                // Common API-level negative responses still have HTTP 200.
                if data.get("success").and_then(Value::as_bool) == Some(false)
                    && data.get("found").is_none()
                {
                    return Ok(Vec::new());
                }
                Ok(vec![json_profile(&spec, &query, data)])
            })
        }),
    })
}

fn search_term(query: &Query) -> String {
    if query.kind == QueryKind::Keyword {
        query.value.clone()
    } else {
        format!("\"{}\"", query.value.trim_matches('"'))
    }
}

fn search_profiles(
    provider: &'static str,
    query: &Query,
    evidence_url: String,
    rows: Vec<(String, String, Option<String>)>,
) -> Vec<Profile> {
    rows.into_iter()
        .take(10)
        .filter(|(_, link, _)| link.starts_with("https://") || link.starts_with("http://"))
        .map(|(title, link, snippet)| Profile {
            platform: provider.to_owned(),
            handle: link.clone(),
            url: link.clone(),
            display_name: Some(title),
            avatar_url: None,
            avatar_hash: None,
            bio: snippet.clone(),
            location: None,
            website: Some(link.clone()),
            email: None,
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "source_type": "web_search_result",
                "query": query.value,
                "detection": "configured_search_api",
            }),
            evidence: vec![Evidence {
                source: provider.to_owned(),
                url: evidence_url.clone(),
                snippet,
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Weak,
        })
        .collect()
}

fn custom_source(
    id: &'static str,
    label: &'static str,
    supports: &'static [QueryKind],
    lookup_fn: Box<LookupFn>,
) -> Box<dyn Source> {
    Box::new(KeyedSource {
        id,
        label,
        supports,
        lookup_fn,
    })
}

fn google_source() -> Option<Box<dyn Source>> {
    let key = env_value("OPENLENS_GOOGLE_CSE_API_KEY")?;
    let cx = env_value("OPENLENS_GOOGLE_CSE_CX")?;
    Some(custom_source("google_cse", "Google Programmable Search", RESEARCH_INPUTS, Box::new(move |query, ctx| {
        let key = key.clone();
        let cx = cx.clone();
        Box::pin(async move {
            let url = format!(
                "https://www.googleapis.com/customsearch/v1?key={}&cx={}&num=10&q={}",
                encoded(&key), encoded(&cx), encoded(&search_term(&query))
            );
            let Some(data) = response_json(ctx.http.get(url).send().await.context("Google CSE request failed")?, "Google CSE").await? else {
                return Ok(Vec::new());
            };
            let rows = data.get("items").and_then(Value::as_array).into_iter().flatten().filter_map(|item| {
                Some((
                    item.get("title")?.as_str()?.to_owned(),
                    item.get("link")?.as_str()?.to_owned(),
                    item.get("snippet").and_then(Value::as_str).map(str::to_owned),
                ))
            }).collect();
            Ok(search_profiles("Google CSE", &query, "https://programmablesearchengine.google.com/".to_owned(), rows))
        })
    })))
}

fn brave_source() -> Option<Box<dyn Source>> {
    let key = env_value("OPENLENS_BRAVE_SEARCH_API_KEY")?;
    Some(custom_source("brave_search", "Brave Search", RESEARCH_INPUTS, Box::new(move |query, ctx| {
        let key = key.clone();
        Box::pin(async move {
            let url = format!("https://api.search.brave.com/res/v1/web/search?count=10&q={}", encoded(&search_term(&query)));
            let request = ctx.http.get(url).header("X-Subscription-Token", key).header("Accept", "application/json");
            let Some(data) = response_json(request.send().await.context("Brave Search request failed")?, "Brave Search").await? else {
                return Ok(Vec::new());
            };
            let rows = data.pointer("/web/results").and_then(Value::as_array).into_iter().flatten().filter_map(|item| {
                Some((
                    item.get("title")?.as_str()?.to_owned(),
                    item.get("url")?.as_str()?.to_owned(),
                    item.get("description").and_then(Value::as_str).map(str::to_owned),
                ))
            }).collect();
            Ok(search_profiles("Brave Search", &query, "https://search.brave.com/".to_owned(), rows))
        })
    })))
}

fn serpapi_source() -> Option<Box<dyn Source>> {
    let key = env_value("OPENLENS_SERPAPI_API_KEY")?;
    Some(custom_source("serpapi", "SerpAPI Google Search", RESEARCH_INPUTS, Box::new(move |query, ctx| {
        let key = key.clone();
        Box::pin(async move {
            let url = format!("https://serpapi.com/search.json?engine=google&num=10&q={}&api_key={}", encoded(&search_term(&query)), encoded(&key));
            let Some(data) = response_json(ctx.http.get(url).send().await.context("SerpAPI request failed")?, "SerpAPI").await? else {
                return Ok(Vec::new());
            };
            let rows = data.get("organic_results").and_then(Value::as_array).into_iter().flatten().filter_map(|item| {
                Some((
                    item.get("title")?.as_str()?.to_owned(),
                    item.get("link")?.as_str()?.to_owned(),
                    item.get("snippet").and_then(Value::as_str).map(str::to_owned),
                ))
            }).collect();
            Ok(search_profiles("SerpAPI", &query, "https://serpapi.com/".to_owned(), rows))
        })
    })))
}

fn twilio_source() -> Option<Box<dyn Source>> {
    let sid = env_value("OPENLENS_TWILIO_ACCOUNT_SID")?;
    let token = env_value("OPENLENS_TWILIO_AUTH_TOKEN")?;
    Some(custom_source("twilio_lookup", "Twilio Lookup v2", &[QueryKind::Phone], Box::new(move |query, ctx| {
        let sid = sid.clone();
        let token = token.clone();
        Box::pin(async move {
            let url = format!("https://lookups.twilio.com/v2/PhoneNumbers/{}", encoded(&query.value));
            let request = ctx.http.get(url).basic_auth(sid, Some(token));
            let Some(data) = response_json(request.send().await.context("Twilio Lookup request failed")?, "Twilio Lookup").await? else {
                return Ok(Vec::new());
            };
            let spec = SimpleSpec::new("twilio_lookup", "Twilio Lookup v2", "", &[QueryKind::Phone], Auth::None, |_, _| None, |_| "https://www.twilio.com/docs/lookup/v2-api".to_owned());
            Ok(vec![json_profile(&spec, &query, data)])
        })
    })))
}

pub fn keyed_research_sources() -> Vec<Box<dyn Source>> {
    let mut sources = Vec::new();
    for spec in simple_specs() {
        if let Some(key) = env_value(spec.env) {
            sources.push(simple_source(spec, key));
        }
    }
    if let Some(source) = google_source() { sources.push(source); }
    if let Some(source) = brave_source() { sources.push(source); }
    if let Some(source) = serpapi_source() { sources.push(source); }
    if let Some(source) = twilio_source() { sources.push(source); }
    sources
}

pub fn available_keyed_connectors() -> Vec<KeyedConnectorInfo> {
    let mut out: Vec<KeyedConnectorInfo> = simple_specs()
        .into_iter()
        .map(|spec| KeyedConnectorInfo {
            id: spec.id,
            label: spec.label,
            env_vars: vec![spec.env],
            inputs: spec.supports.iter().map(|kind| kind.as_str()).collect(),
            configured: env_value(spec.env).is_some(),
        })
        .collect();
    for (id, label, env_vars) in [
        ("google_cse", "Google Programmable Search", vec!["OPENLENS_GOOGLE_CSE_API_KEY", "OPENLENS_GOOGLE_CSE_CX"]),
        ("brave_search", "Brave Search", vec!["OPENLENS_BRAVE_SEARCH_API_KEY"]),
        ("serpapi", "SerpAPI Google Search", vec!["OPENLENS_SERPAPI_API_KEY"]),
        ("twilio_lookup", "Twilio Lookup v2", vec!["OPENLENS_TWILIO_ACCOUNT_SID", "OPENLENS_TWILIO_AUTH_TOKEN"]),
    ] {
        out.push(KeyedConnectorInfo {
            id,
            label,
            configured: env_vars.iter().all(|name| env_value(name).is_some()),
            env_vars,
            inputs: if id == "twilio_lookup" { vec!["phone"] } else { RESEARCH_INPUTS.iter().map(|kind| kind.as_str()).collect() },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virus_total_url_ids_are_unpadded_base64url() {
        assert_eq!(base64_url(b"https://example.com/?a=1"), "aHR0cHM6Ly9leGFtcGxlLmNvbS8_YT0x");
    }

    #[test]
    fn sanitization_removes_secrets_and_credentials() {
        let input = json!({"api_key": "visible", "password": "secret", "country": "US", "nested": {"auth_token": "secret"}});
        let output = sanitized(&input, 0);
        assert!(output.get("api_key").is_none());
        assert!(output.get("password").is_none());
        assert_eq!(output.get("country"), Some(&json!("US")));
        assert!(output.pointer("/nested/auth_token").is_none());
    }

    #[test]
    fn breach_adapter_never_returns_raw_rows() {
        let output = metadata_only(&json!({
            "success": true,
            "found": 2,
            "sources": ["Example"],
            "result": [{"email": "a@example.com", "password": "do-not-export"}]
        }));
        assert_eq!(output.get("found"), Some(&json!(2)));
        assert!(output.get("result").is_none());
        assert!(!output.to_string().contains("do-not-export"));
    }

    #[test]
    fn catalog_exposes_unconfigured_connectors_without_secrets() {
        let connectors = available_keyed_connectors();
        assert!(connectors.len() >= 20);
        assert!(connectors.iter().all(|connector| !connector.env_vars.is_empty()));
    }
}
