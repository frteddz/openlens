//! Key-free, passive public-research adapters.
//!
//! These sources retrieve existing public records only. They do not submit
//! scans, attempt authentication, retrieve credentials, or probe services.
//! Search/archive hits are leads rather than identity proof and are labeled
//! accordingly in `extra.source_type`, `extra.detection`, and `confidence`.

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use reqwest::{Response, StatusCode};
use scraper::{Html, Selector};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

const JSON_BODY_CAP: usize = 1_500_000;
const HTML_BODY_CAP: usize = 1_000_000;
const SMALL_JSON_BODY_CAP: usize = 300_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESULTS: usize = 12;
const MAX_URL_LEN: usize = 4_096;

const EMAIL: &[QueryKind] = &[QueryKind::Email];
const DOMAIN: &[QueryKind] = &[QueryKind::Domain];
const DOMAIN_URL: &[QueryKind] = &[QueryKind::Domain, QueryKind::Url];
const DOMAIN_URL_IP: &[QueryKind] = &[QueryKind::Domain, QueryKind::Url, QueryKind::Ip];
const IP: &[QueryKind] = &[QueryKind::Ip];
const NAME_KEYWORD: &[QueryKind] = &[QueryKind::Name, QueryKind::Keyword];
const ENTITY_SEARCH: &[QueryKind] = &[QueryKind::Name, QueryKind::Keyword, QueryKind::Username];
const NEWS_SEARCH: &[QueryKind] = &[QueryKind::Name, QueryKind::Keyword, QueryKind::Domain];
const WALLET: &[QueryKind] = &[QueryKind::CryptoWallet];
const WEB_SEARCH: &[QueryKind] = &[
    QueryKind::Username,
    QueryKind::Email,
    QueryKind::Phone,
    QueryKind::Domain,
    QueryKind::Url,
    QueryKind::Name,
    QueryKind::Keyword,
    QueryKind::CryptoWallet,
];

#[derive(Clone, Copy, Debug)]
enum Adapter {
    EmailRep,
    XposedOrNot,
    OpenPgp,
    CrtSh,
    WaybackAvailability,
    WaybackCdx,
    CommonCrawl,
    Urlscan,
    InternetDb,
    RipeStat,
    BgpView,
    IpInfo,
    DuckDuckGo,
    Wikidata,
    Wikipedia,
    OpenAlex,
    Crossref,
    Gdelt,
    BlockstreamBitcoin,
    SolanaRpc,
    WebsiteMetadata,
}

struct SourceSpec {
    id: &'static str,
    label: &'static str,
    supports: &'static [QueryKind],
    trust: f32,
}

impl Adapter {
    fn spec(self) -> SourceSpec {
        let (id, label, supports, trust) = match self {
            Self::EmailRep => ("emailrep", "EmailRep", EMAIL, 0.65),
            Self::XposedOrNot => ("xposedornot", "XposedOrNot (breach metadata)", EMAIL, 0.7),
            Self::OpenPgp => ("openpgp", "keys.openpgp.org", EMAIL, 0.8),
            Self::CrtSh => ("crtsh", "crt.sh Certificate Transparency", DOMAIN, 0.8),
            Self::WaybackAvailability => (
                "wayback_availability",
                "Wayback Machine availability",
                DOMAIN_URL,
                0.7,
            ),
            Self::WaybackCdx => ("wayback_cdx", "Wayback Machine CDX", DOMAIN_URL, 0.75),
            Self::CommonCrawl => ("commoncrawl", "Common Crawl index", DOMAIN_URL, 0.7),
            Self::Urlscan => ("urlscan", "urlscan.io existing scans", DOMAIN_URL_IP, 0.75),
            Self::InternetDb => ("internetdb", "Shodan InternetDB", IP, 0.75),
            Self::RipeStat => ("ripestat", "RIPEstat network info", IP, 0.85),
            Self::BgpView => ("bgpview", "BGPView", IP, 0.75),
            Self::IpInfo => ("ipinfo", "ipinfo.io", IP, 0.55),
            Self::DuckDuckGo => ("duckduckgo_exact", "DuckDuckGo exact search", WEB_SEARCH, 0.35),
            Self::Wikidata => ("wikidata", "Wikidata entity search", ENTITY_SEARCH, 0.45),
            Self::Wikipedia => ("wikipedia", "Wikipedia search", ENTITY_SEARCH, 0.4),
            Self::OpenAlex => ("openalex", "OpenAlex researchers", NAME_KEYWORD, 0.55),
            Self::Crossref => ("crossref", "Crossref works", NAME_KEYWORD, 0.55),
            Self::Gdelt => ("gdelt", "GDELT articles", NEWS_SEARCH, 0.45),
            Self::BlockstreamBitcoin => (
                "blockstream_bitcoin",
                "Blockstream Bitcoin ledger",
                WALLET,
                0.8,
            ),
            Self::SolanaRpc => ("solana_rpc", "Solana public RPC", WALLET, 0.8),
            Self::WebsiteMetadata => ("website_metadata", "Website metadata", DOMAIN_URL, 0.65),
        };
        SourceSpec { id, label, supports, trust }
    }
}

/// One reusable source implementation; the adapter selects a parser/endpoint.
pub struct PublicResearchSource {
    adapter: Adapter,
    spec: SourceSpec,
}

impl PublicResearchSource {
    fn new(adapter: Adapter) -> Self {
        Self { adapter, spec: adapter.spec() }
    }
}

#[async_trait]
impl Source for PublicResearchSource {
    fn id(&self) -> &'static str { self.spec.id }
    fn label(&self) -> &'static str { self.spec.label }
    fn supports(&self) -> &'static [QueryKind] { self.spec.supports }
    fn trust(&self) -> f32 { self.spec.trust }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        if !self.spec.supports.iter().any(|kind| kind == &query.kind) {
            return Ok(Vec::new());
        }
        let value = query.value.trim();
        if value.is_empty() || value.len() > 2_048 {
            return Ok(Vec::new());
        }

        match self.adapter {
            Adapter::EmailRep => emailrep(query, ctx).await,
            Adapter::XposedOrNot => xposed_or_not(query, ctx).await,
            Adapter::OpenPgp => openpgp(query, ctx).await,
            Adapter::CrtSh => crtsh(query, ctx).await,
            Adapter::WaybackAvailability => wayback_availability(query, ctx).await,
            Adapter::WaybackCdx => wayback_cdx(query, ctx).await,
            Adapter::CommonCrawl => common_crawl(query, ctx).await,
            Adapter::Urlscan => urlscan(query, ctx).await,
            Adapter::InternetDb => internetdb(query, ctx).await,
            Adapter::RipeStat => ripestat(query, ctx).await,
            Adapter::BgpView => bgpview(query, ctx).await,
            Adapter::IpInfo => ipinfo(query, ctx).await,
            Adapter::DuckDuckGo => duckduckgo(query, ctx).await,
            Adapter::Wikidata => wikidata(query, ctx).await,
            Adapter::Wikipedia => wikipedia(query, ctx).await,
            Adapter::OpenAlex => openalex(query, ctx).await,
            Adapter::Crossref => crossref(query, ctx).await,
            Adapter::Gdelt => gdelt(query, ctx).await,
            Adapter::BlockstreamBitcoin => blockstream_bitcoin(query, ctx).await,
            Adapter::SolanaRpc => solana_rpc(query, ctx).await,
            Adapter::WebsiteMetadata => website_metadata(query, ctx).await,
        }
    }
}

/// Construct all passive, key-free public research sources.
pub fn public_research_sources() -> Vec<Box<dyn Source>> {
    use Adapter::*;
    [
        EmailRep,
        XposedOrNot,
        OpenPgp,
        CrtSh,
        WaybackAvailability,
        WaybackCdx,
        CommonCrawl,
        Urlscan,
        InternetDb,
        RipeStat,
        BgpView,
        IpInfo,
        DuckDuckGo,
        Wikidata,
        Wikipedia,
        OpenAlex,
        Crossref,
        Gdelt,
        BlockstreamBitcoin,
        SolanaRpc,
        WebsiteMetadata,
    ]
    .into_iter()
    .map(|adapter| Box::new(PublicResearchSource::new(adapter)) as Box<dyn Source>)
    .collect()
}

struct Fetched {
    body: String,
    final_url: String,
    content_type: Option<String>,
}

async fn read_response(
    mut response: Response,
    source: &str,
    request: &str,
    cap: usize,
) -> Result<Option<Fetched>> {
    let status = response.status();
    if status == StatusCode::NOT_FOUND || status == StatusCode::NO_CONTENT {
        return Ok(None);
    }
    if !status.is_success() {
        bail!("{source} request {request} returned HTTP {status}");
    }
    if response.content_length().is_some_and(|length| length > cap as u64) {
        bail!("{source} response for {request} exceeds the {cap}-byte body cap");
    }

    let final_url = response.url().to_string();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut bytes = Vec::with_capacity(
        response.content_length().unwrap_or(8_192).min(cap as u64) as usize,
    );
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("{source} response stream failed for {request}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > cap {
            bail!("{source} response for {request} exceeds the {cap}-byte body cap");
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    let body = String::from_utf8(bytes)
        .with_context(|| format!("{source} returned non-UTF-8 data for {request}"))?;
    if body.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(Fetched { body, final_url, content_type }))
}

async fn get_text(ctx: &Ctx, source: &str, url: &str, cap: usize) -> Result<Option<Fetched>> {
    let response = ctx
        .http
        .get(url)
        .timeout(REQUEST_TIMEOUT)
        .header(
            reqwest::header::ACCEPT,
            "application/json, text/plain;q=0.9, text/html;q=0.8, */*;q=0.1",
        )
        .send()
        .await
        .with_context(|| format!("{source} GET request failed: {url}"))?;
    read_response(response, source, url, cap).await
}

async fn get_json(ctx: &Ctx, source: &str, url: &str) -> Result<Option<(Value, String)>> {
    get_json_capped(ctx, source, url, JSON_BODY_CAP).await
}

async fn get_json_capped(
    ctx: &Ctx,
    source: &str,
    url: &str,
    cap: usize,
) -> Result<Option<(Value, String)>> {
    let Some(fetched) = get_text(ctx, source, url, cap).await? else {
        return Ok(None);
    };
    let value = serde_json::from_str(&fetched.body)
        .with_context(|| format!("{source} returned invalid JSON for {url}"))?;
    Ok(Some((value, fetched.final_url)))
}

async fn post_json(
    ctx: &Ctx,
    source: &str,
    url: &str,
    request: &Value,
) -> Result<Option<Value>> {
    let response = ctx
        .http
        .post(url)
        .timeout(REQUEST_TIMEOUT)
        .json(request)
        .send()
        .await
        .with_context(|| format!("{source} POST request failed: {url}"))?;
    let Some(fetched) = read_response(response, source, url, JSON_BODY_CAP).await? else {
        return Ok(None);
    };
    serde_json::from_str(&fetched.body)
        .with_context(|| format!("{source} returned invalid JSON for {url}"))
        .map(Some)
}

fn enc(value: &str) -> String {
    urlencoding::encode(value).into_owned()
}

fn bounded_text(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn clean_text(value: &str, max_chars: usize) -> String {
    bounded_text(&value.split_whitespace().collect::<Vec<_>>().join(" "), max_chars)
}

fn opt_text(value: Option<&str>, max_chars: usize) -> Option<String> {
    value
        .map(|text| clean_text(text, max_chars))
        .filter(|text| !text.is_empty())
}

trait StringField {
    fn field(&self, key: &str) -> Option<&str>;
}

impl StringField for Value {
    fn field(&self, key: &str) -> Option<&str> {
        self.as_object().and_then(|map| map.field(key))
    }
}

impl StringField for Map<String, Value> {
    fn field(&self, key: &str) -> Option<&str> {
        self.get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
    }
}

fn str_field<'a, T: StringField + ?Sized>(value: &'a T, key: &str) -> Option<&'a str> {
    value.field(key)
}

fn map_str_field<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str).filter(|text| !text.trim().is_empty())
}

fn u64_field(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
    })
}

fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => opt_text(Some(text), 300).into_iter().collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|text| opt_text(Some(text), 300))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_datetime(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(date) = DateTime::parse_from_rfc3339(value) {
        return Some(date.with_timezone(&Utc));
    }
    for format in [
        "%Y%m%dT%H%M%SZ",
        "%Y%m%d%H%M%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(date) = NaiveDateTime::parse_from_str(value, format) {
            return Some(date.and_utc());
        }
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .ok()?
        .and_hms_opt(0, 0, 0)
        .map(|date| date.and_utc())
}

fn parse_timestamp(value: &str) -> Option<DateTime<Utc>> {
    value
        .parse::<i64>()
        .ok()
        .and_then(|timestamp| DateTime::from_timestamp(timestamp, 0))
        .or_else(|| parse_datetime(value))
}

fn valid_email(value: &str) -> bool {
    if value.len() > 254 || value.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    !local.is_empty() && local.len() <= 64 && normalize_domain(domain).is_some()
}

fn normalize_domain(input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() || input.len() > 300 || input.parse::<IpAddr>().is_ok() {
        return None;
    }
    let parsed = if input.contains("://") {
        reqwest::Url::parse(input).ok()?
    } else {
        if input.contains(['/', '?', '#', '@']) || input.chars().any(char::is_whitespace) {
            return None;
        }
        reqwest::Url::parse(&format!("https://{input}")).ok()?
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.len() > 253 || !host.contains('.') || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    valid.then_some(host)
}

fn normalize_http_url(input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() || input.len() > MAX_URL_LEN || input.chars().any(char::is_whitespace) {
        return None;
    }
    let with_scheme = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let mut url = reqwest::Url::parse(&with_scheme).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    url.set_fragment(None);
    Some(url.into())
}

fn web_url(value: &str, base: Option<&reqwest::Url>) -> Option<String> {
    if value.len() > MAX_URL_LEN {
        return None;
    }
    let parsed = match reqwest::Url::parse(value) {
        Ok(url) => url,
        Err(_) => base?.join(value).ok()?,
    };
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    Some(parsed.into())
}

fn archive_target(query: &Query) -> Option<(String, bool)> {
    match &query.kind {
        QueryKind::Domain => normalize_domain(&query.value).map(|domain| (domain, true)),
        QueryKind::Url => normalize_http_url(&query.value).map(|url| (url, false)),
        _ => None,
    }
}

fn ip_query(query: &Query) -> Option<String> {
    query.value.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

struct MetadataBudget {
    nodes: usize,
}

fn bounded_json(value: &Value) -> Value {
    fn inner(value: &Value, depth: usize, budget: &mut MetadataBudget) -> Value {
        if budget.nodes == 0 {
            return Value::Null;
        }
        budget.nodes -= 1;
        match value {
            Value::String(text) => Value::String(bounded_text(text, 512)),
            Value::Array(items) if depth > 0 => Value::Array(
                items.iter().take(16).map(|item| inner(item, depth - 1, budget)).collect(),
            ),
            Value::Object(object) if depth > 0 => {
                let mut result = Map::new();
                for (key, value) in object.iter().take(32) {
                    result.insert(bounded_text(key, 96), inner(value, depth - 1, budget));
                }
                Value::Object(result)
            }
            Value::Array(_) | Value::Object(_) => Value::Null,
            scalar => scalar.clone(),
        }
    }
    inner(value, 4, &mut MetadataBudget { nodes: 160 })
}

/// Builder for the common evidence-bearing profile shape.
struct Card {
    platform: String,
    handle: String,
    url: String,
    display_name: Option<String>,
    avatar_url: Option<String>,
    bio: Option<String>,
    location: Option<String>,
    website: Option<String>,
    email: Option<String>,
    joined_at: Option<DateTime<Utc>>,
    last_active: Option<DateTime<Utc>>,
    raw: Value,
    evidence_url: String,
    evidence_snippet: Option<String>,
    source_type: &'static str,
    detection: &'static str,
    confidence: Confidence,
}

impl Card {
    fn new(
        platform: &str,
        handle: impl Into<String>,
        url: impl Into<String>,
        evidence_url: impl Into<String>,
        source_type: &'static str,
        detection: &'static str,
        confidence: Confidence,
    ) -> Self {
        Self {
            platform: platform.to_owned(),
            handle: clean_text(&handle.into(), 512),
            url: url.into(),
            display_name: None,
            avatar_url: None,
            bio: None,
            location: None,
            website: None,
            email: None,
            joined_at: None,
            last_active: None,
            raw: Value::Null,
            evidence_url: evidence_url.into(),
            evidence_snippet: None,
            source_type,
            detection,
            confidence,
        }
    }

    fn name(mut self, value: Option<String>) -> Self { self.display_name = value; self }
    fn avatar(mut self, value: Option<String>) -> Self { self.avatar_url = value; self }
    fn bio(mut self, value: Option<String>) -> Self { self.bio = value; self }
    fn location(mut self, value: Option<String>) -> Self { self.location = value; self }
    fn website(mut self, value: Option<String>) -> Self { self.website = value; self }
    fn email(mut self, value: Option<String>) -> Self { self.email = value; self }
    fn joined(mut self, value: Option<DateTime<Utc>>) -> Self { self.joined_at = value; self }
    fn active(mut self, value: Option<DateTime<Utc>>) -> Self { self.last_active = value; self }
    fn raw(mut self, value: Value) -> Self { self.raw = bounded_json(&value); self }
    fn snippet(mut self, value: Option<String>) -> Self { self.evidence_snippet = value; self }

    fn build(self) -> Profile {
        let mut extra = Map::new();
        extra.insert("source_type".to_owned(), self.source_type.into());
        extra.insert("detection".to_owned(), self.detection.into());
        if !self.raw.is_null() {
            extra.insert("raw".to_owned(), self.raw);
        }
        let evidence_source = self.platform.clone();
        Profile {
            platform: self.platform,
            handle: self.handle,
            url: self.url,
            display_name: self.display_name,
            avatar_url: self.avatar_url,
            avatar_hash: None,
            bio: self.bio,
            location: self.location,
            website: self.website,
            email: self.email,
            followers: None,
            following: None,
            joined_at: self.joined_at,
            last_active: self.last_active,
            extra: Value::Object(extra),
            evidence: vec![Evidence {
                source: evidence_source,
                url: self.evidence_url,
                snippet: self.evidence_snippet,
                observed_at: Utc::now(),
            }],
            confidence: self.confidence,
        }
    }
}

async fn emailrep(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let email = query.value.trim();
    if !valid_email(email) {
        return Ok(Vec::new());
    }
    // Anonymous API documented at https://emailrep.io/ (rate limited; a key is
    // optional there, not required by this adapter).
    let url = format!("https://emailrep.io/{}", enc(email));
    let Some((data, _)) = get_json(ctx, "EmailRep", &url).await? else {
        return Ok(Vec::new());
    };
    if data.get("email").is_none() && data.get("details").is_none() {
        return Ok(Vec::new());
    }
    let details = data.get("details").unwrap_or(&Value::Null);
    let reputation = str_field(&data, "reputation").unwrap_or("unknown");
    let references = u64_field(&data, "references").unwrap_or(0);
    let suspicious = data.get("suspicious").and_then(Value::as_bool);
    let profiles = strings(details.get("profiles"));
    let bio = format!(
        "Third-party email reputation: {reputation}; references: {references}; suspicious: {}.{}",
        suspicious.map_or("unknown".to_owned(), |value| value.to_string()),
        if profiles.is_empty() { String::new() } else { format!(" Reported profile names: {}.", profiles.join(", ")) }
    );
    Ok(vec![Card::new(
        "EmailRep",
        email,
        &url,
        &url,
        "email_reputation",
        "third-party reputation signals; not identity or deliverability proof",
        Confidence::Weak,
    )
    .email(Some(email.to_owned()))
    .bio(Some(bio))
    .raw(data)
    .build()])
}

async fn xposed_or_not(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let email = query.value.trim();
    if !valid_email(email) {
        return Ok(Vec::new());
    }
    // Deliberately use breach analytics and select metadata fields only. The
    // password endpoint and all credential/password material are out of scope.
    let url = format!("https://api.xposedornot.com/v1/breach-analytics?email={}", enc(email));
    let Some((data, _)) = get_json(ctx, "XposedOrNot", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_xposed_or_not(&data, email, &url))
}

fn parse_xposed_or_not(data: &Value, email: &str, evidence: &str) -> Vec<Profile> {
    let empty = Vec::new();
    let details = data
        .pointer("/ExposedBreaches/breaches_details")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let total_indexed = details.len();
    let mut breaches = Vec::new();
    let mut names = Vec::new();
    for breach in details.iter().take(MAX_RESULTS) {
        let name = str_field(breach, "breach").or_else(|| str_field(breach, "name"));
        let domain = str_field(breach, "domain");
        let date = str_field(breach, "xposed_date").or_else(|| str_field(breach, "breachedDate"));
        let records = u64_field(breach, "xposed_records").or_else(|| u64_field(breach, "exposedRecords"));
        let data_classes = breach
            .get("xposed_data")
            .map(|value| strings(Some(value)))
            .or_else(|| breach.get("exposedData").map(|value| strings(Some(value))))
            .unwrap_or_default();
        if let Some(name) = name {
            names.push(name.to_owned());
        }
        breaches.push(json!({
            "name": name,
            "domain": domain,
            "date": date,
            "records": records,
            "industry": str_field(breach, "industry"),
            "verified": breach.get("verified"),
            "exposed_data_classes": data_classes,
        }));
    }
    if names.is_empty() {
        if let Some(summary) = data.pointer("/BreachesSummary/site").and_then(Value::as_str) {
            names.extend(
                summary
                    .split([';', ','])
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            );
        }
    }
    if breaches.is_empty() && names.is_empty() {
        return Vec::new();
    }
    let bio = format!(
        "Public breach metadata reports {} record(s): {}. No credentials were requested or retrieved.",
        total_indexed.max(names.len()),
        clean_text(&names.join(", "), 800)
    );
    vec![Card::new(
        "XposedOrNot",
        email,
        evidence,
        evidence,
        "breach_metadata",
        "public breach names/dates/data classes only; no credential data",
        Confidence::Medium,
    )
    .email(Some(email.to_owned()))
    .bio(Some(bio))
    .raw(json!({
        "email": email,
        "breaches": breaches,
        "summary_names": names,
        "total_indexed": total_indexed,
        "metadata_capped_at": MAX_RESULTS,
        "credential_values_included": false,
    }))
    .build()]
}

async fn openpgp(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let email = query.value.trim();
    if !valid_email(email) {
        return Ok(Vec::new());
    }
    // HKP op=index returns metadata only (Hagrid intentionally has no vindex).
    let url = format!(
        "https://keys.openpgp.org/pks/lookup?op=index&options=mr&search={}",
        enc(email)
    );
    let Some(fetched) = get_text(ctx, "keys.openpgp.org", &url, SMALL_JSON_BODY_CAP).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_openpgp_index(&fetched.body, email, &url))
}

fn openpgp_algorithm(id: &str) -> &str {
    match id {
        "1" | "2" | "3" => "RSA",
        "16" => "ElGamal",
        "17" => "DSA",
        "18" => "ECDH",
        "19" => "ECDSA",
        "22" => "EdDSA",
        _ => "unknown/other",
    }
}

fn parse_openpgp_index(body: &str, email: &str, evidence: &str) -> Vec<Profile> {
    let mut public_key: Option<Vec<&str>> = None;
    let mut user_ids = Vec::new();
    for line in body.lines().take(128) {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.first() {
            Some(&"pub") if fields.len() >= 5 && public_key.is_none() => public_key = Some(fields),
            Some(&"uid") if fields.len() >= 2 && user_ids.len() < 8 => {
                if let Ok(uid) = urlencoding::decode(fields[1]) {
                    if let Some(uid) = opt_text(Some(&uid), 512) {
                        user_ids.push(uid);
                    }
                }
            }
            _ => {}
        }
    }
    let Some(key) = public_key else {
        return Vec::new();
    };
    let key_id = key.get(1).copied().unwrap_or_default();
    if key_id.is_empty() || !key_id.chars().all(|character| character.is_ascii_hexdigit()) {
        return Vec::new();
    }
    let algorithm_id = key.get(2).copied().unwrap_or("unknown");
    let bits = key.get(3).and_then(|value| value.parse::<u32>().ok());
    let created = key.get(4).and_then(|value| parse_timestamp(value));
    let expires = key.get(5).and_then(|value| parse_timestamp(value));
    let flags = key.get(6).copied().unwrap_or("");
    let display_name = user_ids.first().and_then(|uid| {
        uid.split('<').next().map(str::trim).filter(|name| !name.is_empty()).map(str::to_owned)
    });
    let raw = json!({
        "key_id": key_id,
        "algorithm_id": algorithm_id,
        "algorithm": openpgp_algorithm(algorithm_id),
        "bits": bits,
        "created_at": created,
        "expires_at": expires,
        "flags": flags,
        "user_ids": user_ids,
        "lookup": "exact email; owner opt-in required by keys.openpgp.org",
        "key_material_included": false,
    });
    let bio = format!(
        "Published OpenPGP key metadata: {} {}, {} bit(s); {} user ID(s). Email lookup is opt-in.",
        openpgp_algorithm(algorithm_id),
        key_id,
        bits.map_or("unknown".to_owned(), |bits| bits.to_string()),
        raw.get("user_ids").and_then(Value::as_array).map_or(0, Vec::len)
    );
    vec![Card::new(
        "keys.openpgp.org",
        key_id,
        evidence,
        evidence,
        "public_key_metadata",
        "exact-email OpenPGP index metadata; no key material or private data",
        Confidence::Medium,
    )
    .name(display_name)
    .email(Some(email.to_owned()))
    .bio(Some(bio))
    .joined(created)
    .raw(raw)
    .build()]
}

async fn crtsh(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(domain) = normalize_domain(&query.value) else {
        return Ok(Vec::new());
    };
    let url = format!("https://crt.sh/?q={}&output=json", enc(&domain));
    let Some((data, _)) = get_json(ctx, "crt.sh", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_crtsh(&data, &domain))
}

fn certificate_name_matches(name: &str, domain: &str) -> bool {
    let name = name.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    name == domain || name.ends_with(&format!(".{domain}"))
}

fn parse_crtsh(data: &Value, domain: &str) -> Vec<Profile> {
    let Some(records) = data.as_array() else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut profiles = Vec::new();
    for record in records {
        if profiles.len() >= MAX_RESULTS {
            break;
        }
        let id = record.get("id").and_then(|value| {
            value.as_u64().map(|id| id.to_string()).or_else(|| value.as_str().map(str::to_owned))
        });
        let Some(id) = id.filter(|id| id.chars().all(|character| character.is_ascii_digit())) else {
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        let mut names: Vec<String> = record
            .get("name_value")
            .and_then(Value::as_str)
            .into_iter()
            .flat_map(str::lines)
            .chain(str_field(record, "common_name").into_iter())
            .map(str::trim)
            .filter(|name| certificate_name_matches(name, domain))
            .map(|name| bounded_text(name, 253))
            .collect();
        names.sort();
        names.dedup();
        if names.is_empty() {
            continue;
        }
        let evidence = format!("https://crt.sh/?id={id}");
        let common_name = str_field(record, "common_name").unwrap_or(&names[0]);
        let bio = format!(
            "Certificate Transparency entry {id}; issuer: {}; validity: {} to {}.",
            str_field(record, "issuer_name").unwrap_or("unknown"),
            str_field(record, "not_before").unwrap_or("unknown"),
            str_field(record, "not_after").unwrap_or("unknown")
        );
        profiles.push(
            Card::new(
                "crt.sh",
                common_name,
                &evidence,
                &evidence,
                "certificate_transparency",
                "historical certificate record; not proof of current control or ownership",
                Confidence::Medium,
            )
            .name(Some(common_name.to_owned()))
            .bio(Some(bio))
            .raw(json!({
                "id": id,
                "issuer_ca_id": record.get("issuer_ca_id"),
                "issuer_name": record.get("issuer_name"),
                "common_name": record.get("common_name"),
                "matching_names": names,
                "not_before": record.get("not_before"),
                "not_after": record.get("not_after"),
                "serial_number": record.get("serial_number"),
                "queried_domain": domain,
            }))
            .build(),
        );
    }
    profiles
}

async fn wayback_availability(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some((target, _)) = archive_target(query) else {
        return Ok(Vec::new());
    };
    let url = format!("https://archive.org/wayback/available?url={}", enc(&target));
    let Some((data, _)) = get_json(ctx, "Wayback availability", &url).await? else {
        return Ok(Vec::new());
    };
    let closest = data.pointer("/archived_snapshots/closest").cloned().unwrap_or(Value::Null);
    let snapshot = str_field(&closest, "url").and_then(|url| web_url(url, None));
    let available = closest.get("available").and_then(Value::as_bool).unwrap_or(false);
    let Some(snapshot) = snapshot.filter(|_| available) else {
        return Ok(Vec::new());
    };
    let timestamp = str_field(&closest, "timestamp");
    Ok(vec![Card::new(
        "Wayback Machine",
        &target,
        &snapshot,
        &url,
        "web_archive_snapshot",
        "closest archived snapshot; historical and not a current identity signal",
        Confidence::Medium,
    )
    .name(Some(format!("Archived snapshot of {target}")))
    .website(Some(target.clone()))
    .bio(Some(format!("Wayback reports a closest snapshot{}.", timestamp.map_or(String::new(), |ts| format!(" at {ts}")))))
    .raw(json!({"requested_target": target, "snapshot": closest}))
    .build()])
}

fn cdx_objects(data: &Value) -> Vec<Value> {
    let Some(rows) = data.as_array() else {
        return Vec::new();
    };
    let Some(headers) = rows.first().and_then(Value::as_array) else {
        return Vec::new();
    };
    rows.iter()
        .skip(1)
        .take(MAX_RESULTS)
        .filter_map(Value::as_array)
        .map(|row| {
            let mut object = Map::new();
            for (key, value) in headers.iter().zip(row) {
                if let Some(key) = key.as_str() {
                    object.insert(key.to_owned(), value.clone());
                }
            }
            Value::Object(object)
        })
        .collect()
}

async fn wayback_cdx(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some((target, is_domain)) = archive_target(query) else {
        return Ok(Vec::new());
    };
    let match_type = if is_domain { "domain" } else { "exact" };
    let url = format!(
        "https://web.archive.org/cdx/search/cdx?url={}&matchType={match_type}&output=json&filter=statuscode:200&collapse=urlkey&limit={MAX_RESULTS}&fl=timestamp,original,mimetype,statuscode,digest",
        enc(&target)
    );
    let Some((data, _)) = get_json(ctx, "Wayback CDX", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_wayback_cdx(&data, &target, &url))
}

fn parse_wayback_cdx(data: &Value, target: &str, evidence: &str) -> Vec<Profile> {
    let mut profiles = Vec::new();
    for row in cdx_objects(data) {
        let Some(timestamp) = str_field(&row, "timestamp").filter(|ts| ts.len() == 14 && ts.chars().all(|c| c.is_ascii_digit())) else {
            continue;
        };
        let Some(original) = str_field(&row, "original").and_then(|url| web_url(url, None)) else {
            continue;
        };
        let replay = format!("https://web.archive.org/web/{timestamp}id_/{original}");
        if replay.len() > MAX_URL_LEN {
            continue;
        }
        profiles.push(
            Card::new(
                "Wayback CDX",
                &original,
                &replay,
                evidence,
                "web_archive_index",
                "indexed historical capture; not current content or identity proof",
                Confidence::Medium,
            )
            .name(Some(original.clone()))
            .website(Some(original))
            .bio(Some(format!("Archived HTTP 200 capture at {timestamp}.")))
            .raw(json!({"requested_target": target, "capture": row}))
            .build(),
        );
    }
    profiles
}

async fn common_crawl(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some((target, is_domain)) = archive_target(query) else {
        return Ok(Vec::new());
    };
    let collections_url = "https://index.commoncrawl.org/collinfo.json";
    let Some((collections, _)) = get_json_capped(ctx, "Common Crawl", collections_url, SMALL_JSON_BODY_CAP).await? else {
        return Ok(Vec::new());
    };
    let Some(collection) = collections.as_array().and_then(|items| {
        items
            .iter()
            .find(|item| str_field(*item, "id").is_some() && str_field(*item, "cdx-api").is_some())
    }) else {
        return Ok(Vec::new());
    };
    let index = str_field(collection, "id").unwrap_or("unknown");
    let api = str_field(collection, "cdx-api").unwrap();
    let match_type = if is_domain { "domain" } else { "exact" };
    let url = format!(
        "{api}?url={}&matchType={match_type}&output=json&filter=status:200&collapse=urlkey&limit={MAX_RESULTS}",
        enc(&target)
    );
    let Some((data, _)) = get_json(ctx, "Common Crawl", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_common_crawl(&data, index, &target, &url))
}

fn parse_common_crawl(data: &Value, index: &str, target: &str, evidence: &str) -> Vec<Profile> {
    data.as_array()
        .into_iter()
        .flatten()
        .take(MAX_RESULTS)
        .filter_map(|row| {
            let original = str_field(row, "url").and_then(|url| web_url(url, None))?;
            let timestamp = str_field(row, "timestamp");
            Some(
                Card::new(
                    "Common Crawl",
                    &original,
                    &original,
                    evidence,
                    "web_archive_index",
                    "Common Crawl index record; archived observation, not current identity proof",
                    Confidence::Medium,
                )
                .name(Some(original.clone()))
                .website(Some(original))
                .bio(Some(format!("Indexed in {index}{}.", timestamp.map_or(String::new(), |ts| format!(" at {ts}")))))
                .raw(json!({"requested_target": target, "index": index, "record": row}))
                .build(),
            )
        })
        .collect()
}

async fn urlscan(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let search = match &query.kind {
        QueryKind::Domain => normalize_domain(&query.value).map(|domain| format!("domain:{domain}")),
        QueryKind::Ip => ip_query(query).map(|ip| format!("ip:{ip}")),
        QueryKind::Url => normalize_http_url(&query.value).map(|url| {
            format!("page.url:\"{}\"", url.replace('\\', "\\\\").replace('"', "\\\""))
        }),
        _ => None,
    };
    let Some(search) = search else {
        return Ok(Vec::new());
    };
    // Search existing public scans only. No URL is submitted for a new scan.
    let url = format!("https://urlscan.io/api/v1/search/?q={}&size={MAX_RESULTS}", enc(&search));
    let Some((data, _)) = get_json(ctx, "urlscan.io", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_urlscan(&data, &search, &url))
}

fn parse_urlscan(data: &Value, search: &str, search_evidence: &str) -> Vec<Profile> {
    data.get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RESULTS)
        .filter_map(|result| {
            let id = str_field(result, "_id");
            let evidence = id
                .filter(|id| id.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
                .map(|id| format!("https://urlscan.io/result/{id}/"))
                .unwrap_or_else(|| search_evidence.to_owned());
            let page = result.get("page").unwrap_or(&Value::Null);
            let task = result.get("task").unwrap_or(&Value::Null);
            let observed_url = str_field(page, "url")
                .or_else(|| str_field(task, "url"))
                .and_then(|url| web_url(url, None));
            let handle = str_field(page, "domain")
                .or_else(|| str_field(page, "ip"))
                .or_else(|| observed_url.as_deref())?;
            let malicious = result.pointer("/verdicts/overall/malicious").and_then(Value::as_bool);
            let bio = format!(
                "Existing public urlscan observation{}{}{}.",
                observed_url.as_ref().map_or(String::new(), |url| format!(" for {url}")),
                str_field(page, "ip").map_or(String::new(), |ip| format!("; observed IP {ip}")),
                malicious.map_or(String::new(), |value| format!("; urlscan malicious verdict: {value}"))
            );
            Some(
                Card::new(
                    "urlscan.io",
                    handle,
                    &evidence,
                    &evidence,
                    "public_scan_index",
                    "existing third-party scan only; no scan submitted and no ownership inferred",
                    Confidence::Medium,
                )
                .name(observed_url.clone())
                .website(observed_url)
                .bio(Some(bio))
                .raw(json!({
                    "query": search,
                    "id": id,
                    "task": {"time": task.get("time"), "url": task.get("url"), "visibility": task.get("visibility")},
                    "page": {"url": page.get("url"), "domain": page.get("domain"), "ip": page.get("ip"), "asn": page.get("asn"), "asnname": page.get("asnname"), "country": page.get("country"), "server": page.get("server"), "status": page.get("status")},
                    "verdict": result.pointer("/verdicts/overall"),
                }))
                .build(),
            )
        })
        .collect()
}

async fn internetdb(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(ip) = ip_query(query) else {
        return Ok(Vec::new());
    };
    let url = format!("https://internetdb.shodan.io/{}", enc(&ip));
    let Some((data, _)) = get_json(ctx, "Shodan InternetDB", &url).await? else {
        return Ok(Vec::new());
    };
    if data.get("ip").is_none() && data.get("ports").is_none() && data.get("hostnames").is_none() {
        return Ok(Vec::new());
    }
    let ports = data.get("ports").and_then(Value::as_array).map_or(0, Vec::len);
    let vulnerabilities = strings(data.get("vulns"));
    let hostnames = strings(data.get("hostnames"));
    let tags = strings(data.get("tags"));
    Ok(vec![Card::new(
        "Shodan InternetDB",
        &ip,
        &url,
        &url,
        "passive_ip_index",
        "existing Shodan InternetDB observation; no active scan; not identity proof",
        Confidence::Medium,
    )
    .bio(Some(format!("InternetDB lists {ports} port observation(s), {} hostname(s), and {} CVE identifier(s).", hostnames.len(), vulnerabilities.len())))
    .raw(json!({
        "ip": data.get("ip"),
        "ports": data.get("ports"),
        "cpes": data.get("cpes"),
        "vulns": vulnerabilities,
        "hostnames": hostnames,
        "tags": tags,
        "active_scan_performed": false,
    }))
    .build()])
}

async fn ripestat(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(ip) = ip_query(query) else {
        return Ok(Vec::new());
    };
    let url = format!("https://stat.ripe.net/data/network-info/data.json?resource={}", enc(&ip));
    let Some((data, _)) = get_json(ctx, "RIPEstat", &url).await? else {
        return Ok(Vec::new());
    };
    let network = data.get("data").unwrap_or(&Value::Null);
    let prefix = str_field(network, "prefix");
    let asns = network
        .get("asns")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
        .unwrap_or_default();
    if prefix.is_none() && asns.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![Card::new(
        "RIPEstat",
        &ip,
        format!("https://stat.ripe.net/{ip}"),
        &url,
        "network_routing",
        "RIR/BGP routing context for an IP; location and identity are not inferred",
        Confidence::Medium,
    )
    .bio(Some(format!("RIPEstat network info: prefix {}; announced by {}.", prefix.unwrap_or("unknown"), if asns.is_empty() { "unknown ASN".to_owned() } else { asns.iter().map(|asn| format!("AS{asn}")).collect::<Vec<_>>().join(", ") })))
    .raw(json!({"resource": ip, "prefix": prefix, "asns": asns, "query_id": data.get("query_id")}))
    .build()])
}

async fn bgpview(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(ip) = ip_query(query) else {
        return Ok(Vec::new());
    };
    let url = format!("https://api.bgpview.io/ip/{ip}");
    let Some((data, _)) = get_json(ctx, "BGPView", &url).await? else {
        return Ok(Vec::new());
    };
    let network = data.get("data").unwrap_or(&Value::Null);
    let prefixes = network.get("prefixes").and_then(Value::as_array);
    let Some(prefixes) = prefixes.filter(|prefixes| !prefixes.is_empty()) else {
        return Ok(Vec::new());
    };
    let selected: Vec<Value> = prefixes
        .iter()
        .take(8)
        .map(|prefix| {
            json!({
                "prefix": prefix.get("prefix"),
                "name": prefix.get("name"),
                "description": prefix.get("description"),
                "country_code": prefix.get("country_code"),
                "asn": prefix.get("asn"),
            })
        })
        .collect();
    let first = &prefixes[0];
    let asn = first.pointer("/asn/asn").and_then(Value::as_u64);
    let org = first.pointer("/asn/description").and_then(Value::as_str).or_else(|| str_field(first, "description"));
    Ok(vec![Card::new(
        "BGPView",
        &ip,
        format!("https://bgpview.io/ip/{ip}"),
        &url,
        "network_routing",
        "third-party BGP/RIR context; not physical location or identity proof",
        Confidence::Medium,
    )
    .name(org.map(str::to_owned))
    .bio(Some(format!("BGPView reports {} prefix record(s){}{}.", prefixes.len(), str_field(first, "prefix").map_or(String::new(), |prefix| format!("; first prefix {prefix}")), asn.map_or(String::new(), |asn| format!("; AS{asn}")))))
    .raw(json!({
        "ip": ip,
        "prefixes": selected,
        "rir_allocation": network.get("rir_allocation"),
        "prefixes_capped_at": 8,
    }))
    .build()])
}

async fn ipinfo(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(ip) = ip_query(query) else {
        return Ok(Vec::new());
    };
    // The basic endpoint works without a token. Users needing higher quotas can
    // configure their HTTP layer; no token is ever placed in evidence metadata.
    let url = format!("https://ipinfo.io/{}/json", enc(&ip));
    let Some((data, _)) = get_json(ctx, "ipinfo.io", &url).await? else {
        return Ok(Vec::new());
    };
    if data.get("ip").is_none() && data.get("org").is_none() && data.get("country").is_none() {
        return Ok(Vec::new());
    }
    let location = ["city", "region", "country"]
        .iter()
        .filter_map(|key| str_field(&data, key))
        .collect::<Vec<_>>()
        .join(", ");
    let location = opt_text(Some(&location), 300);
    Ok(vec![Card::new(
        "ipinfo.io",
        &ip,
        format!("https://ipinfo.io/{ip}"),
        &url,
        "ip_geolocation_hint",
        "third-party approximate IP geolocation/network hint; not identity or precise location",
        Confidence::Weak,
    )
    .location(location.clone())
    .bio(Some(format!("ipinfo network/location hint: {}{}.", str_field(&data, "org").unwrap_or("unknown network"), location.as_ref().map_or(String::new(), |location| format!("; {location}")))))
    .raw(json!({
        "ip": data.get("ip"),
        "hostname": data.get("hostname"),
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country"),
        "loc": data.get("loc"),
        "org": data.get("org"),
        "postal": data.get("postal"),
        "timezone": data.get("timezone"),
        "anycast": data.get("anycast"),
        "bogon": data.get("bogon"),
    }))
    .build()])
}

async fn duckduckgo(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let cleaned = query.value.replace(['\\', '"'], " ");
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    let exact_query = format!("\"{cleaned}\"");
    let url = format!("https://html.duckduckgo.com/html/?q={}", enc(&exact_query));
    let Some(fetched) = get_text(ctx, "DuckDuckGo", &url, HTML_BODY_CAP).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_duckduckgo(&fetched.body, &exact_query, &url))
}

fn decode_form_component(value: &str) -> Option<String> {
    urlencoding::decode(&value.replace('+', " ")).ok().map(|text| text.into_owned())
}

fn duckduckgo_result_url(href: &str) -> Option<String> {
    let base = reqwest::Url::parse("https://html.duckduckgo.com/").ok()?;
    let absolute = if href.starts_with("//") {
        format!("https:{href}")
    } else {
        base.join(href).ok()?.into()
    };
    let parsed = reqwest::Url::parse(&absolute).ok()?;
    for (key, value) in parsed.query_pairs() {
        if key == "uddg" {
            return web_url(&value, None);
        }
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host == "duckduckgo.com" || host.ends_with(".duckduckgo.com") {
        return None;
    }
    web_url(parsed.as_str(), None)
}

fn parse_duckduckgo(body: &str, exact_query: &str, evidence: &str) -> Vec<Profile> {
    let document = Html::parse_document(body);
    let result_selector = Selector::parse(".result").unwrap();
    let link_selector = Selector::parse("a.result__a").unwrap();
    let snippet_selector = Selector::parse(".result__snippet").unwrap();
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();
    for result in document.select(&result_selector) {
        if profiles.len() >= MAX_RESULTS {
            break;
        }
        let classes = result.value().attr("class").unwrap_or("");
        if classes.split_whitespace().any(|class| class == "result--ad") {
            continue;
        }
        let Some(link) = result.select(&link_selector).next() else {
            continue;
        };
        let Some(result_url) = link.value().attr("href").and_then(duckduckgo_result_url) else {
            continue;
        };
        if !seen.insert(result_url.clone()) {
            continue;
        }
        let title = opt_text(Some(&link.text().collect::<Vec<_>>().join(" ")), 500);
        let Some(title) = title else {
            continue;
        };
        let snippet = result
            .select(&snippet_selector)
            .next()
            .map(|element| element.text().collect::<Vec<_>>().join(" "))
            .and_then(|text| opt_text(Some(&text), 1_000));
        let host = reqwest::Url::parse(&result_url).ok().and_then(|url| url.host_str().map(str::to_owned)).unwrap_or_else(|| "web".to_owned());
        profiles.push(
            Card::new(
                &format!("DuckDuckGo / {host}"),
                &title,
                &result_url,
                evidence,
                "web_search_result",
                "exact-query public search result; a lead only, not identity proof",
                Confidence::Weak,
            )
            .name(Some(title.clone()))
            .website(Some(result_url.clone()))
            .bio(snippet.clone())
            .snippet(snippet.clone().or_else(|| Some(title.clone())))
            .raw(json!({
                "exact_query": exact_query,
                "rank": profiles.len() + 1,
                "title": title,
                "result_url": result_url,
                "snippet": snippet,
            }))
            .build(),
        );
    }
    profiles
}

fn research_text(query: &Query) -> Option<String> {
    opt_text(Some(query.value.trim()), 300).filter(|text| !text.is_empty())
}

async fn wikidata(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(search) = research_text(query) else {
        return Ok(Vec::new());
    };
    let url = format!(
        "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={}&language=en&format=json&limit={MAX_RESULTS}&type=item",
        enc(&search)
    );
    let Some((data, _)) = get_json(ctx, "Wikidata", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_wikidata(&data, &search, &url))
}

fn parse_wikidata(data: &Value, search: &str, evidence: &str) -> Vec<Profile> {
    data.get("search")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RESULTS)
        .filter_map(|entity| {
            let id = str_field(entity, "id")?;
            if !id.strip_prefix('Q').is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit())) {
                return None;
            }
            let url = format!("https://www.wikidata.org/wiki/{id}");
            let label = opt_text(str_field(entity, "label"), 500);
            let description = opt_text(str_field(entity, "description"), 1_000);
            Some(
                Card::new(
                    "Wikidata",
                    label.as_deref().unwrap_or(id),
                    &url,
                    evidence,
                    "knowledge_graph_search",
                    "entity-search match; a shared name does not establish identity",
                    Confidence::Weak,
                )
                .name(label)
                .website(str_field(entity, "concepturi").and_then(|url| web_url(url, None)).or_else(|| Some(url.clone())))
                .bio(description)
                .raw(json!({"query": search, "entity": entity}))
                .build(),
            )
        })
        .collect()
}

async fn wikipedia(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(search) = research_text(query) else {
        return Ok(Vec::new());
    };
    let url = format!(
        "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={}&srlimit={MAX_RESULTS}&format=json&utf8=1",
        enc(&search)
    );
    let Some((data, _)) = get_json(ctx, "Wikipedia", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_wikipedia(&data, &search, &url))
}

fn fragment_text(fragment: &str) -> String {
    Html::parse_fragment(fragment).root_element().text().collect::<Vec<_>>().join(" ")
}

fn parse_wikipedia(data: &Value, search: &str, evidence: &str) -> Vec<Profile> {
    data.pointer("/query/search")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RESULTS)
        .filter_map(|article| {
            let title = opt_text(str_field(article, "title"), 500)?;
            let article_url = format!("https://en.wikipedia.org/wiki/{}", enc(&title.replace(' ', "_")));
            let snippet = opt_text(Some(&fragment_text(str_field(article, "snippet").unwrap_or(""))), 1_000);
            Some(
                Card::new(
                    "Wikipedia",
                    &title,
                    &article_url,
                    evidence,
                    "encyclopedia_search",
                    "Wikipedia text/entity match; not identity proof",
                    Confidence::Weak,
                )
                .name(Some(title.clone()))
                .website(Some(article_url))
                .bio(snippet.clone())
                .snippet(snippet)
                .raw(json!({
                    "query": search,
                    "title": title,
                    "pageid": article.get("pageid"),
                    "timestamp": article.get("timestamp"),
                    "wordcount": article.get("wordcount"),
                }))
                .build(),
            )
        })
        .collect()
}

async fn openalex(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(search) = research_text(query) else {
        return Ok(Vec::new());
    };
    let url = format!("https://api.openalex.org/authors?search={}&per-page={MAX_RESULTS}", enc(&search));
    let Some((data, _)) = get_json(ctx, "OpenAlex", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_openalex(&data, &search, &url))
}

fn parse_openalex(data: &Value, search: &str, evidence: &str) -> Vec<Profile> {
    data.get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RESULTS)
        .filter_map(|author| {
            let name = opt_text(str_field(author, "display_name"), 500)?;
            let openalex_url = str_field(author, "id").and_then(|url| web_url(url, None))?;
            let orcid = str_field(author, "orcid").and_then(|url| web_url(url, None));
            let mut institutions: Vec<Value> = author
                .get("last_known_institutions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .take(3)
                .map(|institution| json!({"name": institution.get("display_name"), "country_code": institution.get("country_code"), "ror": institution.get("ror")}))
                .collect();
            if institutions.is_empty() {
                if let Some(institution) = author.get("last_known_institution").filter(|value| value.is_object()) {
                    institutions.push(json!({"name": institution.get("display_name"), "country_code": institution.get("country_code"), "ror": institution.get("ror")}));
                }
            }
            let works = u64_field(author, "works_count").unwrap_or(0);
            let citations = u64_field(author, "cited_by_count").unwrap_or(0);
            let institution_names = institutions
                .iter()
                .filter_map(|institution| institution.get("name").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join(", ");
            let bio = format!(
                "OpenAlex researcher-search match: {works} work(s), {citations} citation(s){}.",
                if institution_names.is_empty() { String::new() } else { format!("; institution metadata: {institution_names}") }
            );
            Some(
                Card::new(
                    "OpenAlex",
                    &name,
                    &openalex_url,
                    evidence,
                    "researcher_search",
                    "bibliographic name/keyword match; authorship and identity require corroboration",
                    Confidence::Weak,
                )
                .name(Some(name))
                .website(orcid.clone().or_else(|| Some(openalex_url)))
                .bio(Some(bio))
                .raw(json!({
                    "query": search,
                    "openalex_id": author.get("id"),
                    "orcid": orcid,
                    "display_name_alternatives": author.get("display_name_alternatives"),
                    "works_count": works,
                    "cited_by_count": citations,
                    "summary_stats": author.get("summary_stats"),
                    "institutions": institutions,
                }))
                .build(),
            )
        })
        .collect()
}

async fn crossref(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(search) = research_text(query) else {
        return Ok(Vec::new());
    };
    let parameter = if matches!(&query.kind, QueryKind::Name) { "query.author" } else { "query.bibliographic" };
    let url = format!("https://api.crossref.org/works?{parameter}={}&rows={MAX_RESULTS}", enc(&search));
    let Some((data, _)) = get_json(ctx, "Crossref", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_crossref(&data, &search, &url))
}

fn parse_crossref(data: &Value, search: &str, evidence: &str) -> Vec<Profile> {
    data.pointer("/message/items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RESULTS)
        .filter_map(|work| {
            let title = work
                .get("title")
                .and_then(Value::as_array)
                .and_then(|titles| titles.first())
                .and_then(Value::as_str)
                .and_then(|title| opt_text(Some(title), 800))?;
            let doi = str_field(work, "DOI");
            let work_url = str_field(work, "URL")
                .and_then(|url| web_url(url, None))
                .or_else(|| doi.and_then(|doi| web_url(&format!("https://doi.org/{}", enc(doi)), None)))?;
            let authors: Vec<Value> = work
                .get("author")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .take(6)
                .map(|author| {
                    let full_name = [str_field(author, "given"), str_field(author, "family")]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" ");
                    json!({
                        "name": str_field(author, "name").map(str::to_owned).or_else(|| opt_text(Some(&full_name), 300)),
                        "orcid": author.get("ORCID"),
                        "affiliation": author.get("affiliation"),
                    })
                })
                .collect();
            let container = work
                .get("container-title")
                .and_then(Value::as_array)
                .and_then(|titles| titles.first())
                .and_then(Value::as_str);
            let bio = format!(
                "Crossref work match: {}; {}{}{}.",
                str_field(work, "type").unwrap_or("work"),
                container.unwrap_or("unknown venue"),
                doi.map_or(String::new(), |doi| format!("; DOI {doi}")),
                u64_field(work, "is-referenced-by-count").map_or(String::new(), |count| format!("; {count} Crossref citation(s)"))
            );
            Some(
                Card::new(
                    "Crossref",
                    &title,
                    &work_url,
                    evidence,
                    "scholarly_work_search",
                    "publication metadata match; does not by itself identify a person",
                    Confidence::Weak,
                )
                .name(Some(title))
                .website(Some(work_url))
                .bio(Some(bio))
                .raw(json!({
                    "query": search,
                    "doi": doi,
                    "type": work.get("type"),
                    "publisher": work.get("publisher"),
                    "container_title": container,
                    "authors": authors,
                    "published": work.get("published"),
                    "cited_by_count": work.get("is-referenced-by-count"),
                }))
                .build(),
            )
        })
        .collect()
}

async fn gdelt(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let search = match &query.kind {
        QueryKind::Domain => normalize_domain(&query.value).map(|domain| format!("domainis:{domain}")),
        QueryKind::Name | QueryKind::Keyword => research_text(query).map(|text| {
            let phrase = text.replace(['\\', '"'], " ");
            format!("\"{}\"", phrase.split_whitespace().collect::<Vec<_>>().join(" "))
        }),
        _ => None,
    };
    let Some(search) = search else {
        return Ok(Vec::new());
    };
    let url = format!(
        "https://api.gdeltproject.org/api/v2/doc/doc?query={}&mode=artlist&maxrecords={MAX_RESULTS}&format=json&sort=hybridrel",
        enc(&search)
    );
    let Some((data, _)) = get_json(ctx, "GDELT", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_gdelt(&data, &search, &url))
}

fn parse_gdelt(data: &Value, search: &str, evidence: &str) -> Vec<Profile> {
    data.get("articles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_RESULTS)
        .filter_map(|article| {
            let article_url = str_field(article, "url").and_then(|url| web_url(url, None))?;
            let title = opt_text(str_field(article, "title"), 800).unwrap_or_else(|| article_url.clone());
            let domain = str_field(article, "domain");
            let seen = str_field(article, "seendate");
            let context = [
                domain.map(str::to_owned),
                seen.map(str::to_owned),
                str_field(article, "language").map(|language| format!("language {language}")),
                str_field(article, "sourcecountry").map(|country| format!("source country {country}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            Some(
                Card::new(
                    "GDELT",
                    &title,
                    &article_url,
                    evidence,
                    "news_index_search",
                    "GDELT news-index query match; article content is not identity proof",
                    Confidence::Weak,
                )
                .name(Some(title))
                .avatar(str_field(article, "socialimage").and_then(|url| web_url(url, None)))
                .website(Some(article_url))
                .bio(opt_text(Some(&format!("GDELT-indexed article. {context}")), 1_200))
                .raw(json!({
                    "query": search,
                    "url": article.get("url"),
                    "title": article.get("title"),
                    "domain": domain,
                    "seendate": seen,
                    "language": article.get("language"),
                    "sourcecountry": article.get("sourcecountry"),
                }))
                .build(),
            )
        })
        .collect()
}

fn base58_decode(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() > 128 {
        return None;
    }
    let mut little_endian = Vec::new();
    for character in value.chars() {
        let digit = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".find(character)? as u32;
        let mut carry = digit;
        for byte in &mut little_endian {
            let next = (*byte as u32) * 58 + carry;
            *byte = next as u8;
            carry = next >> 8;
        }
        while carry > 0 {
            little_endian.push(carry as u8);
            carry >>= 8;
        }
    }
    let leading_zeroes = value.chars().take_while(|character| *character == '1').count();
    little_endian.extend(std::iter::repeat_n(0, leading_zeroes));
    little_endian.reverse();
    Some(little_endian)
}

fn bitcoin_address(input: &str) -> Option<String> {
    let mut address = input.trim();
    if address.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("bitcoin:")) {
        address = &address[8..];
    }
    address = address.split(['?', '&']).next()?.trim();
    if !(14..=100).contains(&address.len()) || address.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = address.to_ascii_lowercase();
    if lower.starts_with("bc1") {
        let has_upper = address.chars().any(char::is_uppercase);
        let has_lower = address.chars().any(char::is_lowercase);
        if has_upper && has_lower {
            return None;
        }
        let valid = address[3..].chars().all(|character| {
            "qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(character.to_ascii_lowercase())
        });
        return valid.then(|| address.to_owned());
    }
    if address.starts_with('1') || address.starts_with('3') {
        return base58_decode(address).filter(|decoded| decoded.len() == 25).map(|_| address.to_owned());
    }
    None
}

fn format_bitcoin(satoshis: u64) -> String {
    format!("{}.{:08} BTC", satoshis / 100_000_000, satoshis % 100_000_000)
}

async fn blockstream_bitcoin(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(address) = bitcoin_address(&query.value) else {
        return Ok(Vec::new());
    };
    let url = format!("https://blockstream.info/api/address/{}", enc(&address));
    let Some((data, _)) = get_json(ctx, "Blockstream Esplora", &url).await? else {
        return Ok(Vec::new());
    };
    Ok(parse_blockstream(&data, &address, &url))
}

fn blockstream_stat(data: &Value, section: &str, field: &str) -> u64 {
    data.get(section).and_then(|stats| u64_field(stats, field)).unwrap_or(0)
}

fn parse_blockstream(data: &Value, address: &str, evidence: &str) -> Vec<Profile> {
    if data.get("address").and_then(Value::as_str).is_some_and(|returned| returned != address) {
        return Vec::new();
    }
    let chain_transactions = blockstream_stat(data, "chain_stats", "tx_count");
    let mempool_transactions = blockstream_stat(data, "mempool_stats", "tx_count");
    if chain_transactions == 0 && mempool_transactions == 0 {
        return Vec::new();
    }
    let funded = blockstream_stat(data, "chain_stats", "funded_txo_sum");
    let spent = blockstream_stat(data, "chain_stats", "spent_txo_sum");
    let confirmed_balance = funded.saturating_sub(spent);
    let profile_url = format!("https://blockstream.info/address/{address}");
    vec![Card::new(
        "Blockstream Bitcoin",
        address,
        &profile_url,
        evidence,
        "public_blockchain_ledger",
        "exact public-address ledger metadata; not proof of control or ownership",
        Confidence::Medium,
    )
    .bio(Some(format!("Public Bitcoin address: {chain_transactions} confirmed transaction(s), {mempool_transactions} mempool transaction(s); confirmed balance {}.", format_bitcoin(confirmed_balance))))
    .raw(json!({
        "chain": "Bitcoin mainnet",
        "address": address,
        "chain_stats": data.get("chain_stats"),
        "mempool_stats": data.get("mempool_stats"),
        "confirmed_balance_satoshis": confirmed_balance,
        "confirmed_balance": format_bitcoin(confirmed_balance),
        "private_keys_requested": false,
    }))
    .build()]
}

fn solana_address(input: &str) -> Option<String> {
    let mut address = input.trim();
    if address.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("solana:")) {
        address = &address[7..];
    }
    address = address.split(['?', '&']).next()?.trim();
    if !(32..=44).contains(&address.len()) {
        return None;
    }
    base58_decode(address).filter(|decoded| decoded.len() == 32).map(|_| address.to_owned())
}

fn format_sol(lamports: u64) -> String {
    format!("{}.{:09} SOL", lamports / 1_000_000_000, lamports % 1_000_000_000)
}

async fn solana_rpc(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let Some(address) = solana_address(&query.value) else {
        return Ok(Vec::new());
    };
    let endpoint = "https://api.mainnet-beta.solana.com";
    let request = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [&address, {"commitment": "finalized"}]},
        {"jsonrpc": "2.0", "id": 2, "method": "getSignaturesForAddress", "params": [&address, {"limit": 5, "commitment": "finalized"}]}
    ]);
    let Some(data) = post_json(ctx, "Solana public RPC", endpoint, &request).await? else {
        return Ok(Vec::new());
    };
    let responses = data.as_array().cloned().unwrap_or_else(|| vec![data]);
    let mut balance = None;
    let mut signatures = Vec::new();
    let mut errors = Vec::new();
    for response in responses {
        if let Some(error) = response.get("error") {
            errors.push(bounded_json(error));
        }
        match response.get("id").and_then(Value::as_u64) {
            Some(1) => balance = response.pointer("/result/value").and_then(Value::as_u64),
            Some(2) => {
                signatures = response.get("result").and_then(Value::as_array).cloned().unwrap_or_default();
                signatures.truncate(5);
            }
            _ => {}
        }
    }
    if balance.is_none() && signatures.is_empty() {
        if !errors.is_empty() {
            bail!("Solana public RPC returned error metadata: {}", Value::Array(errors));
        }
        return Ok(Vec::new());
    }
    let lamports = balance.unwrap_or(0);
    if lamports == 0 && signatures.is_empty() {
        return Ok(Vec::new());
    }
    let latest = signatures
        .iter()
        .filter_map(|signature| signature.get("blockTime").and_then(Value::as_i64))
        .max()
        .and_then(|timestamp| DateTime::from_timestamp(timestamp, 0));
    let recent: Vec<Value> = signatures
        .iter()
        .map(|signature| json!({
            "signature": signature.get("signature"),
            "slot": signature.get("slot"),
            "blockTime": signature.get("blockTime"),
            "confirmationStatus": signature.get("confirmationStatus"),
            "err": signature.get("err"),
            "memo": signature.get("memo"),
        }))
        .collect();
    let explorer = format!("https://explorer.solana.com/address/{address}");
    Ok(vec![Card::new(
        "Solana public RPC",
        &address,
        &explorer,
        &explorer,
        "public_blockchain_ledger",
        "exact public-address RPC metadata; not proof of control or ownership",
        Confidence::Medium,
    )
    .bio(Some(format!("Public Solana account: balance {}; {} recent signature record(s) returned.", format_sol(lamports), recent.len())))
    .active(latest)
    .raw(json!({
        "chain": "Solana mainnet-beta",
        "address": address,
        "rpc_endpoint": endpoint,
        "commitment": "finalized",
        "lamports": lamports,
        "balance": format_sol(lamports),
        "recent_signatures": recent,
        "recent_signatures_capped_at": 5,
        "rpc_errors": errors,
        "private_keys_requested": false,
    }))
    .build()])
}

#[derive(Default)]
struct JsonLdHints {
    name: Option<String>,
    description: Option<String>,
    url: Option<String>,
    image: Option<String>,
    email: Option<String>,
    telephone: Option<String>,
    address: Option<String>,
    same_as: Vec<String>,
    raw: Vec<Value>,
}

fn schema_image(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(url) => Some(url.clone()),
        Value::Object(object) => object.get("url").and_then(Value::as_str).map(str::to_owned),
        Value::Array(items) => items.iter().find_map(|item| schema_image(Some(item))),
        _ => None,
    }
}

fn schema_address(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(address) => opt_text(Some(address), 500),
        Value::Object(address) => {
            let mut parts = ["streetAddress", "addressLocality", "addressRegion", "postalCode"]
                .iter()
                .filter_map(|key| map_str_field(address, key))
                .collect::<Vec<_>>();
            if let Some(country) = address.get("addressCountry") {
                match country {
                    Value::String(country) => parts.push(country),
                    Value::Object(country) => {
                        if let Some(name) = map_str_field(country, "name") {
                            parts.push(name);
                        }
                    }
                    _ => {}
                }
            }
            opt_text(Some(&parts.join(", ")), 500)
        }
        _ => None,
    }
}

fn collect_jsonld(value: &Value, hints: &mut JsonLdHints, depth: usize) {
    if depth > 3 || hints.raw.len() >= 4 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items.iter().take(12) {
                collect_jsonld(item, hints, depth + 1);
            }
        }
        Value::Object(object) => {
            let has_useful_fields = ["name", "description", "url", "email", "telephone", "address"]
                .iter()
                .any(|key| object.contains_key(*key));
            if has_useful_fields {
                if hints.name.is_none() { hints.name = opt_text(map_str_field(object, "name"), 500); }
                if hints.description.is_none() { hints.description = opt_text(map_str_field(object, "description"), 2_000); }
                if hints.url.is_none() { hints.url = map_str_field(object, "url").map(str::to_owned); }
                if hints.image.is_none() { hints.image = schema_image(object.get("image")); }
                if hints.email.is_none() { hints.email = map_str_field(object, "email").map(str::to_owned); }
                if hints.telephone.is_none() { hints.telephone = map_str_field(object, "telephone").map(str::to_owned); }
                if hints.address.is_none() { hints.address = schema_address(object.get("address")); }
                for same_as in object
                    .get("sameAs")
                    .map(|value| strings(Some(value)))
                    .unwrap_or_default()
                {
                    if hints.same_as.len() < 12 && !hints.same_as.contains(&same_as) {
                        hints.same_as.push(same_as);
                    }
                }
                hints.raw.push(bounded_json(value));
            }
            if let Some(graph) = object.get("@graph") {
                collect_jsonld(graph, hints, depth + 1);
            }
        }
        _ => {}
    }
}

async fn website_metadata(query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
    let target = match &query.kind {
        QueryKind::Domain => normalize_domain(&query.value).map(|domain| format!("https://{domain}/")),
        QueryKind::Url => normalize_http_url(&query.value),
        _ => None,
    };
    let Some(target) = target else {
        return Ok(Vec::new());
    };
    let Some(fetched) = get_text(ctx, "Website metadata", &target, HTML_BODY_CAP).await? else {
        return Ok(Vec::new());
    };
    if fetched.content_type.as_deref().is_some_and(|content_type| {
        let content_type = content_type.to_ascii_lowercase();
        !content_type.starts_with("text/html") && !content_type.starts_with("application/xhtml+xml")
    }) {
        return Ok(Vec::new());
    }
    Ok(parse_website_metadata(&fetched.body, &target, &fetched.final_url))
}

fn parse_website_metadata(body: &str, requested_url: &str, final_url: &str) -> Vec<Profile> {
    let Some(final_url) = web_url(final_url, None) else {
        return Vec::new();
    };
    let Ok(base) = reqwest::Url::parse(&final_url) else {
        return Vec::new();
    };
    let document = Html::parse_document(body);
    let meta_selector = Selector::parse("meta").unwrap();
    let title_selector = Selector::parse("title").unwrap();
    let link_selector = Selector::parse("link").unwrap();
    let anchor_selector = Selector::parse("a[href]").unwrap();
    let script_selector = Selector::parse("script").unwrap();

    let mut og_title = None;
    let mut og_description = None;
    let mut og_image = None;
    let mut og_url = None;
    let mut site_name = None;
    for meta in document.select(&meta_selector).take(512) {
        let key = meta
            .value()
            .attr("property")
            .or_else(|| meta.value().attr("name"))
            .unwrap_or("")
            .to_ascii_lowercase();
        let content = meta.value().attr("content");
        match (key.as_str(), content) {
            ("og:title" | "twitter:title", content) if og_title.is_none() => og_title = content.and_then(|text| opt_text(Some(text), 500)),
            ("og:description" | "twitter:description" | "description", content) if og_description.is_none() => og_description = content.and_then(|text| opt_text(Some(text), 2_000)),
            ("og:image" | "og:image:url" | "twitter:image", content) if og_image.is_none() => og_image = content.map(str::to_owned),
            ("og:url", content) if og_url.is_none() => og_url = content.map(str::to_owned),
            ("og:site_name" | "application-name", content) if site_name.is_none() => site_name = content.and_then(|text| opt_text(Some(text), 300)),
            _ => {}
        }
    }
    let document_title = document
        .select(&title_selector)
        .next()
        .map(|title| title.text().collect::<Vec<_>>().join(" "))
        .and_then(|title| opt_text(Some(&title), 500));
    let mut canonical = document
        .select(&link_selector)
        .find(|link| {
            link.value().attr("rel").unwrap_or("").split_whitespace().any(|rel| rel.eq_ignore_ascii_case("canonical"))
        })
        .and_then(|link| link.value().attr("href"))
        .and_then(|url| web_url(url, Some(&base)));

    let mut jsonld = JsonLdHints::default();
    let mut parsed_scripts = 0;
    for script in document.select(&script_selector).take(64) {
        if parsed_scripts >= 8 {
            break;
        }
        if !script.value().attr("type").is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/ld+json")) {
            continue;
        }
        let text = script.text().collect::<Vec<_>>().join("");
        if text.len() > 65_536 || text.trim().is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            collect_jsonld(&value, &mut jsonld, 0);
            parsed_scripts += 1;
        }
    }

    let mut emails = Vec::new();
    let mut phones = Vec::new();
    let mut links = Vec::new();
    for anchor in document.select(&anchor_selector).take(512) {
        let Some(href) = anchor.value().attr("href").map(str::trim) else {
            continue;
        };
        if href.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("mailto:")) {
            for email in href[7..].split('?').next().unwrap_or("").split(',') {
                if let Some(email) = decode_form_component(email).filter(|email| valid_email(email)) {
                    if emails.len() < 20 && !emails.contains(&email) {
                        emails.push(email);
                    }
                }
            }
        } else if href.get(..4).is_some_and(|prefix| prefix.eq_ignore_ascii_case("tel:")) {
            let phone = href[4..].split('?').next().unwrap_or("").trim();
            if phone.len() <= 64 && phone.chars().filter(char::is_ascii_digit).count() >= 3 {
                let phone = clean_text(phone, 64);
                if phones.len() < 20 && !phones.contains(&phone) {
                    phones.push(phone);
                }
            }
        } else if let Some(link) = web_url(href, Some(&base)) {
            if links.len() < 30 && !links.contains(&link) {
                links.push(link);
            }
        }
    }
    if let Some(email) = jsonld.email.as_deref().and_then(|email| email.strip_prefix("mailto:").or(Some(email))) {
        let email = email.split('?').next().unwrap_or("").trim();
        if valid_email(email) && !emails.iter().any(|known| known == email) {
            emails.insert(0, email.to_owned());
        }
    }
    if let Some(phone) = jsonld.telephone.as_ref().map(|phone| clean_text(phone, 64)).filter(|phone| !phone.is_empty()) {
        if !phones.contains(&phone) {
            phones.insert(0, phone);
        }
    }
    for same_as in jsonld.same_as.iter().filter_map(|url| web_url(url, Some(&base))) {
        if links.len() < 30 && !links.contains(&same_as) {
            links.push(same_as);
        }
    }

    let title = og_title.or(jsonld.name).or(document_title);
    let description = og_description.or(jsonld.description);
    let image = og_image.or(jsonld.image).and_then(|url| web_url(&url, Some(&base)));
    canonical = canonical
        .or_else(|| og_url.and_then(|url| web_url(&url, Some(&base))))
        .or_else(|| jsonld.url.and_then(|url| web_url(&url, Some(&base))));
    if title.is_none() && description.is_none() && image.is_none() && jsonld.raw.is_empty() && emails.is_empty() && phones.is_empty() {
        return Vec::new();
    }
    let host = base.host_str().unwrap_or(requested_url).to_owned();
    let raw = json!({
        "requested_url": requested_url,
        "final_url": final_url,
        "canonical_url": canonical,
        "site_name": site_name,
        "title": title,
        "description": description,
        "image": image,
        "json_ld": jsonld.raw,
        "emails": emails,
        "phones": phones,
        "links": links,
        "limits": {"body_bytes": HTML_BODY_CAP, "json_ld_scripts": 8, "emails": 20, "phones": 20, "links": 30},
    });
    vec![Card::new(
        "Website metadata",
        &host,
        &final_url,
        &final_url,
        "website_metadata",
        "public page OpenGraph/JSON-LD/contact links; contacts do not prove domain ownership",
        Confidence::Medium,
    )
    .name(title.or(site_name))
    .avatar(image)
    .bio(description)
    .location(jsonld.address)
    .website(canonical.or_else(|| Some(final_url)))
    .email(emails.first().cloned())
    .raw(raw)
    .build()]
}

// __END_ADAPTERS__

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_catalog_is_broad_and_unique() {
        let sources = public_research_sources();
        assert_eq!(sources.len(), 21);
        let ids: HashSet<_> = sources.iter().map(|source| source.id()).collect();
        assert_eq!(ids.len(), sources.len());
        assert!(sources.iter().all(|source| !source.supports().is_empty()));
        assert!(sources.iter().any(|source| source.id() == "website_metadata"));
    }

    #[test]
    fn normalizes_public_targets_without_losing_url_query() {
        assert_eq!(normalize_domain("Example.COM."), Some("example.com".to_owned()));
        assert_eq!(normalize_domain("https://Example.com/a"), Some("example.com".to_owned()));
        assert_eq!(normalize_domain("example.com/path"), None);
        assert_eq!(normalize_domain("user@example.com"), None);
        assert_eq!(normalize_domain("127.0.0.1"), None);
        assert_eq!(normalize_domain("not a domain"), None);
        assert_eq!(
            normalize_http_url("https://example.com/a b"), None,
            "unescaped whitespace is rejected rather than silently changed"
        );
        assert_eq!(
            normalize_http_url("example.com/a?q=hello%20world#fragment"),
            Some("https://example.com/a?q=hello%20world".to_owned())
        );
        assert_eq!(normalize_http_url("file:///etc/passwd"), None);
        assert_eq!(normalize_http_url("https://user:pass@example.com/"), None);
    }

    #[test]
    fn xposedornot_retains_only_breach_metadata() {
        let data = json!({
            "BreachMetrics": {"passwords_strength": [{"PlainText": 99}]},
            "BreachesSummary": {"site": "Example breach"},
            "ExposedBreaches": {"breaches_details": [{
                "breach": "Example breach",
                "domain": "example.com",
                "xposed_date": "2024",
                "xposed_records": 1234,
                "xposed_data": "Email addresses;Usernames;Passwords",
                "verified": "Yes",
                "details": "a description which is intentionally not copied"
            }]}
        });
        let profiles = parse_xposed_or_not(&data, "jane@example.com", "https://evidence.test/");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].extra["raw"]["breaches"][0]["name"], "Example breach");
        assert_eq!(profiles[0].extra["raw"]["credential_values_included"], false);
        let serialized = profiles[0].extra.to_string();
        assert!(!serialized.contains("passwords_strength"));
        assert!(!serialized.contains("intentionally not copied"));
        assert!(parse_xposed_or_not(&json!({"ExposedBreaches": null}), "jane@example.com", "e").is_empty());
    }

    #[test]
    fn parses_openpgp_index_without_key_material() {
        let body = concat!(
            "info:1:1\n",
            "pub:0123456789ABCDEF:22:255:1600000000::\n",
            "uid:Jane%20Doe%20%3Cjane%40example.com%3E:1600000000::\n"
        );
        let profiles = parse_openpgp_index(body, "jane@example.com", "https://evidence.test/");
        assert_eq!(profiles.len(), 1);
        let profile = &profiles[0];
        assert_eq!(profile.handle, "0123456789ABCDEF");
        assert_eq!(profile.display_name.as_deref(), Some("Jane Doe"));
        assert_eq!(profile.extra["raw"]["algorithm"], "EdDSA");
        assert_eq!(profile.extra["raw"]["key_material_included"], false);
        assert!(profile.joined_at.is_some());
        assert!(!profile.extra.to_string().contains("BEGIN PGP"));
        assert!(parse_openpgp_index("info:1:0\n", "jane@example.com", "e").is_empty());
    }

    #[test]
    fn crtsh_filters_unrelated_names_and_deduplicates_certificates() {
        let certificate = json!({
            "id": 42,
            "issuer_name": "Test CA",
            "common_name": "www.example.com",
            "name_value": "*.example.com\nwww.example.com\nunrelated.test",
            "not_before": "2024-01-01T00:00:00",
            "not_after": "2025-01-01T00:00:00"
        });
        let unrelated = json!({"id": 43, "common_name": "other.test", "name_value": "other.test"});
        let profiles = parse_crtsh(&json!([certificate.clone(), certificate, unrelated]), "example.com");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].url, "https://crt.sh/?id=42");
        assert_eq!(profiles[0].extra["raw"]["matching_names"].as_array().unwrap().len(), 2);
        assert!(parse_crtsh(&json!([]), "example.com").is_empty());
    }

    #[test]
    fn parses_wayback_rows_and_empty_indexes() {
        let rows = json!([
            ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"],
            ["com,example)/", "20200102030405", "http://example.com:80/", "text/html", "200", "ABC", "123"]
        ]);
        let profiles = parse_wayback_cdx(&rows, "example.com", "https://evidence.test/");
        assert_eq!(profiles.len(), 1);
        assert!(profiles[0].url.starts_with("https://web.archive.org/web/20200102030405id_/http://example.com/"));
        assert!(parse_wayback_cdx(&json!([["timestamp", "original"]]), "example.com", "e").is_empty());
    }

    #[test]
    fn duckduckgo_extracts_real_links_and_skips_ads() {
        let html = r#"
            <div class="result result--ad"><a class="result__a" href="https://ad.example/">Ad</a></div>
            <div class="result results_links">
              <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fx%3D1%2526y%3D2&amp;rut=abc">Example result</a>
              <a class="result__snippet">A useful snippet</a>
            </div>
            <div class="result"><a class="result__a" href="/l/?uddg=https%3A%2F%2Fexample.org%2Fprofile">Second</a></div>
        "#;
        let profiles = parse_duckduckgo(html, "\"jane@example.com\"", "https://evidence.test/");
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].url, "https://example.com/a?x=1%26y=2");
        assert_eq!(profiles[0].bio.as_deref(), Some("A useful snippet"));
        assert_eq!(profiles[0].confidence, Confidence::Weak);
        assert_eq!(profiles[1].url, "https://example.org/profile");
        assert_eq!(duckduckgo_result_url("https://duckduckgo.com/settings"), None);
        assert!(parse_duckduckgo("<html></html>", "q", "e").is_empty());
    }

    #[test]
    fn parses_existing_urlscan_observations_only() {
        let data = json!({"results": [{
            "_id": "012345abcdef",
            "task": {"time": "2024-01-01T00:00:00Z", "url": "https://example.com/", "visibility": "public"},
            "page": {"url": "https://example.com/", "domain": "example.com", "ip": "192.0.2.1"},
            "verdicts": {"overall": {"malicious": false}}
        }]});
        let profiles = parse_urlscan(&data, "domain:example.com", "https://evidence.test/");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].url, "https://urlscan.io/result/012345abcdef/");
        assert_eq!(profiles[0].extra["source_type"], "public_scan_index");
        assert!(profiles[0].extra["detection"].as_str().unwrap().contains("no scan submitted"));
    }

    #[test]
    fn entity_and_scholarly_hits_are_leads_not_identities() {
        let entities = json!({"search": [{
            "id": "Q42", "label": "Douglas Adams", "description": "English writer",
            "concepturi": "http://www.wikidata.org/entity/Q42"
        }]});
        let profiles = parse_wikidata(&entities, "Douglas Adams", "e");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].confidence, Confidence::Weak);
        assert_eq!(profiles[0].url, "https://www.wikidata.org/wiki/Q42");

        let works = json!({"message": {"items": [{
            "DOI": "10.1000/test", "title": ["A public work"], "URL": "https://doi.org/10.1000/test",
            "author": [{"given": "Jane", "family": "Doe"}], "type": "journal-article"
        }]}});
        let works = parse_crossref(&works, "Jane Doe", "e");
        assert_eq!(works.len(), 1);
        assert_eq!(works[0].confidence, Confidence::Weak);
        assert_eq!(works[0].extra["raw"]["authors"][0]["name"], "Jane Doe");
    }

    #[test]
    fn openalex_reads_current_and_legacy_institution_fields() {
        let data = json!({"results": [{
            "id": "https://openalex.org/A1", "display_name": "Jane Doe",
            "orcid": "https://orcid.org/0000-0000-0000-0000", "works_count": 3,
            "cited_by_count": 9,
            "last_known_institutions": [{"display_name": "Example University", "country_code": "GB"}]
        }]});
        let profiles = parse_openalex(&data, "Jane Doe", "e");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].website.as_deref(), Some("https://orcid.org/0000-0000-0000-0000"));
        assert_eq!(profiles[0].extra["raw"]["institutions"][0]["name"], "Example University");
        assert!(profiles[0].bio.as_ref().unwrap().contains("3 work(s)"));
    }

    #[test]
    fn wallet_parsing_is_exact_and_zero_activity_is_not_a_hit() {
        let legacy = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
        assert_eq!(bitcoin_address(&format!("bitcoin:{legacy}")), Some(legacy.to_owned()));
        assert_eq!(bitcoin_address("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"), Some("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4".to_owned()));
        assert_eq!(bitcoin_address("bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), None, "mixed-case bech32 is invalid");
        assert_eq!(solana_address("11111111111111111111111111111111").unwrap().len(), 32);
        assert_eq!(base58_decode("11111111111111111111111111111111").unwrap(), vec![0; 32]);

        let empty = json!({"address": legacy, "chain_stats": {"tx_count": 0}, "mempool_stats": {"tx_count": 0}});
        assert!(parse_blockstream(&empty, legacy, "e").is_empty());
        let active = json!({
            "address": legacy,
            "chain_stats": {"tx_count": 2, "funded_txo_sum": 200000000, "spent_txo_sum": 50000000},
            "mempool_stats": {"tx_count": 0, "funded_txo_sum": 0, "spent_txo_sum": 0}
        });
        let profiles = parse_blockstream(&active, legacy, "e");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].extra["raw"]["confirmed_balance_satoshis"], 150_000_000);
        assert_eq!(profiles[0].extra["raw"]["confirmed_balance"], "1.50000000 BTC");
    }

    #[test]
    fn website_metadata_combines_og_jsonld_and_contacts() {
        let html = r#"<!doctype html><html><head>
            <title>Fallback title</title>
            <meta property="og:title" content="Example public page">
            <meta property="og:description" content="A bounded public description">
            <meta property="og:image" content="/image.png">
            <link rel="canonical" href="/canonical">
            <script type="application/ld+json">{
              "@context":"https://schema.org", "@type":"Organization", "name":"Example Org",
              "address":{"streetAddress":"1 Main St","addressLocality":"Exampleville","addressCountry":"US"},
              "sameAs":["https://social.example/profile"]
            }</script>
            </head><body>
            <a href="mailto:hello%40example.com?subject=hi">Email</a>
            <a href="tel:+1-202-555-0100">Phone</a>
            <a href="/about">About</a>
            </body></html>"#;
        let profiles = parse_website_metadata(html, "https://example.com/", "https://example.com/");
        assert_eq!(profiles.len(), 1);
        let profile = &profiles[0];
        assert_eq!(profile.display_name.as_deref(), Some("Example public page"));
        assert_eq!(profile.avatar_url.as_deref(), Some("https://example.com/image.png"));
        assert_eq!(profile.website.as_deref(), Some("https://example.com/canonical"));
        assert_eq!(profile.email.as_deref(), Some("hello@example.com"));
        assert_eq!(profile.location.as_deref(), Some("1 Main St, Exampleville, US"));
        assert_eq!(profile.extra["raw"]["phones"][0], "+1-202-555-0100");
        assert!(profile.extra["raw"]["links"].as_array().unwrap().iter().any(|url| url == "https://social.example/profile"));
        assert!(parse_website_metadata("<html><body><a href='/only-link'>x</a></body></html>", "https://example.com/", "https://example.com/").is_empty());
    }

    #[test]
    fn common_crawl_and_gdelt_empty_results_stay_empty() {
        assert!(parse_common_crawl(&json!([]), "CC-MAIN-TEST", "example.com", "e").is_empty());
        assert!(parse_gdelt(&json!({"articles": []}), "keyword", "e").is_empty());
        let records = json!([{"url": "https://example.com/a", "timestamp": "20240101000000", "status": "200"}]);
        assert_eq!(parse_common_crawl(&records, "CC-MAIN-TEST", "example.com", "e").len(), 1);
    }

    #[test]
    fn metadata_and_text_are_bounded_on_character_boundaries() {
        assert_eq!(bounded_text("a🙂b", 2), "a🙂");
        let raw = bounded_json(&json!({"items": (0..100).collect::<Vec<_>>(), "text": "x".repeat(2_000)}));
        assert_eq!(raw["items"].as_array().unwrap().len(), 16);
        assert_eq!(raw["text"].as_str().unwrap().chars().count(), 512);
    }

    #[test]
    fn timestamp_formats_cover_archive_and_index_payloads() {
        assert_eq!(parse_datetime("20200102030405").unwrap().timestamp(), 1_577_934_245);
        assert!(parse_datetime("2024-01-01T00:00:00Z").is_some());
        assert!(parse_datetime("2024-01-01").is_some());
        assert_eq!(parse_timestamp(""), None);
    }
}

