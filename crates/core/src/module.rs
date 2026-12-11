use crate::{Ctx, Profile, Query, QueryKind};
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

/// A lightweight platform module: name, what input types it accepts, and a
/// check() that returns Some(Profile) when the query is found, None otherwise.
#[async_trait]
pub trait Module: Send + Sync {
    fn name(&self) -> &str;
    fn label(&self) -> &str;
    fn input_types(&self) -> &'static [QueryKind];
    fn trust(&self) -> f32;

    /// Returns Some(profile) if the query exists on this platform, None if not.
    async fn check(&self, query: &Query, ctx: &Ctx) -> Result<Option<Profile>>;
}

/// A module spec parsed from WhatsMyName JSON (wmn-data.json).
/// WhatsMyName detection uses e_code/e_string (account exists) and
/// m_code/m_string (account missing) rules.
#[derive(Debug, Clone, Deserialize)]
pub struct ModuleSpec {
    pub name: String,
    pub uri_check: String,
    #[serde(default)]
    pub e_code: Option<u16>,
    #[serde(default)]
    pub e_string: Option<String>,
    #[serde(default)]
    pub m_code: Option<u16>,
    #[serde(default)]
    pub m_string: Option<String>,
    #[serde(default)]
    pub cat: Option<String>,
    #[serde(default)]
    pub known: Vec<String>,
}

impl ModuleSpec {
    /// Build the check URL by replacing {account} with the query value.
    pub fn check_url(&self, value: &str) -> String {
        self.uri_check.replace("{account}", &urlencoding::encode(value))
    }

    /// Detect whether the response indicates "not found" based on WhatsMyName rules.
    /// Returns true if the account does NOT exist.
    pub fn is_not_found(&self, status: u16, body: &str) -> bool {
        // m_code takes priority: if status matches m_code, definitely not found
        if let Some(code) = self.m_code {
            if status == code {
                return true;
            }
        }
        // m_string: if the missing indicator string appears in body, not found
        if let Some(ref s) = self.m_string {
            if !s.is_empty() && body.contains(s) {
                return true;
            }
        }
        // e_code: if status does NOT match e_code and e_code is set, not found
        if let Some(code) = self.e_code {
            if status != code {
                return true;
            }
        }
        // e_string: if the exists indicator string does NOT appear in body, not found
        if let Some(ref s) = self.e_string {
            if !s.is_empty() && !body.contains(s) {
                return true;
            }
        }
        false
    }

    /// Detect whether the response indicates "found" based on WhatsMyName rules.
    pub fn is_found(&self, status: u16, body: &str) -> bool {
        // e_code: status matches expected exists code
        if let Some(code) = self.e_code {
            if status == code {
                return true;
            }
        }
        // e_string: exists indicator appears in body
        if let Some(ref s) = self.e_string {
            if !s.is_empty() && body.contains(s) {
                return true;
            }
        }
        // m_code: status does NOT match missing code
        if let Some(code) = self.m_code {
            if status != code {
                return true;
            }
        }
        // m_string: missing indicator does NOT appear in body
        if let Some(ref s) = self.m_string {
            if !s.is_empty() && !body.contains(s) {
                return true;
            }
        }
        false
    }
}

/// Details scraped from a public profile page's metadata. This is what turns a
/// bare "account exists" hit into a card with a photo, name and bio.
#[derive(Debug, Default, Clone)]
pub struct HtmlHints {
    pub avatar: Option<String>,
    pub name: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub website: Option<String>,
    pub followers: Option<u64>,
    pub joined: Option<String>,
}

fn decode_entities(value: &str) -> String {
    let out = value
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ");

    // Decode numeric entities (&#32;, &#x20;) the HTML pages like to use.
    let mut decoded = String::with_capacity(out.len());
    let bytes = out.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' && bytes.get(i + 1) == Some(&b'#') {
            let start = i + 2;
            let (radix, digits_start) = if bytes.get(start) == Some(&b'x') || bytes.get(start) == Some(&b'X') {
                (16, start + 1)
            } else {
                (10, start)
            };
            let mut end = digits_start;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end > digits_start && end < bytes.len() && bytes[end] == b';' {
                if let Some(code) = u32::from_str_radix(&out[digits_start..end], radix).ok()
                    .and_then(char::from_u32)
                {
                    decoded.push(code);
                    i = end + 1;
                    continue;
                }
            }
        }
        decoded.push(out[i..].chars().next().unwrap());
        i += out[i..].chars().next().unwrap().len_utf8();
    }
    decoded.trim().to_owned()
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let pattern = format!("{name}=");
    let mut from = 0;
    while let Some(pos) = lower[from..].find(&pattern) {
        let start = from + pos + pattern.len();
        let rest = &tag[start..];
        let rest = rest.trim_start();
        if let Some(quote) = rest.chars().next() {
            if quote == '"' || quote == '\'' {
                if let Some(end) = rest[1..].find(quote) {
                    return Some(decode_entities(&rest[1..1 + end]));
                }
            } else {
                let end = rest.find(|c: char| c.is_whitespace() || c == '>').unwrap_or(rest.len());
                return Some(decode_entities(&rest[..end]));
            }
        }
        from = start;
    }
    None
}

fn meta_content(body: &str, names: &[&str]) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("<meta") {
        let start = from + pos;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e + 1)
            .unwrap_or(lower.len());
        let tag = &body[start..end];
        let key = attribute(tag, "property")
            .or_else(|| attribute(tag, "name"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        if names.iter().any(|n| key == *n) {
            if let Some(content) = attribute(tag, "content") {
                if !content.is_empty() {
                    return Some(content);
                }
            }
        }
        from = end;
    }
    None
}

fn json_field(body: &str, names: &[&str]) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    for name in names {
        let needle = format!("\"{name}\"");
        let mut from = 0;
        while let Some(pos) = lower[from..].find(&needle) {
            let rest = &body[from + pos + needle.len()..];
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix(':') {
                let rest = rest.trim_start();
                if let Some(rest) = rest.strip_prefix('"') {
                    if let Some(end) = rest.find('"') {
                        let value = decode_entities(&rest[..end]);
                        if !value.is_empty() && value.len() < 300 {
                            return Some(value);
                        }
                    }
                } else {
                    let end = rest.find(|c: char| c == ',' || c == '}' || c.is_whitespace()).unwrap_or(rest.len());
                    if let Ok(n) = rest[..end].parse::<u64>() {
                        return Some(n.to_string());
                    }
                }
            }
            from += pos + needle.len();
        }
    }
    None
}

fn title_tag(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let content_start = lower[start..].find('>')? + start + 1;
    let end = lower[content_start..].find("</title>")? + content_start;
    Some(decode_entities(&body[content_start..end]))
}

/// Page titles are often "Sitename | Lorem ipsum…" rather than a person's
/// name. Keep the leading segment only when it looks like a name.
fn clean_title(raw: &str) -> Option<String> {
    let title = raw.trim();
    if title.is_empty() {
        return None;
    }
    let generic = ["home", "homepage", "404", "not found", "error", "login", "sign up", "welcome to"];
    let lower = title.to_ascii_lowercase();
    if generic.iter().any(|g| lower == *g || lower.starts_with(&format!("{g} "))) {
        return None;
    }
    for sep in [" | ", " — ", " – ", " · ", " • ", " / ", " - "] {
        if let Some((head, _)) = title.split_once(sep) {
            return clean_name_candidate(head);
        }
    }
    if title.chars().count() > 60 {
        return None;
    }
    if let Some((head, _)) = title.split_once(": ") {
        return clean_name_candidate(head);
    }
    Some(title.to_owned())
}

/// A name candidate must look like a person or handle: short, no markup,
/// multi-word, lowercase handle-style, or containing an @mention. Single
/// capitalized words are usually the site's own name.
fn clean_name_candidate(head: &str) -> Option<String> {
    let head = head.trim();
    if head.is_empty() || head.len() > 40 {
        return None;
    }
    if head.contains(['.', '>', '<', '{', '}', '|', '#']) {
        return None;
    }
    let person_like = head.contains(' ')
        || head.contains('@')
        || head.chars().next().is_some_and(|c| c.is_lowercase());
    person_like.then(|| head.to_owned())
}

/// Parse OpenGraph, Twitter card and JSON-LD style metadata from a profile page.
pub fn parse_profile_html(body: &str) -> HtmlHints {
    let name = meta_content(
        body,
        &["og:title", "twitter:title", "profile:username", "author"],
    )
    .and_then(|t| clean_title(&t))
    .or_else(|| title_tag(body).and_then(|t| clean_title(&t)));
    let bio = meta_content(body, &["og:description", "description", "twitter:description"])
        .or_else(|| json_field(body, &["bio", "aboutMe", "about", "description"]));
    let followers = json_field(body, &["followerCount", "followersCount", "followers"])
        .and_then(|v| v.parse::<u64>().ok());

    HtmlHints {
        avatar: meta_content(body, &["og:image", "twitter:image", "twitter:image:src"])
            .or_else(|| json_field(body, &["avatar", "avatarUrl", "profileImage", "image"])),
        name,
        bio,
        location: json_field(body, &["location", "currentLocation", "addressLocality", "city"]),
        website: meta_content(body, &["og:url"]),
        followers,
        joined: json_field(body, &["joinDate", "createdAt", "dateCreated", "registeredAt"]),
    }
}

fn soft_not_found(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    [
        "page not found",
        "user not found",
        "account not found",
        "no such user",
        "this account doesn't exist",
        "profile not found",
        "the page you were looking for doesn't exist",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// A WhatsMyName module: checks a single site using its detection rules.
pub struct WhatsMyNameModule {
    spec: ModuleSpec,
}

impl WhatsMyNameModule {
    pub fn new(spec: ModuleSpec) -> Self {
        Self { spec }
    }
}

#[async_trait]
impl Module for WhatsMyNameModule {
    fn name(&self) -> &str {
        &self.spec.name
    }

    fn label(&self) -> &str {
        &self.spec.name
    }

    fn input_types(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.6
    }

    async fn check(&self, query: &Query, ctx: &Ctx) -> Result<Option<Profile>> {
        let url = self.spec.check_url(&query.value);
        let url_clone = url.clone();
        let response = ctx
            .http
            .get(&url)
            .send()
            .await
            .context(format!("WhatsMyName check failed for {}", self.spec.name))?;

        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();

        if self.spec.is_not_found(status, &body) || soft_not_found(&body) {
            return Ok(None);
        }

        let hints = parse_profile_html(&body);
        let enriched = hints.avatar.is_some() || hints.bio.is_some() || hints.name.is_some();
        let handle = query.value.clone();
        Ok(Some(Profile {
            platform: self.spec.name.clone(),
            handle,
            url,
            display_name: hints.name,
            avatar_url: hints.avatar,
            avatar_hash: None,
            bio: hints.bio,
            location: hints.location,
            website: hints.website,
            email: None,
            followers: hints.followers,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "detection": if enriched { "page_metadata" } else { "whatsmyname" },
                "category": self.spec.cat,
                "known": self.spec.known,
                "joined": hints.joined
            }),
            evidence: vec![crate::model::Evidence {
                source: self.spec.name.clone(),
                url: url_clone,
                snippet: Some(format!(
                    "Found on {} via {}",
                    self.spec.name,
                    if enriched { "public profile metadata" } else { "account-existence check" }
                )),
                observed_at: chrono::Utc::now(),
            }],
            confidence: if enriched {
                crate::model::Confidence::Medium
            } else {
                crate::model::Confidence::Weak
            },
        }))
    }
}

/// Registry of all modules. Can load from WhatsMyName JSON and from Rust modules.
pub struct ModuleRegistry {
    modules: Vec<Arc<dyn Module>>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self { modules: Vec::new() }
    }

    pub fn add(&mut self, module: Arc<dyn Module>) {
        self.modules.push(module);
    }

    pub fn modules(&self) -> &[Arc<dyn Module>] {
        &self.modules
    }

    pub fn into_modules(self) -> Vec<Arc<dyn Module>> {
        self.modules
    }
}

/// Load WhatsMyName JSON from a string and create modules for each entry.
impl ModuleRegistry {
    pub fn load_whatsmyname_json(&mut self, json: &str) -> Result<usize> {
        let data: WhatsMyNameData = serde_json::from_str(json)?;
        let count = data.sites.len();
        for site in data.sites {
            // Skip entries marked as invalid or with no check URL
            if site.uri_check.is_empty() {
                continue;
            }
            let spec = ModuleSpec {
                name: site.name.clone(),
                uri_check: site.uri_check.clone(),
                e_code: site.e_code,
                e_string: site.e_string.clone(),
                m_code: site.m_code,
                m_string: site.m_string.clone(),
                cat: site.cat.clone(),
                known: site.known.clone(),
            };
            self.add(Arc::new(WhatsMyNameModule::new(spec)));
        }
        Ok(count)
    }

    /// Get modules that support a given query kind.
    pub fn for_kind(&self, kind: QueryKind) -> Vec<Arc<dyn Module>> {
        self.modules
            .iter()
            .filter(|m| m.input_types().contains(&kind))
            .cloned()
            .collect()
    }
}

#[derive(Debug, Deserialize)]
struct WhatsMyNameData {
    sites: Vec<WhatsMyNameSite>,
}

#[derive(Debug, Deserialize)]
struct WhatsMyNameSite {
    name: String,
    uri_check: String,
    #[serde(default)]
    e_code: Option<u16>,
    #[serde(default)]
    e_string: Option<String>,
    #[serde(default)]
    m_code: Option<u16>,
    #[serde(default)]
    m_string: Option<String>,
    #[serde(default)]
    cat: Option<String>,
    #[serde(default)]
    known: Vec<String>,
}

impl Default for ModuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_named_and_numeric_entities() {
        assert_eq!(decode_entities("Alice&#32;Smith &amp; Co"), "Alice Smith & Co");
        assert_eq!(decode_entities("5 &lt; 6 &gt; 4"), "5 < 6 > 4");
    }

    #[test]
    fn cleans_page_titles_into_names() {
        assert_eq!(clean_title("Linus Torvalds"), Some("Linus Torvalds".to_owned()));
        assert_eq!(clean_title("FL.ru | Портфолио фрилансера"), None);
        assert_eq!(clean_title("Geocaching: Join the world's largest treasure hunt."), None);
        assert_eq!(clean_title("Geocaching > Groundspeak - User Profile"), None);
        assert_eq!(clean_title("Neocities - some site tagline"), None);
        assert_eq!(clean_title("Marco Migozzi (torvalds) - Profile"), Some("Marco Migozzi (torvalds)".to_owned()));
        assert_eq!(clean_title("alice (@alice_art) / X"), Some("alice (@alice_art)".to_owned()));
        assert_eq!(clean_title("torvalds - Users"), Some("torvalds".to_owned()));
    }

    #[test]
    fn parses_og_metadata_from_profile_pages() {
        let body = r#"<html><head>
            <meta property="og:title" content="Jane Doe">
            <meta property="og:description" content="Builder of things">
            <meta property="og:image" content="https://cdn.example.com/jane.jpg">
            <meta name="description" content="ignored, og wins">
        </head></html>"#;
        let hints = parse_profile_html(body);
        assert_eq!(hints.name.as_deref(), Some("Jane Doe"));
        assert_eq!(hints.bio.as_deref(), Some("Builder of things"));
        assert_eq!(hints.avatar.as_deref(), Some("https://cdn.example.com/jane.jpg"));
    }
}