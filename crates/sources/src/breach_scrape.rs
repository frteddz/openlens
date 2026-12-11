#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use reqwest::Client;
use scraper::{Html, Selector};

/// Free breach directory scrapers: BreachDirectory, Leak-lookup
/// Search by email, username, IP, phone number
pub struct BreachScraper {
    id: &'static str,
    label: &'static str,
    search_url: &'static str,
    client: Client,
}

impl BreachScraper {
    pub fn new(id: &'static str, label: &'static str, search_url: &'static str) -> Self {
        Self {
            id,
            label,
            search_url,
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(12))
                .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
                .build()
                .unwrap(),
        }
    }

    async fn search(&self, query_value: &str) -> Result<Option<String>, reqwest::Error> {
        let url = self.search_url.replace("{}", &urlencoding::encode(query_value));
        let resp = self.client.get(&url).send().await?;
        Ok(resp.text().await.ok().filter(|b| !b.is_empty()))
    }

    fn parse_breach_directory(html: &str, search_term: &str) -> Vec<Profile> {
        let document = Html::parse_document(html);
        let mut profiles = Vec::new();
        
        // BreachDirectory result selectors
        let breach_selector = Selector::parse(".breach, .result-item, .breach-item").unwrap();
        let name_selector = Selector::parse(".breach-name, .site-name, h3, .name").unwrap();
        let date_selector = Selector::parse(".breach-date, .date, .datetime").unwrap();
        let data_selector = Selector::parse(".data-types, .fields, .info").unwrap();
        
        for element in document.select(&breach_selector) {
            let breach_name = element.select(&name_selector)
                .next()
                .map(|e| e.text().collect::<String>().trim().to_owned())
                .filter(|s| !s.is_empty());
            
            let breach_date = element.select(&date_selector)
                .next()
                .map(|e| e.text().collect::<String>().trim().to_owned())
                .filter(|s| !s.is_empty());
            
            let data_types = element.select(&data_selector)
                .next()
                .map(|e| e.text().collect::<String>().trim().to_owned())
                .filter(|s| !s.is_empty());
            
            if breach_name.is_none() {
                continue;
            }
            
            let breach_name = breach_name.unwrap();
            
            // Extract exposed data types
            let exposed_data = data_types.as_deref().unwrap_or("unknown");
            let has_password = exposed_data.to_lowercase().contains("password");
            let has_email = exposed_data.to_lowercase().contains("email");
            let has_phone = exposed_data.to_lowercase().contains("phone");
            let has_ip = exposed_data.to_lowercase().contains("ip");
            
            profiles.push(Profile {
                platform: format!("{} (Breach)", breach_name),
                handle: search_term.to_owned(),
                url: format!("https://breachdirectory.org/{}", urlencoding::encode(search_term)),
                display_name: Some(format!("{} breach", breach_name)),
                avatar_url: None,
                avatar_hash: None,
                bio: Some(format!(
                    "Breach Date: {} | Exposed: {}",
                    breach_date.as_deref().unwrap_or("unknown"),
                    exposed_data
                )),
                location: None,
                website: None,
                email: None,
                followers: None,
                following: None,
                joined_at: breach_date.as_ref().and_then(|d| {
                    chrono::NaiveDate::parse_from_str(d.as_str(), "%Y-%m-%d").ok()
                        .or(chrono::NaiveDate::parse_from_str(d.as_str(), "%Y-%m-%d %H:%M:%S").ok())
                        .and_then(|nd| nd.and_hms_opt(0, 0, 0))
                        .map(|nd| nd.and_utc())
                }),
                last_active: None,
                confidence: Confidence::Medium,
                extra: serde_json::json!({
                    "breach_name": breach_name,
                    "breach_date": breach_date,
                    "exposed_data": exposed_data,
                    "has_password": has_password,
                    "has_email": has_email,
                    "has_phone": has_phone,
                    "has_ip": has_ip,
                    "search_term": search_term,
                    "source_type": "breach_directory"
                }),
                evidence: vec![Evidence {
                    source: "BreachDirectory".to_owned(),
                    url: format!("https://breachdirectory.org/{}", urlencoding::encode(search_term)),
                    snippet: None,
                    observed_at: Utc::now(),
                }],
            });
        }
        
        profiles
    }

    fn parse_leak_lookup(html: &str, search_term: &str) -> Vec<Profile> {
        let document = Html::parse_document(html);
        let mut profiles = Vec::new();
        
        // Leak-lookup result selectors
        let result_selector = Selector::parse(".result, .breach, .data-row").unwrap();
        
        for element in document.select(&result_selector) {
            let text = element.text().collect::<String>();
            let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
            
            if lines.is_empty() {
                continue;
            }
            
            let breach_name = lines.first().map(|s| s.to_owned()).unwrap_or_else(|| "unknown");

            profiles.push(Profile {
                platform: format!("{} (Leak)", breach_name),
                handle: search_term.to_owned(),
                url: format!("https://leak-lookup.com/search/{}", urlencoding::encode(search_term)),
                display_name: Some(format!("{} leak", breach_name)),
                avatar_url: None,
                avatar_hash: None,
                bio: Some(format!("Found in {} database", breach_name)),
                location: None,
                website: None,
                email: None,
                followers: None,
                following: None,
                joined_at: None,
                last_active: None,
                confidence: Confidence::Weak,
                extra: serde_json::json!({
                    "breach_name": breach_name,
                    "search_term": search_term,
                    "source_type": "leak_lookup"
                }),
                evidence: vec![Evidence {
                    source: "Leak-Lookup".to_owned(),
                    url: format!("https://leak-lookup.com/search/{}", urlencoding::encode(search_term)),
                    snippet: None,
                    observed_at: Utc::now(),
                }],
            });
        }
        
        profiles
    }
}

#[async_trait]
impl Source for BreachScraper {
    fn id(&self) -> &'static str {
        self.id
    }

    fn label(&self) -> &'static str {
        self.label
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username, QueryKind::Email, QueryKind::Phone]
    }

    fn trust(&self) -> f32 {
        0.5
    }

    async fn lookup(&self, query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        let html = match self.search(&query.value).await {
            Ok(Some(h)) => h,
            _ => return Ok(Vec::new()),
        };

        let profiles = if self.id == "breachdir" {
            Self::parse_breach_directory(&html, &query.value)
        } else if self.id == "leaklookup" {
            Self::parse_leak_lookup(&html, &query.value)
        } else {
            Vec::new()
        };

        Ok(profiles)
    }
}

pub fn breach_scrape_sources() -> Vec<Box<dyn Source>> {
    vec![
        Box::new(BreachScraper::new(
            "breachdir", "BreachDirectory",
            "https://breachdirectory.org/{}",
        )),
        Box::new(BreachScraper::new(
            "leaklookup", "Leak-Lookup",
            "https://leak-lookup.com/search/{}",
        )),
    ]
}
