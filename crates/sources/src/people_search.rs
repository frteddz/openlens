#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use reqwest::Client;
use scraper::{ElementRef, Html, Selector};

/// People-search aggregators: TruePeopleSearch, FastPeopleSearch, Whitepages
/// Returns names, addresses, phone numbers, relatives, associates
pub struct PeopleSearch {
    id: &'static str,
    label: &'static str,
    url_template: &'static str,
    client: Client,
}

impl PeopleSearch {
    pub fn new(id: &'static str, label: &'static str, url_template: &'static str) -> Self {
        Self {
            id,
            label,
            url_template,
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
                .build()
                .unwrap(),
        }
    }

    async fn scrape(&self, url: &str) -> Result<Option<String>, reqwest::Error> {
        let resp = self.client.get(url).send().await?;
        Ok(resp.text().await.ok().filter(|b| !b.is_empty()))
    }

    fn parse_people_page(html: &str, source: &str) -> Vec<Profile> {
        let document = Html::parse_document(html);
        let mut profiles = Vec::new();

        // Common selectors for people search results
        let name_selector = Selector::parse(".name, h2.name, .full-name, .person-name").unwrap();
        let address_selector = Selector::parse(".address, .street, .city-state").unwrap();
        let phone_selector = Selector::parse(".phone, .telephone, .number").unwrap();
        let age_selector = Selector::parse(".age, .birth-year, .dob").unwrap();
        let email_selector = Selector::parse(".email, .mail").unwrap();
        let relative_selector = Selector::parse(".relative, .relative-name, .family-member").unwrap();

        for element in document.select(&name_selector) {
            let name = element.text().collect::<String>().trim().to_owned();
            if name.is_empty() || name.len() < 2 {
                continue;
            }

            let mut address = None;
            let mut phones = Vec::new();
            let mut emails = Vec::new();
            let mut age = None;
            let mut relatives = Vec::new();

            // Try to find related info in the same result block
            if let Some(parent) = element.parent().and_then(ElementRef::wrap) {
                for addr in parent.select(&address_selector) {
                    let a = addr.text().collect::<String>().trim().to_owned();
                    if !a.is_empty() {
                        address = Some(a);
                        break;
                    }
                }
                for phone in parent.select(&phone_selector) {
                    let p = phone.text().collect::<String>().trim().to_owned();
                    if !p.is_empty() {
                        phones.push(p);
                    }
                }
                for email in parent.select(&email_selector) {
                    let e = email.text().collect::<String>().trim().to_owned();
                    if !e.is_empty() && e.contains('@') {
                        emails.push(e);
                    }
                }
                for age_elem in parent.select(&age_selector) {
                    let a = age_elem.text().collect::<String>().trim().to_owned();
                    if !a.is_empty() {
                        age = Some(a);
                        break;
                    }
                }
                for rel in parent.select(&relative_selector) {
                    let r = rel.text().collect::<String>().trim().to_owned();
                    if !r.is_empty() {
                        relatives.push(r);
                    }
                }
            }

            let bio = if !relatives.is_empty() {
                Some(format!("Relatives: {}", relatives.join(", ")))
            } else if let Some(age_val) = &age {
                Some(format!("Age: {}", age_val))
            } else {
                None
            };

            let profile_url = format!(
                "https://{}/{}",
                source.to_lowercase().replace(' ', ""),
                name.replace(' ', "-")
            );

            profiles.push(Profile {
                platform: source.to_owned(),
                handle: name.clone(),
                url: profile_url.clone(),
                display_name: Some(name.clone()),
                avatar_url: None,
                avatar_hash: None,
                bio,
                location: address.clone(),
                website: None,
                email: emails.first().cloned(),
                followers: None,
                following: None,
                joined_at: None,
                last_active: None,
                confidence: Confidence::Medium,
                extra: serde_json::json!({
                    "phones": phones,
                    "emails": emails,
                    "address": address,
                    "age": age,
                    "relatives": relatives,
                    "source_type": "people_search"
                }),
                evidence: vec![Evidence {
                    source: "people_search".to_owned(),
                    url: profile_url,
                    snippet: None,
                    observed_at: Utc::now(),
                }],
            });
        }

        profiles
    }
}

#[async_trait]
impl Source for PeopleSearch {
    fn id(&self) -> &'static str {
        self.id
    }

    fn label(&self) -> &'static str {
        self.label
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username, QueryKind::Email, QueryKind::Phone, QueryKind::Name]
    }

    fn trust(&self) -> f32 {
        0.5
    }

    async fn lookup(&self, query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        let search_term = match query.kind {
            QueryKind::Username | QueryKind::Name => query.value.clone(),
            QueryKind::Email => query.value.split('@').next().unwrap_or(&query.value).to_owned(),
            QueryKind::Phone => query.value.replace(['+', '(', ')', '-', ' ', '.'], ""),
            _ => return Ok(Vec::new()),
        };

        let url = self.url_template.replace("{}", &urlencoding::encode(&search_term));
        let html = match self.scrape(&url).await {
            Ok(Some(h)) => h,
            _ => return Ok(Vec::new()),
        };

        Ok(Self::parse_people_page(&html, self.label))
    }
}

pub fn people_search_sources() -> Vec<Box<dyn Source>> {
    vec![
        Box::new(PeopleSearch::new(
            "trpeopl", "TruePeopleSearch",
            "https://www.truepeoplesearch.com/find?q={}",
        )),
        Box::new(PeopleSearch::new(
            "fastpep", "FastPeopleSearch",
            "https://fastpeoplesearch.com/search/?q={}",
        )),
        Box::new(PeopleSearch::new(
            "whitepg", "Whitepages",
            "https://www.whitepages.com/name/{}",
        )),
    ]
}
