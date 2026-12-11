#![allow(dead_code)]

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use reqwest::Client;
use scraper::{Html, Selector};

/// Image reverse search: Google Images, TinEye, PimEyes
/// Find other sites using the same avatar/profile photo
pub struct ImageSearch {
    id: &'static str,
    label: &'static str,
    search_url: &'static str,
    client: Client,
}

impl ImageSearch {
    pub fn new(id: &'static str, label: &'static str, search_url: &'static str) -> Self {
        Self {
            id,
            label,
            search_url,
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
                .build()
                .unwrap(),
        }
    }

    async fn search_by_image_url(&self, image_url: &str) -> Result<Option<String>, reqwest::Error> {
        let search_url = self.search_url.replace("{}", image_url);
        let resp = self.client.get(&search_url).send().await?;
        Ok(resp.text().await.ok().filter(|b| !b.is_empty()))
    }

    pub fn parse_google_images(html: &str, source_image: &str) -> Vec<Profile> {
        let document = Html::parse_document(html);
        let mut profiles = Vec::new();
        
        // Google Images result selectors
        let result_selector = Selector::parse("a[role='article'], .rg_meta").unwrap();
        
        for element in document.select(&result_selector) {
            let url = element.value().attr("href").map(|s| s.to_owned());
            let title = element.text().collect::<String>().trim().to_owned();
            
            if title.is_empty() || title.len() < 2 {
                continue;
            }
            
            // Extract domain from URL
            let domain = url.as_ref().and_then(|u| {
                u.strip_prefix("https://").or(u.strip_prefix("http://"))
                    .and_then(|d| d.split('/').next())
            }).unwrap_or("unknown");
            
            if domain == "unknown" {
                continue;
            }
            
            profiles.push(Profile {
                platform: format!("{} (via {})", domain, "Google Images"),
                handle: title.clone(),
                url: url.clone().unwrap_or_else(|| format!("https://{}", domain)),
                display_name: Some(title),
                avatar_url: Some(source_image.to_owned()),
                avatar_hash: None,
                bio: None,
                location: None,
                website: url.clone(),
                email: None,
                followers: None,
                following: None,
                joined_at: None,
                last_active: None,
                confidence: Confidence::Weak,
                extra: serde_json::json!({
                    "source_image": source_image,
                    "matched_url": url,
                    "domain": domain,
                    "source_type": "image_reverse_search"
                }),
                evidence: vec![Evidence {
                    source: "Google Images".to_owned(),
                    url: url.clone().unwrap_or_else(|| format!("https://{}", domain)),
                    snippet: None,
                    observed_at: Utc::now(),
                }],
            });
        }
        
        profiles
    }

    fn parse_tineye(html: &str, source_image: &str) -> Vec<Profile> {
        let document = Html::parse_document(html);
        let mut profiles = Vec::new();
        
        let result_selector = Selector::parse(".result-item, .image-match").unwrap();
        let url_selector = Selector::parse("a.result-link, .image-url").unwrap();
        let domain_selector = Selector::parse(".result-domain, .domain").unwrap();
        
        for element in document.select(&result_selector) {
            let domain = element.select(&domain_selector)
                .next()
                .map(|e| e.text().collect::<String>().trim().to_owned())
                .filter(|s| !s.is_empty());
            
            let url = element.select(&url_selector)
                .next()
                .and_then(|a| a.value().attr("href").map(|s| s.to_owned()));
            
            if domain.is_none() && url.is_none() {
                continue;
            }
            
            profiles.push(Profile {
                platform: format!("{} (via TinEye)", domain.as_deref().unwrap_or("unknown")),
                handle: domain.clone().unwrap_or_else(|| "image_match".to_owned()),
                url: url.clone().unwrap_or_else(|| domain.as_ref().map(|d| format!("https://{}", d)).unwrap_or_else(|| "unknown".to_owned())),
                display_name: domain.clone(),
                avatar_url: Some(source_image.to_owned()),
                avatar_hash: None,
                bio: None,
                location: None,
                website: url.clone(),
                email: None,
                followers: None,
                following: None,
                joined_at: None,
                last_active: None,
                confidence: Confidence::Medium,
                extra: serde_json::json!({
                    "source_image": source_image,
                    "matched_url": url,
                    "domain": domain,
                    "source_type": "image_reverse_search"
                }),
                evidence: vec![Evidence {
                    source: "TinEye".to_owned(),
                    url: url.clone().unwrap_or_else(|| domain.as_ref().map(|d| format!("https://{}", d)).unwrap_or_else(|| "unknown".to_owned())),
                    snippet: None,
                    observed_at: Utc::now(),
                }],
            });
        }
        
        profiles
    }
}

#[async_trait]
impl Source for ImageSearch {
    fn id(&self) -> &'static str {
        self.id
    }

    fn label(&self) -> &'static str {
        self.label
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.5
    }

    async fn lookup(&self, _query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        // For direct queries, we'd need an image URL
        // This is typically called from discovery when an avatar is found
        Ok(Vec::new())
    }
}

/// Specialized source for searching a specific image URL
pub struct ImageSource {
    image_url: String,
    client: Client,
}

impl ImageSource {
    pub fn new(image_url: &str) -> Self {
        Self {
            image_url: image_url.to_owned(),
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
                .build()
                .unwrap(),
        }
    }

    async fn google_search(&self) -> Result<Option<String>, reqwest::Error> {
        // Google Images reverse search via URL
        let url = format!("https://www.google.com/searchbyimage?image_url={}", 
            urlencoding::encode(&self.image_url));
        let resp = self.client.get(&url).send().await?;
        Ok(resp.text().await.ok().filter(|b| !b.is_empty()))
    }
}

#[async_trait]
impl Source for ImageSource {
    fn id(&self) -> &'static str {
        "imagesearch"
    }

    fn label(&self) -> &'static str {
        "Image Reverse Search"
    }

    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Username]
    }

    fn trust(&self) -> f32 {
        0.5
    }

    async fn lookup(&self, _query: &Query, _ctx: &Ctx) -> Result<Vec<Profile>> {
        let mut all_profiles = Vec::new();
        
        // Google Images
        if let Ok(Some(html)) = self.google_search().await {
            let profiles = ImageSearch::parse_google_images(&html, &self.image_url);
            all_profiles.extend(profiles);
        }
        
        Ok(all_profiles)
    }
}

pub fn search_image(image_url: &str) -> ImageSource {
    ImageSource::new(image_url)
}

pub fn image_search_sources() -> Vec<Box<dyn Source>> {
    vec![
        Box::new(ImageSearch::new(
            "googleimg", "Google Images",
            "https://www.google.com/searchbyimage?image_url={}",
        )),
        Box::new(ImageSearch::new(
            "tineye", "TinEye",
            "https://tineye.com/search?url={}",
        )),
    ]
}
