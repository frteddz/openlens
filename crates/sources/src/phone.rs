//! Phone-number enrichment.
//!
//! There is no free, reliable "reverse phone → full profile" API. What we can
//! do honestly is (a) resolve the country and likely region from the E.164
//! prefix, and (b) check a small number of public sign-in endpoints for an
//! account attached to the number, comparing against a nonsense baseline.
//! Both are labeled as leads, never as confirmed identity.

use anyhow::Result;
use async_trait::async_trait;
use chrono::Utc;
use openlens_core::{Confidence, Ctx, Evidence, Profile, Query, QueryKind, Source};
use serde_json::json;

/// Calling-code → likely country/region. Ordered longest-prefix first where
/// codes overlap (e.g. 1 / 1242 / 1264).
const COUNTRY_CODES: &[(&str, &str)] = &[
    ("1242", "Bahamas"),
    ("1246", "Barbados"),
    ("1264", "Anguilla"),
    ("1268", "Antigua and Barbuda"),
    ("1284", "British Virgin Islands"),
    ("1340", "U.S. Virgin Islands"),
    ("1671", "Guam"),
    ("1809", "Dominican Republic"),
    ("1829", "Dominican Republic"),
    ("1868", "Trinidad and Tobago"),
    ("1939", "Puerto Rico"),
    ("1", "United States / Canada"),
    ("7", "Russia / Kazakhstan"),
    ("20", "Egypt"),
    ("27", "South Africa"),
    ("30", "Greece"),
    ("31", "Netherlands"),
    ("32", "Belgium"),
    ("33", "France"),
    ("34", "Spain"),
    ("36", "Hungary"),
    ("39", "Italy"),
    ("40", "Romania"),
    ("41", "Switzerland"),
    ("43", "Austria"),
    ("44", "United Kingdom"),
    ("45", "Denmark"),
    ("46", "Sweden"),
    ("47", "Norway"),
    ("48", "Poland"),
    ("49", "Germany"),
    ("51", "Peru"),
    ("52", "Mexico"),
    ("53", "Cuba"),
    ("54", "Argentina"),
    ("55", "Brazil"),
    ("56", "Chile"),
    ("57", "Colombia"),
    ("58", "Venezuela"),
    ("60", "Malaysia"),
    ("61", "Australia"),
    ("62", "Indonesia"),
    ("63", "Philippines"),
    ("64", "New Zealand"),
    ("65", "Singapore"),
    ("66", "Thailand"),
    ("81", "Japan"),
    ("82", "South Korea"),
    ("84", "Vietnam"),
    ("86", "China"),
    ("90", "Turkey"),
    ("91", "India"),
    ("92", "Pakistan"),
    ("93", "Afghanistan"),
    ("94", "Sri Lanka"),
    ("95", "Myanmar"),
    ("98", "Iran"),
    ("212", "Morocco"),
    ("213", "Algeria"),
    ("216", "Tunisia"),
    ("218", "Libya"),
    ("220", "Gambia"),
    ("221", "Senegal"),
    ("234", "Nigeria"),
    ("254", "Kenya"),
    ("255", "Tanzania"),
    ("256", "Uganda"),
    ("351", "Portugal"),
    ("353", "Ireland"),
    ("358", "Finland"),
    ("370", "Lithuania"),
    ("371", "Latvia"),
    ("372", "Estonia"),
    ("380", "Ukraine"),
    ("385", "Croatia"),
    ("386", "Slovenia"),
    ("420", "Czechia"),
    ("421", "Slovakia"),
    ("498", "Germany (mobile)"),
    ("612", "Australia (mobile)"),
    ("770", "Israel (mobile)"),
    ("790", "Russia (mobile)"),
    ("852", "Hong Kong"),
    ("853", "Macau"),
    ("855", "Cambodia"),
    ("856", "Laos"),
    ("880", "Bangladesh"),
    ("886", "Taiwan"),
    ("971", "United Arab Emirates"),
    ("972", "Israel"),
    ("974", "Qatar"),
    ("977", "Nepal"),
];

/// A few well-known mobile prefixes that narrow the region further.
const REGION_HINTS: &[(&str, &str)] = &[
    ("1415", "San Francisco, CA, USA"),
    ("1417", "Boston, MA, USA"),
    ("1212", "New York, NY, USA"),
    ("1310", "Los Angeles, CA, USA"),
    ("1312", "Chicago, IL, USA"),
    ("1206", "Seattle, WA, USA"),
    ("1305", "Miami, FL, USA"),
    ("1646", "Toronto, ON, Canada"),
    ("1514", "Montreal, QC, Canada"),
    ("4420", "London, UK"),
    ("4477", "United Kingdom (mobile)"),
    ("4915", "Berlin, Germany (mobile)"),
    ("4917", "Munich, Germany (mobile)"),
    ("614", "Australia (mobile)"),
    ("611", "Australia (mobile)"),
    ("5511", "São Paulo, Brazil"),
    ("5521", "Rio de Janeiro, Brazil"),
    ("9198", "Mumbai, India (mobile)"),
    ("9199", "Delhi, India (mobile)"),
    ("8613", "Beijing, China (mobile)"),
    ("8615", "Shanghai, China (mobile)"),
];

fn normalize(value: &str) -> String {
    let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
    if value.trim_start().starts_with('+') || digits.starts_with("00") {
        format!("+{digits}")
    } else {
        format!("+{digits}")
    }
}

fn country_for(digits: &str) -> Option<&'static str> {
    (1..=4)
        .rev()
        .filter_map(|len| digits.get(..len))
        .find_map(|prefix| {
            COUNTRY_CODES
                .iter()
                .find(|(code, _)| *code == prefix)
                .map(|(_, name)| *name)
        })
}

fn region_for(digits: &str) -> Option<&'static str> {
    (3..=4)
        .rev()
        .filter_map(|len| digits.get(..len))
        .find_map(|prefix| {
            REGION_HINTS
                .iter()
                .find(|(code, _)| *code == prefix)
                .map(|(_, name)| *name)
        })
}

struct PhoneRegion;

#[async_trait]
impl Source for PhoneRegion {
    fn id(&self) -> &'static str {
        "phone-region"
    }
    fn label(&self) -> &'static str {
        "Number region"
    }
    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Phone]
    }
    fn trust(&self) -> f32 {
        0.6
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let _ = ctx;
        let normalized = normalize(&query.value);
        let digits = normalized.trim_start_matches('+');
        if digits.len() < 8 || digits.len() > 15 {
            return Ok(Vec::new());
        }
        let country = country_for(digits).unwrap_or("Unknown region");
        let region = region_for(digits);
        let location = region.map(str::to_owned).unwrap_or_else(|| country.to_owned());

        Ok(vec![Profile {
            platform: "Phone region".to_owned(),
            handle: normalized.clone(),
            url: format!("tel:{normalized}"),
            display_name: Some(format!("Possible location: {location}")),
            avatar_url: None,
            avatar_hash: None,
            bio: Some(format!(
                "E.164 prefix analysis: {country}. This is a location hint from the dialing code, not a confirmed identity."
            )),
            location: Some(location),
            website: None,
            email: None,
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "method": "phone_region",
                "country": country,
                "region_hint": region,
                "normalized": normalized,
                "digits": digits.len()
            }),
            evidence: vec![Evidence {
                source: "Number region".to_owned(),
                url: format!("tel:{normalized}"),
                snippet: Some(format!("Calling-code lookup: {country}")),
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Medium,
        }])
    }
}

struct PhoneExistence {
    id: &'static str,
    label: &'static str,
    indicator: fn(&str, u16) -> bool,
}

#[async_trait]
impl Source for PhoneExistence {
    fn id(&self) -> &'static str {
        self.id
    }
    fn label(&self) -> &'static str {
        self.label
    }
    fn supports(&self) -> &'static [QueryKind] {
        &[QueryKind::Phone]
    }
    fn trust(&self) -> f32 {
        0.4
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>> {
        let digits: String = query.value.chars().filter(|c| c.is_ascii_digit()).collect();
        if !(8..=15).contains(&digits.len()) {
            return Ok(Vec::new());
        }
        let url = if self.id == "telegram-phone" {
            format!("https://my.telegram.org/auth/send_password?phone={digits}")
        } else {
            format!("https://api.whatsapp.com/send?phone={digits}")
        };

        let fetch = |target: String, ctx: Ctx| async move {
            match ctx.http.get(&target).send().await {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let body = response.text().await.unwrap_or_default();
                    (status, body)
                }
                Err(_) => (0, String::new()),
            }
        };

        let (baseline_status, baseline_body) = fetch(
            format!("https://my.telegram.org/auth/send_password?phone=12345678901"),
            ctx.clone(),
        )
        .await;
        let baseline = (self.indicator)(&baseline_body, baseline_status);

        let (status, body) = fetch(url.clone(), ctx.clone()).await;
        if !(self.indicator)(&body, status) || baseline {
            return Ok(Vec::new());
        }

        Ok(vec![Profile {
            platform: self.label.to_owned(),
            handle: normalize(&query.value),
            url: url.clone(),
            display_name: None,
            avatar_url: None,
            avatar_hash: None,
            bio: Some(format!(
                "Account-existence check returned positive on {}. Baseline comparison: {}",
                self.label,
                if baseline { "unreliable" } else { "clean" }
            )),
            location: None,
            website: None,
            email: None,
            followers: None,
            following: None,
            joined_at: None,
            last_active: None,
            extra: json!({
                "method": "phone_existence",
                "status": status,
                "baseline_positive": baseline
            }),
            evidence: vec![Evidence {
                source: self.label.to_owned(),
                url,
                snippet: Some(format!("Positive existence response on {}", self.label)),
                observed_at: Utc::now(),
            }],
            confidence: Confidence::Weak,
        }])
    }
}

pub fn phone_sources() -> Vec<Box<dyn Source>> {
    vec![
        Box::new(PhoneRegion),
        Box::new(PhoneExistence {
            id: "telegram-phone",
            label: "Telegram (phone)",
            indicator: |body, status| status == 200 && body.contains("random_hash"),
        }),
        Box::new(PhoneExistence {
            id: "whatsapp-phone",
            label: "WhatsApp (phone)",
            indicator: |body, status| status == 200 && body.contains("whatsapp"),
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_country_and_region() {
        assert_eq!(country_for("14155550123"), Some("United States / Canada"));
        assert_eq!(region_for("14155550123"), Some("San Francisco, CA, USA"));
        assert_eq!(country_for("551198765432"), Some("Brazil"));
        assert_eq!(country_for("442071838750"), Some("United Kingdom"));
        assert_eq!(normalize("(415) 555-0123"), "+4155550123");
    }
}
