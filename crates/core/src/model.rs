use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QueryKind {
    Username,
    Email,
    Phone,
    Ip,
    Domain,
    Url,
    /// A person's name or an organization name.
    Name,
    /// A free-form research phrase.
    Keyword,
    /// A public blockchain address. OpenLens never requests or accepts keys.
    CryptoWallet,
}

impl QueryKind {
    /// Infer the most useful selector type without silently rewriting the
    /// user's input. Explicit UI/CLI selector choices always take precedence.
    pub fn detect(value: &str) -> Self {
        let value = value.trim();
        if value.is_empty() {
            return Self::Keyword;
        }
        if value.contains('@') && !value.contains(char::is_whitespace) {
            return Self::Email;
        }
        if value.parse::<std::net::IpAddr>().is_ok() {
            return Self::Ip;
        }
        if value.starts_with("http://") || value.starts_with("https://") {
            return Self::Url;
        }
        if is_public_wallet(value) {
            return Self::CryptoWallet;
        }
        if value.starts_with('+')
            || (value.chars().filter(|c| c.is_ascii_digit()).count() >= 7
                && value
                    .chars()
                    .all(|c| c.is_ascii_digit() || "+() -. ".contains(c)))
        {
            return Self::Phone;
        }
        if is_domain(value) {
            return Self::Domain;
        }
        if value.contains(char::is_whitespace) {
            return Self::Name;
        }
        Self::Username
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Name => "name",
            Self::Keyword => "keyword",
            Self::CryptoWallet => "crypto_wallet",
        }
    }

    pub fn from_name(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "username" | "handle" => Self::Username,
            "email" | "e_mail" => Self::Email,
            "phone" | "number" => Self::Phone,
            "ip" | "ip_address" => Self::Ip,
            "domain" | "hostname" | "host" => Self::Domain,
            "url" | "website" => Self::Url,
            "name" | "person" | "company" | "organization" => Self::Name,
            "keyword" | "query" | "search" => Self::Keyword,
            "crypto" | "wallet" | "crypto_wallet" | "cryptowallet" | "address" => Self::CryptoWallet,
            _ => return None,
        })
    }
}

fn is_domain(value: &str) -> bool {
    let value = value.trim_end_matches('.');
    value.len() <= 253
        && value.contains('.')
        && !value.contains(['/', ':', '@'])
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn is_public_wallet(value: &str) -> bool {
    let evm = value.len() == 42
        && value.starts_with("0x")
        && value[2..].chars().all(|c| c.is_ascii_hexdigit());
    let bitcoin = (value.starts_with('1') || value.starts_with('3'))
        && (26..=62).contains(&value.len())
        || value.starts_with("bc1") && (14..=90).contains(&value.len());
    evm || bitcoin
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Query {
    pub kind: QueryKind,
    pub value: String,
    pub created_at: DateTime<Utc>,
}

impl Query {
    pub fn new(kind: QueryKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
            created_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    Weak,
    Medium,
    Strong,
}

/// Human-readable confidence label for an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfidenceLabel {
    Low,
    Medium,
    High,
}

impl ConfidenceLabel {
    pub fn from_score(score: f32) -> Self {
        if score >= 1.5 {
            ConfidenceLabel::High
        } else if score >= 0.7 {
            ConfidenceLabel::Medium
        } else {
            ConfidenceLabel::Low
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ConfidenceLabel::Low => "Low",
            ConfidenceLabel::Medium => "Medium",
            ConfidenceLabel::High => "High",
        }
    }

    pub fn tooltip(&self) -> &'static str {
        match self {
            ConfidenceLabel::Low => "Low confidence — few matching signals across sources",
            ConfidenceLabel::Medium => "Medium confidence — some signals match across sources",
            ConfidenceLabel::High => "High confidence — multiple independent signals match (same email, avatar, handle, etc.)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub source: String,
    pub url: String,
    pub snippet: Option<String>,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub platform: String,
    pub handle: String,
    pub url: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub avatar_hash: Option<String>,
    pub bio: Option<String>,
    pub location: Option<String>,
    pub website: Option<String>,
    pub email: Option<String>,
    pub followers: Option<u64>,
    pub following: Option<u64>,
    pub joined_at: Option<DateTime<Utc>>,
    pub last_active: Option<DateTime<Utc>>,
    pub extra: Value,
    pub evidence: Vec<Evidence>,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalKind {
    SameEmail,
    SameAvatarHash,
    SameWebsite,
    SameBio,
    SameHandle,
    CrossReference,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    pub from: String,
    pub to: String,
    pub signal: SignalKind,
    pub weight: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub id: String,
    pub profiles: Vec<String>,
    pub links: Vec<Link>,
    pub score: f32,
    pub confidence: ConfidenceLabel,
}

#[cfg(test)]
mod tests {
    use super::QueryKind;

    #[test]
    fn detects_research_selectors() {
        assert_eq!(QueryKind::detect("alice"), QueryKind::Username);
        assert_eq!(QueryKind::detect("alice@example.com"), QueryKind::Email);
        assert_eq!(QueryKind::detect("+1 (555) 123-4567"), QueryKind::Phone);
        assert_eq!(QueryKind::detect("192.0.2.1"), QueryKind::Ip);
        assert_eq!(QueryKind::detect("2001:db8::1"), QueryKind::Ip);
        assert_eq!(QueryKind::detect("example.com"), QueryKind::Domain);
        assert_eq!(QueryKind::detect("https://example.com/a"), QueryKind::Url);
        assert_eq!(QueryKind::detect("Ada Lovelace"), QueryKind::Name);
        assert_eq!(
            QueryKind::detect("0x1234567890abcdef1234567890abcdef12345678"),
            QueryKind::CryptoWallet
        );
    }

    #[test]
    fn parses_explicit_kind_names() {
        assert_eq!(QueryKind::from_name("CryptoWallet"), Some(QueryKind::CryptoWallet));
        assert_eq!(QueryKind::from_name("crypto-wallet"), Some(QueryKind::CryptoWallet));
        assert_eq!(QueryKind::from_name("URL"), Some(QueryKind::Url));
        assert_eq!(QueryKind::from_name("not-a-kind"), None);
        assert_eq!(QueryKind::Domain.as_str(), "domain");
    }
}
