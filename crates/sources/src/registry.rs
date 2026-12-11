//! Single source registry shared by the desktop app and CLI.
//!
//! Keep connector registration here so both front ends run exactly the same
//! aggressive research sweep and report identical coverage.

use openlens_core::Source;
use std::sync::Arc;

pub fn default_sources() -> Vec<Arc<dyn Source>> {
    let mut sources: Vec<Arc<dyn Source>> = vec![
        Arc::new(crate::GitHub::new()),
        Arc::new(crate::GitLab::new()),
        Arc::new(crate::HackerNews::new()),
        Arc::new(crate::CratesIo::new()),
        Arc::new(crate::Lichess::new()),
        Arc::new(crate::ChessCom::new()),
        Arc::new(crate::Bluesky::new()),
        Arc::new(crate::Mastodon::new()),
        Arc::new(crate::Steam::new()),
        Arc::new(crate::Gravatar::new()),
        Arc::new(crate::Roblox::new()),
        Arc::new(crate::IpLookup::new()),
        Arc::new(crate::DnsLookup::new()),
        Arc::new(crate::HIBP::new()),
        Arc::new(crate::domain_lookup::DomainLookup::new("rdap", "RDAP / WHOIS")),
    ];

    for group in [
        crate::rich_sources(),
        crate::enriched_sources(),
        crate::email_checkers(),
        crate::phone_sources(),
        crate::people_search_sources(),
        crate::image_search_sources(),
        crate::breach_scrape_sources(),
        crate::social_scrape_sources(),
        crate::public_research_sources(),
        crate::keyed_research_sources(),
    ] {
        for source in group {
            sources.push(Arc::from(source));
        }
    }

    sources
}
