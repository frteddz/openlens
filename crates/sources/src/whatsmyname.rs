use anyhow::{Context, Result};
use openlens_core::{ModuleRegistry, ModuleSpec};
use serde::Deserialize;
use std::sync::Arc;

/// Bundled snapshot of WhatsMyName's public detection rules (623 sites after
/// removing NSFW, archived and unsupported templates). No network needed to
/// discover which platforms to check.
const SITES_JSON: &str = include_str!("../data/sites.json");

/// Aggressive searches use every bundled site by default. Set
/// `OPENLENS_SITE_LIMIT` for a custom cap or `OPENLENS_FAST_SEARCH=1` for the
/// legacy 320-site sweep.
pub const DEFAULT_SITE_LIMIT: usize = usize::MAX;
pub const FAST_SITE_LIMIT: usize = 320;

const CATEGORY_PRIORITY: &[&str] = &[
    "social", "coding", "tech", "gaming", "music", "art", "blog", "video",
    "misc", "hobby", "finance", "business", "shopping", "images", "news",
    "health", "dating", "political",
];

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

/// Load the bundled snapshot, prioritizing reliable, high-value modules.
pub fn load_whatsmyname_with_limit(limit: usize) -> Result<ModuleRegistry> {
    let data: WhatsMyNameData =
        serde_json::from_str(SITES_JSON).context("could not parse bundled site database")?;

    let priority = |cat: Option<&String>| -> usize {
        cat.and_then(|c| {
            CATEGORY_PRIORITY
                .iter()
                .position(|p| c.eq_ignore_ascii_case(p))
        })
        .unwrap_or(CATEGORY_PRIORITY.len())
    };

    let mut sites = data.sites;
    sites.sort_by_key(|site| {
        (
            priority(site.cat.as_ref()),
            if site.e_string.as_deref().is_some_and(|s| !s.is_empty()) { 0 } else { 1 },
            if site.m_string.as_deref().is_some_and(|s| !s.is_empty()) { 0 } else { 1 },
        )
    });

    let mut registry = ModuleRegistry::new();
    for site in sites.into_iter().take(limit) {
        if site.uri_check.is_empty() {
            continue;
        }
        let spec = ModuleSpec {
            name: site.name,
            uri_check: site.uri_check,
            e_code: site.e_code,
            e_string: site.e_string,
            m_code: site.m_code,
            m_string: site.m_string,
            cat: site.cat,
            known: site.known,
        };
        registry.add(Arc::new(openlens_core::WhatsMyNameModule::new(spec)));
    }
    Ok(registry)
}

/// Default username sweep.
pub fn load_whatsmyname(_ctx: &openlens_core::Ctx) -> Result<ModuleRegistry> {
    let fast = std::env::var("OPENLENS_FAST_SEARCH")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let limit = std::env::var("OPENLENS_SITE_LIMIT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(if fast { FAST_SITE_LIMIT } else { DEFAULT_SITE_LIMIT });
    load_whatsmyname_with_limit(limit)
}

/// The full bundled sweep (623 modules).
pub fn load_all_whatsmyname() -> Result<ModuleRegistry> {
    load_whatsmyname_with_limit(usize::MAX)
}

/// Number of modules available in the bundled database.
pub fn bundled_site_count() -> usize {
    #[derive(Deserialize)]
    struct Count {
        sites: Vec<serde_json::Value>,
    }
    serde_json::from_str::<Count>(SITES_JSON)
        .map(|c| c.sites.len())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_a_large_site_database() {
        assert!(bundled_site_count() > 600);
        let registry = load_whatsmyname_with_limit(50).unwrap();
        assert_eq!(registry.modules().len(), 50);
    }
}
