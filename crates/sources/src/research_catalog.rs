//! Bundled, read-only research metadata about potential OSINT integrations.
//!
//! This catalog is not a source registry and does not execute any listed tool.
//! In particular, only [`IntegrationClass::Live`] and
//! [`IntegrationClass::BuiltIn`] describe capabilities already present in
//! OpenLens. Every other variant is research for a possible future adapter or
//! an external/manual workflow.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

const RESEARCH_CATALOG_JSON: &str = include_str!("../data/research_catalog.json");

static RESEARCH_CATALOG: LazyLock<ResearchCatalog> = LazyLock::new(|| {
    serde_json::from_str(RESEARCH_CATALOG_JSON).expect("bundled research catalog must be valid JSON")
});

/// The complete bundled document, including import-level provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResearchCatalog {
    pub schema_version: u32,
    pub source_row_count: usize,
    pub source_files: Vec<String>,
    pub tools: Vec<ResearchTool>,
}

/// A normalized research entry. Values from different source rows are kept as
/// distinct strings so conflicting or complementary research is not erased.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResearchTool {
    pub id: String,
    pub name: String,
    pub aliases: Vec<String>,
    pub categories: Vec<String>,
    pub input_types: Vec<String>,
    pub descriptions: Vec<String>,
    pub mechanisms: Vec<String>,
    pub data_sources: Vec<String>,
    pub access_models: Vec<String>,
    pub costs: Vec<String>,
    pub api_availability: Vec<String>,
    pub integrability: Vec<String>,
    pub integration_notes: Vec<String>,
    pub integration_paths: Vec<String>,
    pub compliance_notes: Vec<String>,
    pub confidence: Vec<String>,
    pub tool_types: Vec<String>,
    pub research_notes: Vec<String>,
    pub urls: Vec<String>,
    pub integration: IntegrationClass,
    /// Actual OpenLens IDs for Live/BuiltIn entries; empty for candidates.
    pub openlens_ids: Vec<String>,
    pub source_rows: Vec<ResearchSourceRow>,
}

/// A pointer back to the exact CSV row that contributed research to an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResearchSourceRow {
    pub source_file: String,
    pub source_row_number: u32,
    pub reported_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
}

/// Honest integration state, inferred from the CSV's access/API/integration
/// fields except for explicit matches to existing OpenLens source IDs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationClass {
    /// An exact OpenLens network adapter exists. This says nothing about the
    /// remote service's current availability or whether it needs a key.
    Live,
    /// Bundled OpenLens data/rules are already used by the application.
    BuiltIn,
    /// An API candidate that appears to need a key, license, or paid contract.
    KeyedApi,
    /// A potentially public API; no OpenLens adapter or runtime health is implied.
    PublicApiCandidate,
    /// A tool/library/service that can be run by the operator.
    SelfHosted,
    /// Best used as an external browser/desktop/manual research handoff.
    Handoff,
    /// A framework, directory, document, or other non-adapter research resource.
    ReferenceOnly,
    /// Access is restricted by eligibility, vetting, or a special contract.
    Restricted,
    /// A downloadable dataset or local/offline research resource.
    Offline,
}

impl IntegrationClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::BuiltIn => "built_in",
            Self::KeyedApi => "keyed_api",
            Self::PublicApiCandidate => "public_api_candidate",
            Self::SelfHosted => "self_hosted",
            Self::Handoff => "handoff",
            Self::ReferenceOnly => "reference_only",
            Self::Restricted => "restricted",
            Self::Offline => "offline",
        }
    }
}

/// Summary counts calculated from the decoded entries, not trusted counters in
/// the JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogStats {
    pub tool_count: usize,
    pub source_row_count: usize,
    pub source_file_count: usize,
    pub category_count: usize,
    pub input_type_count: usize,
    pub integration_counts: BTreeMap<IntegrationClass, usize>,
}

/// Access the complete immutable catalog document.
pub fn catalog_metadata() -> &'static ResearchCatalog {
    &RESEARCH_CATALOG
}

/// Return all normalized research tools in deterministic name order.
pub fn catalog() -> &'static [ResearchTool] {
    &RESEARCH_CATALOG.tools
}

/// Calculate counts from the bundled entries and their row-level provenance.
pub fn catalog_stats() -> CatalogStats {
    let mut categories = BTreeSet::new();
    let mut input_types = BTreeSet::new();
    let mut source_files = BTreeSet::new();
    let mut integration_counts = BTreeMap::new();
    let mut source_row_count = 0;

    for tool in catalog() {
        categories.extend(tool.categories.iter().map(|value| value.to_lowercase()));
        input_types.extend(tool.input_types.iter().map(|value| value.to_lowercase()));
        source_files.extend(tool.source_rows.iter().map(|row| row.source_file.as_str()));
        source_row_count += tool.source_rows.len();
        *integration_counts.entry(tool.integration).or_insert(0) += 1;
    }

    CatalogStats {
        tool_count: catalog().len(),
        source_row_count,
        source_file_count: source_files.len(),
        category_count: categories.len(),
        input_type_count: input_types.len(),
        integration_counts,
    }
}

/// Free-text search across names, aliases, research notes, URLs, and integration
/// metadata. All whitespace-separated terms must occur somewhere in an entry.
pub fn search_catalog(query: &str) -> Vec<&'static ResearchTool> {
    filter_catalog(Some(query), None, None, None)
}

/// Filter by free text, input type, category, and/or integration class. Text
/// filters are case-insensitive substring matches; empty filters are ignored.
pub fn filter_catalog(
    query: Option<&str>,
    input_type: Option<&str>,
    category: Option<&str>,
    integration: Option<IntegrationClass>,
) -> Vec<&'static ResearchTool> {
    let terms: Vec<String> = query
        .unwrap_or_default()
        .split_whitespace()
        .map(|term| term.to_lowercase())
        .collect();
    let input_type = normalized_filter(input_type);
    let category = normalized_filter(category);

    catalog()
        .iter()
        .filter(|tool| {
            let text_matches = terms.is_empty() || {
                let haystack = search_text(tool);
                terms.iter().all(|term| haystack.contains(term))
            };
            text_matches
                && input_type.as_ref().is_none_or(|needle| {
                    list_contains(&tool.input_types, needle)
                })
                && category
                    .as_ref()
                    .is_none_or(|needle| list_contains(&tool.categories, needle))
                && integration.is_none_or(|class| tool.integration == class)
        })
        .collect()
}

fn normalized_filter(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_lowercase)
}

fn list_contains(values: &[String], needle: &str) -> bool {
    values
        .iter()
        .any(|value| value.to_lowercase().contains(needle))
}

fn search_text(tool: &ResearchTool) -> String {
    [
        tool.id.clone(),
        tool.name.clone(),
        tool.aliases.join("\n"),
        tool.categories.join("\n"),
        tool.input_types.join("\n"),
        tool.descriptions.join("\n"),
        tool.mechanisms.join("\n"),
        tool.data_sources.join("\n"),
        tool.access_models.join("\n"),
        tool.costs.join("\n"),
        tool.api_availability.join("\n"),
        tool.integrability.join("\n"),
        tool.integration_notes.join("\n"),
        tool.integration_paths.join("\n"),
        tool.compliance_notes.join("\n"),
        tool.confidence.join("\n"),
        tool.tool_types.join("\n"),
        tool.research_notes.join("\n"),
        tool.urls.join("\n"),
        tool.integration.as_str().to_owned(),
        tool.openlens_ids.join("\n"),
    ]
    .join("\n")
    .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_hundreds_of_traceable_tools() {
        let stats = catalog_stats();
        assert!(stats.tool_count >= 450, "only {} tools", stats.tool_count);
        assert_eq!(stats.tool_count, catalog().len());
        assert_eq!(stats.source_row_count, 777);
        assert_eq!(stats.source_row_count, catalog_metadata().source_row_count);
        assert_eq!(stats.source_file_count, 5);
        assert!(stats.category_count >= 40);
        assert!(stats.input_type_count >= 80);

        let ids: BTreeSet<_> = catalog().iter().map(|tool| tool.id.as_str()).collect();
        assert_eq!(ids.len(), catalog().len());
        assert!(catalog().iter().all(|tool| {
            !tool.name.trim().is_empty()
                && !tool.categories.is_empty()
                && !tool.mechanisms.is_empty()
                && !tool.source_rows.is_empty()
        }));
    }

    #[test]
    fn merging_preserves_aliases_metadata_and_every_source_row() {
        let hibp = catalog()
            .iter()
            .find(|tool| tool.name == "Have I Been Pwned")
            .unwrap();
        assert_eq!(hibp.source_rows.len(), 5);
        assert!(hibp.aliases.contains(&"Have I Been Pwned (HIBP)".to_owned()));
        assert_eq!(hibp.integration, IntegrationClass::Live);
        assert_eq!(hibp.openlens_ids, ["hibp"]);
        assert!(!hibp.descriptions.is_empty());
        assert!(!hibp.mechanisms.is_empty());
        assert!(!hibp.access_models.is_empty());
        assert!(!hibp.costs.is_empty());
        assert!(!hibp.api_availability.is_empty());
        assert!(!hibp.integration_notes.is_empty());
        assert!(!hibp.compliance_notes.is_empty());

        let censys = catalog().iter().find(|tool| tool.name == "Censys").unwrap();
        assert_eq!(censys.source_rows.len(), 5);
        assert!(censys.categories.len() >= 2);
        assert!(censys.mechanisms.len() >= 2);
        assert!(!censys.urls.is_empty());

        let wmn = catalog().iter().find(|tool| tool.name == "WhatsMyName").unwrap();
        assert_eq!(wmn.integration, IntegrationClass::BuiltIn);
        assert!(wmn.source_rows.len() >= 4);
        assert!(!wmn.urls.is_empty());

        let rows: BTreeSet<_> = catalog()
            .iter()
            .flat_map(|tool| tool.source_rows.iter())
            .map(|row| (row.source_file.as_str(), row.source_row_number))
            .collect();
        assert_eq!(rows.len(), 777);
    }

    #[test]
    fn live_labels_are_explicit_and_candidates_are_not_misrepresented() {
        for tool in catalog() {
            match tool.integration {
                IntegrationClass::Live | IntegrationClass::BuiltIn => {
                    assert!(!tool.openlens_ids.is_empty(), "missing ID for {}", tool.name)
                }
                _ => assert!(tool.openlens_ids.is_empty(), "unexpected ID for {}", tool.name),
            }
        }
        let live = filter_catalog(None, None, None, Some(IntegrationClass::Live));
        // This is a catalog of adapters built so far, not every tool in the
        // research CSV; most entries must remain honest candidates/handoffs.
        assert!(live.len() >= 40);
        assert!(live.len() <= 60);
        assert!(live.iter().all(|tool| tool.integration == IntegrationClass::Live));
        assert!(catalog().iter().any(|tool| {
            tool.integration == IntegrationClass::PublicApiCandidate
                || tool.integration == IntegrationClass::KeyedApi
        }));
    }

    #[test]
    fn search_and_structured_filters_find_known_research() {
        let results = search_catalog("have been pwned email");
        assert!(results.iter().any(|tool| tool.name == "Have I Been Pwned"));
        assert!(search_catalog("query-that-cannot-match-any-tool").is_empty());

        let domain_dns = filter_catalog(None, Some("domain"), Some("DNS"), None);
        assert!(!domain_dns.is_empty());
        assert!(domain_dns.iter().all(|tool| {
            list_contains(&tool.input_types, "domain")
                && list_contains(&tool.categories, "dns")
        }));

        let rdap = filter_catalog(Some("RDAP"), Some("domain"), None, None);
        assert!(rdap.iter().any(|tool| tool.name == "ICANN Lookup / RDAP"));
    }

    #[test]
    fn catalog_structures_serde_round_trip() {
        let tool = &catalog()[0];
        let json = serde_json::to_string(tool).unwrap();
        let decoded: ResearchTool = serde_json::from_str(&json).unwrap();
        assert_eq!(&decoded, tool);
    }
}
