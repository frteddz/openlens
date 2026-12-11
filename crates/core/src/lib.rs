pub mod context;
pub mod discovery;
pub mod enrich;
pub mod engine;
pub mod link;
pub mod module;
pub mod model;
pub mod report;
pub mod source;
pub mod store;

pub use context::Ctx;
pub use discovery::{
    domain_from_url, extract_leads, lead_query, research_email_domain, stamp_discovery, summarize,
    Lead, Summary,
};
pub use enrich::{Enricher, EnricherRef};
pub use engine::{Engine, SearchConfig, SearchEvent};
pub use link::group;
pub use module::{HtmlHints, Module, ModuleRegistry, ModuleSpec, WhatsMyNameModule, parse_profile_html};
pub use model::{Confidence, ConfidenceLabel, Evidence, Profile, Query, QueryKind, SignalKind};
pub use report::{generate as generate_report, AiConfig};
pub use source::{Source, SourceMode};
pub use store::{HistoryEntry, Store};
