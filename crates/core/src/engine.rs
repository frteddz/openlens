use crate::{
    Ctx, EnricherRef, Lead, Module, Profile, Query, QueryKind, Source, domain_from_url,
    extract_leads, lead_query, research_email_domain, stamp_discovery,
};
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{self, Receiver};
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Tunables for one search. The defaults mirror fingerprint.to-style sweeps:
/// all sources for the starting query, then up to three pivot layers.
#[derive(Debug, Clone)]
pub struct SearchConfig {
    pub max_depth: usize,
    pub max_leads_per_query: usize,
    pub max_pending: usize,
    pub source_timeout: Duration,
    pub module_timeout: Duration,
    pub module_batch_size: usize,
    /// Per-enricher budget (WHOIS, reverse image search, …).
    pub enricher_timeout: Duration,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            max_depth: 3,
            // Aggressive by default: follow substantially more corroborating
            // leads, but retain hard ceilings so one noisy profile cannot
            // turn into an unbounded crawl.
            max_leads_per_query: 64,
            max_pending: 96,
            source_timeout: Duration::from_secs(18),
            module_timeout: Duration::from_secs(8),
            module_batch_size: 64,
            enricher_timeout: Duration::from_secs(20),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", content = "data")]
pub enum SearchEvent {
    Started {
        query: String,
        kind: QueryKind,
        depth: usize,
    },
    SourceStarted {
        id: String,
        label: String,
    },
    Finding(Profile),
    SourceFinished {
        id: String,
        count: usize,
    },
    Error {
        id: String,
        message: String,
    },
    /// A new query spawned by something found in an earlier pass.
    Derived {
        query: String,
        kind: QueryKind,
        depth: usize,
        via: String,
    },
    Done,
}

pub struct Engine {
    sources: Vec<Arc<dyn Source>>,
    modules: Vec<Arc<dyn Module>>,
    enrichers: Vec<EnricherRef>,
    config: SearchConfig,
}

impl Engine {
    pub fn new(sources: Vec<Arc<dyn Source>>) -> Self {
        Self {
            sources,
            modules: Vec::new(),
            enrichers: Vec::new(),
            config: SearchConfig::default(),
        }
    }

    pub fn with_modules(mut self, modules: Vec<Arc<dyn Module>>) -> Self {
        self.modules = modules;
        self
    }

    /// Register enrichment hooks (WHOIS for websites, reverse-image for avatars, …).
    pub fn with_enrichers(mut self, enrichers: Vec<EnricherRef>) -> Self {
        self.enrichers = enrichers;
        self
    }

    pub fn with_config(mut self, config: SearchConfig) -> Self {
        self.config = config;
        self
    }

    pub fn run(&self, query: Query, ctx: Ctx) -> Receiver<SearchEvent> {
        self.run_with_config(query, ctx, self.config.clone())
    }

    /// Run a search with explicit pivot/timeout settings.
    pub fn run_with_config(
        &self,
        query: Query,
        ctx: Ctx,
        config: SearchConfig,
    ) -> Receiver<SearchEvent> {
        let (tx, rx) = mpsc::channel(512);
        let done_tx = tx.clone();
        let sources = self.sources.clone();
        let modules = self.modules.clone();
        let enrichers = self.enrichers.clone();

        tokio::spawn(async move {
            let key = |kind: &QueryKind, value: &str| {
                format!("{kind:?}:{}", value.trim().to_lowercase())
            };
            let mut seen: HashSet<String> = HashSet::new();
            seen.insert(key(&query.kind, &query.value));

            let mut pending: VecDeque<(Query, usize, Option<String>)> =
                VecDeque::from([(query.clone(), 1, None)]);

            // An email address usually yields a handle from its local part.
            // That is a lead in its own right, so seed it as a first-layer pivot.
            if query.kind == QueryKind::Email && config.max_depth >= 1 {
                if let Some(prefix) = query.value.split('@').next() {
                    let prefix = prefix.trim();
                    if prefix.len() > 2 && seen.insert(key(&QueryKind::Username, prefix)) {
                        let _ = tx
                            .send(SearchEvent::Derived {
                                query: prefix.to_owned(),
                                kind: QueryKind::Username,
                                depth: 1,
                                via: format!("{} email prefix", query.value),
                            })
                            .await;
                        pending.push_back((
                            Query::new(QueryKind::Username, prefix.to_owned()),
                            1,
                            Some(format!("{} email prefix", query.value)),
                        ));
                    }
                }
            }

            // A custom email domain opens an entire infrastructure branch:
            // DNS, RDAP, CT logs, web archives and threat intelligence.
            if query.kind == QueryKind::Email && config.max_depth >= 1 {
                if let Some(domain) = research_email_domain(&query.value) {
                    if seen.insert(key(&QueryKind::Domain, &domain)) {
                        let via = format!("{} custom email domain", query.value);
                        let _ = tx
                            .send(SearchEvent::Derived {
                                query: domain.clone(),
                                kind: QueryKind::Domain,
                                depth: 1,
                                via: via.clone(),
                            })
                            .await;
                        pending.push_back((
                            Query::new(QueryKind::Domain, domain),
                            1,
                            Some(via),
                        ));
                    }
                }
            }

            // URLs can be researched directly and through their host. This is
            // also used when the user pastes a personal website as the seed.
            if query.kind == QueryKind::Url && config.max_depth >= 1 {
                if let Some(domain) = domain_from_url(&query.value) {
                    if seen.insert(key(&QueryKind::Domain, &domain)) {
                        let via = "URL hostname".to_owned();
                        let _ = tx
                            .send(SearchEvent::Derived {
                                query: domain.clone(),
                                kind: QueryKind::Domain,
                                depth: 1,
                                via: via.clone(),
                            })
                            .await;
                        pending.push_back((
                            Query::new(QueryKind::Domain, domain),
                            1,
                            Some(via),
                        ));
                    }
                }
            }

            // Many services let people sign up with a number as the handle.
            // Search the full number and its national-format tail as usernames.
            if query.kind == QueryKind::Phone && config.max_depth >= 1 {
                let digits: String = query.value.chars().filter(|c| c.is_ascii_digit()).collect();
                let mut candidates: Vec<String> = Vec::new();
                candidates.push(digits.clone());
                for tail in [10usize, 9] {
                    if digits.len() > tail {
                        candidates.push(digits[digits.len() - tail..].to_owned());
                    }
                }
                candidates.sort();
                candidates.dedup();
                for value in candidates {
                    if value.len() < 6 || !seen.insert(key(&QueryKind::Username, &value)) {
                        continue;
                    }
                    let via = "phone number used as a handle".to_owned();
                    let _ = tx
                        .send(SearchEvent::Derived {
                            query: value.clone(),
                            kind: QueryKind::Username,
                            depth: 1,
                            via: via.clone(),
                        })
                        .await;
                    pending.push_back((
                        Query::new(QueryKind::Username, value),
                        1,
                        Some(via),
                    ));
                }
            }

            while let Some((current, depth, origin)) = pending.pop_front() {
                let _ = tx
                    .send(SearchEvent::Started {
                        query: current.value.clone(),
                        kind: current.kind.clone(),
                        depth,
                    })
                    .await;

                let mut profiles = run_level(&sources, &modules, &current, &ctx, &tx, &config, origin.as_deref(), depth).await;

                // Enrichment pass: dig into what the found profiles carry —
                // WHOIS for their websites, reverse-image search for avatars.
                // Results stream as findings and feed the lead pipeline too.
                if !enrichers.is_empty() {
                    let mut hooks: JoinSet<(String, Vec<Profile>)> = JoinSet::new();
                    for profile in &profiles {
                        for enricher in &enrichers {
                            if std::env::var("OPENLENS_DEBUG_ENRICH").is_ok() {
                                eprintln!(
                                    "[enrich] profile={} website={:?} enricher={} accepts={}",
                                    profile.handle,
                                    profile.website,
                                    enricher.id(),
                                    enricher.accepts(profile)
                                );
                            }
                            if enricher.accepts(profile) {
                                let enricher = enricher.clone();
                                let profile = profile.clone();
                                let ctx = ctx.clone();
                                let id = enricher.id().to_owned();
                                hooks.spawn(async move {
                                    let out = timeout(
                                        config.enricher_timeout,
                                        enricher.enrich(&profile, &ctx),
                                    )
                                    .await
                                    .unwrap_or(Ok(Vec::new()))
                                    .unwrap_or_default();
                                    (id, out)
                                });
                            }
                        }
                    }
                    while let Some(res) = hooks.join_next().await {
                        if let Ok((_, found)) = res {
                            if std::env::var("OPENLENS_DEBUG_ENRICH").is_ok() {
                                eprintln!("[enrich] hooks returned {} profile(s)", found.len());
                            }
                            for profile in found {
                                let mut profile = profile;
                                stamp_discovery(&mut profile, origin.as_deref(), depth);
                                let _ = tx.send(SearchEvent::Finding(profile.clone())).await;
                                profiles.push(profile);
                            }
                        }
                    }
                }

                if depth >= config.max_depth || pending.len() >= config.max_pending {
                    continue;
                }

                let mut added = 0;
                for lead in collect_leads(&profiles) {
                    if added >= config.max_leads_per_query || pending.len() >= config.max_pending {
                        break;
                    }
                    let Lead { kind, value, via } = lead;
                    if !seen.insert(key(&kind, &value)) {
                        continue;
                    }
                    let _ = tx
                        .send(SearchEvent::Derived {
                            query: value.clone(),
                            kind: kind.clone(),
                            depth: depth + 1,
                            via: via.clone(),
                        })
                        .await;
                    pending.push_back((lead_query(&Lead { kind, value, via: via.clone() }), depth + 1, Some(via)));
                    added += 1;
                }
            }

            let _ = done_tx.send(SearchEvent::Done).await;
        });

        rx
    }
}

/// Direct contact details first, then profile links and mentions. This keeps
/// the most reliable pivots ahead of noisier ones when the lead cap is hit.
fn collect_leads(profiles: &[Profile]) -> Vec<Lead> {
    let mut direct = Vec::new();
    let mut indirect = Vec::new();
    for profile in profiles {
        for lead in extract_leads(profile) {
            if lead.via.contains("email field")
                || lead.via.contains("phone field")
                || lead.via.contains("custom email domain")
                || lead.via.contains("resolved_ips")
                || lead.via.contains("public wallet field")
            {
                direct.push(lead);
            } else {
                indirect.push(lead);
            }
        }
    }
    direct.extend(indirect);
    direct
}

/// Run sources and modules for a single query level. Sources run concurrently;
/// modules run in bounded batches so a 200+ site sweep stays responsive.
#[allow(clippy::too_many_arguments)]
async fn run_level(
    sources: &[Arc<dyn Source>],
    modules: &[Arc<dyn Module>],
    query: &Query,
    ctx: &Ctx,
    tx: &mpsc::Sender<SearchEvent>,
    config: &SearchConfig,
    origin: Option<&str>,
    depth: usize,
) -> Vec<Profile> {
    // Own the settings so spawned tasks are 'static.
    let config = config.clone();
    let mut all: JoinSet<(String, Vec<Profile>)> = JoinSet::new();

    for source in sources {
        if !source.supports().contains(&query.kind) {
            continue;
        }
        let source = source.clone();
        let query = query.clone();
        let ctx = ctx.clone();
        let tx = tx.clone();
        let origin = origin.map(str::to_owned);

        all.spawn(async move {
            let id = source.id().to_owned();
            let _ = tx
                .send(SearchEvent::SourceStarted {
                    id: id.clone(),
                    label: source.label().to_owned(),
                })
                .await;

            match timeout(config.source_timeout, source.lookup(&query, &ctx)).await {
                Ok(Ok(profiles)) => {
                    let mut profiles = profiles;
                    for profile in &mut profiles {
                        stamp_discovery(profile, origin.as_deref(), depth);
                    }
                    let count = profiles.len();
                    for profile in &profiles {
                        if tx.send(SearchEvent::Finding(profile.clone())).await.is_err() {
                            return (id, Vec::new());
                        }
                    }
                    let _ = tx.send(SearchEvent::SourceFinished { id: id.clone(), count }).await;
                    (id, profiles)
                }
                Ok(Err(error)) => {
                    let _ = tx
                        .send(SearchEvent::Error {
                            id: id.clone(),
                            message: error.to_string(),
                        })
                        .await;
                    (id, Vec::new())
                }
                Err(_) => {
                    let _ = tx
                        .send(SearchEvent::Error {
                            id: id.clone(),
                            message: format!("timed out after {:?}", config.source_timeout),
                        })
                        .await;
                    (id, Vec::new())
                }
            }
        });
    }

    let applicable: Vec<Arc<dyn Module>> = modules
        .iter()
        .filter(|m| m.input_types().contains(&query.kind))
        .cloned()
        .collect();
    let mut profiles: Vec<Profile> = Vec::new();

    for batch in applicable.chunks(config.module_batch_size) {
        let mut batch_set: JoinSet<(String, Vec<Profile>)> = JoinSet::new();
        for module in batch {
            let module = module.clone();
            let query = query.clone();
            let ctx = ctx.clone();
            let tx = tx.clone();
            let origin = origin.map(str::to_owned);

            batch_set.spawn(async move {
                let id = module.name().to_owned();
                let label = module.label().to_owned();
                let _ = tx
                    .send(SearchEvent::SourceStarted {
                        id: id.clone(),
                        label: label.clone(),
                    })
                    .await;

                match timeout(config.module_timeout, module.check(&query, &ctx)).await {
                    Ok(Ok(Some(mut profile))) => {
                        stamp_discovery(&mut profile, origin.as_deref(), depth);
                        if tx.send(SearchEvent::Finding(profile.clone())).await.is_err() {
                            return (id, Vec::new());
                        }
                        let _ = tx.send(SearchEvent::SourceFinished { id: id.clone(), count: 1 }).await;
                        (id, vec![profile])
                    }
                    Ok(Ok(None)) => {
                        let _ = tx.send(SearchEvent::SourceFinished { id: id.clone(), count: 0 }).await;
                        (id, Vec::new())
                    }
                    Ok(Err(error)) => {
                        let _ = tx
                            .send(SearchEvent::Error {
                                id: id.clone(),
                                message: error.to_string(),
                            })
                            .await;
                        (id, Vec::new())
                    }
                    Err(_) => {
                        let _ = tx
                            .send(SearchEvent::Error {
                                id: id.clone(),
                                message: format!("timed out after {:?}", config.module_timeout),
                            })
                            .await;
                        (id, Vec::new())
                    }
                }
            });
        }

        while let Some(join) = batch_set.join_next().await {
            if let Ok((_, found)) = join {
                profiles.extend(found);
            }
        }
    }

    while let Some(join) = all.join_next().await {
        if let Ok((_, found)) = join {
            profiles.extend(found);
        }
    }

    profiles
}
