use anyhow::{bail, Context, Result};
use openlens_core::generate_report as ai_report;
use openlens_core::{
    group, summarize, AiConfig, Ctx, Engine, Profile, Query, QueryKind,
    SearchConfig, SearchEvent, Source, Store,
};
use openlens_sources::{
    bundled_site_count, default_sources, email_checkers::email_checkers, load_whatsmyname,
    phone_sources,
};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const USAGE: &str = "usage:
  openlens-cli check <source|all> <value> [depth 1-3] [username|email|phone|ip|domain|url|name|keyword|wallet]
  openlens-cli sources
  openlens-cli catalog [filter]
  openlens-cli export <json|csv> <value> [path]
  openlens-cli report <value>
  openlens-cli set-ai-key <key>
  openlens-cli set-ai-endpoint <url>
  openlens-cli history
  openlens-cli clear-history

sources: github, gitlab, hackernews, cratesio, lichess, chesscom, bluesky, mastodon, steam,
gravatar, roblox, ipwhois, hibp, dns, all";

fn all_sources() -> Vec<Arc<dyn Source>> {
    default_sources()
}

fn detect_kind(value: &str) -> QueryKind {
    QueryKind::detect(value)
}

fn db_path() -> PathBuf {
    openlens_core::Store::default_path()
}

async fn run_all(query: &Query, depth: usize, store: &Store, quiet: bool) -> Result<Vec<Profile>> {
    let ctx = Ctx::default();
    let modules = match load_whatsmyname(&ctx) {
        Ok(registry) => registry.modules().to_vec(),
        Err(e) => {
            eprintln!("Warning: could not load site database: {e}");
            Vec::new()
        }
    };

    let config = SearchConfig {
        max_depth: depth.clamp(1, 3),
        ..Default::default()
    };
    let engine = Engine::new(all_sources())
        .with_modules(modules)
        .with_enrichers(openlens_sources::default_enrichers())
        .with_config(config);
    let mut events = engine.run(query.clone(), ctx);
    let mut findings = Vec::new();

    while let Some(event) = events.recv().await {
        match event {
            SearchEvent::Done => break,
            SearchEvent::Finding(profile) => findings.push(profile),
            other => {
                if !quiet {
                    println!("{}", serde_json::to_string(&other)?);
                }
            }
        }
    }

    store.record_search(&query.kind, &query.value, findings.len())?;
    Ok(findings)
}

fn single_source(name: &str) -> Result<Arc<dyn Source>> {
    if name == "all" {
        bail!("{USAGE}");
    }
    all_sources()
        .into_iter()
        .find(|s| s.id() == name)
        .ok_or_else(|| anyhow::anyhow!("unknown source: {name}\n{USAGE}"))
}

fn write_file(path: &Path, format: &str, findings: &[Profile]) -> Result<()> {
    match format {
        "json" => std::fs::write(path, serde_json::to_string_pretty(findings)?)?,
        "csv" => {
            let mut file = File::create(path)?;
            writeln!(
                file,
                "platform,handle,url,display_name,avatar_url,bio,location,website,email,followers,joined_at,discovered_from,confidence"
            )?;
            for f in findings {
                let row = [
                    f.platform.clone(),
                    f.handle.clone(),
                    f.url.clone(),
                    f.display_name.clone().unwrap_or_default(),
                    f.avatar_url.clone().unwrap_or_default(),
                    f.bio.clone().unwrap_or_default(),
                    f.location.clone().unwrap_or_default(),
                    f.website.clone().unwrap_or_default(),
                    f.email.clone().unwrap_or_default(),
                    f.followers.map(|v| v.to_string()).unwrap_or_default(),
                    f.joined_at
                        .map(|d| d.date_naive().to_string())
                        .unwrap_or_default(),
                    f.extra
                        .get("discovered_from")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    format!("{:?}", f.confidence),
                ];
                writeln!(
                    file,
                    "{}",
                    row.iter()
                        .map(|v| format!("\"{}\"", v.replace('"', "\"\"")))
                        .collect::<Vec<_>>()
                        .join(",")
                )?;
            }
        }
        _ => bail!("format must be json or csv"),
    }
    Ok(())
}

fn downloads_dir() -> PathBuf {
    std::env::var_os("XDG_DOWNLOAD_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Downloads")))
        .unwrap_or_else(|| PathBuf::from("."))
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let store = Store::open(&db_path())?;

    match args.next().as_deref() {
        Some("check") => {
            let (source, value) = match (args.next(), args.next()) {
                (Some(source), Some(value)) => (source, value),
                _ => bail!("{USAGE}"),
            };
            let depth = args.next().and_then(|d| d.parse().ok()).unwrap_or(2);
            let kind = args
                .next()
                .and_then(|name| QueryKind::from_name(&name))
                .unwrap_or_else(|| detect_kind(&value));
            let query = Query::new(kind, value);

            if source == "all" {
                let findings = run_all(&query, depth, &store, false).await?;
                let summary = summarize(&findings);
                println!(
                    "{} result(s) across {} platform(s); {} with photos, {} with locations",
                    summary.total, summary.platforms.len(), summary.with_photo, summary.with_location
                );
                for identity in group(&findings) {
                    println!(
                        "{}: {} profile(s), confidence {} (score {:.1})",
                        identity.id,
                        identity.profiles.len(),
                        identity.confidence.as_str(),
                        identity.score
                    );
                }
                return Ok(());
            }

            let source = single_source(&source)?;
            let findings = source.lookup(&query, &Ctx::default()).await?;
            store.record_search(&query.kind, &query.value, findings.len())?;
            println!("{}", serde_json::to_string_pretty(&findings)?);
        }
        Some("sources") => {
            let modules = load_whatsmyname(&Ctx::default())?
                .modules()
                .len();
            println!(
                "{} sources, {} email checks, {} phone checks, {} username modules ({} bundled sites)",
                all_sources().len(),
                email_checkers().len(),
                phone_sources().len(),
                modules,
                bundled_site_count()
            );
            println!(
                "primary: github, gitlab, hackernews, cratesio, lichess, chesscom, bluesky, mastodon, steam, gravatar, roblox, ipwhois, dns, rdap, hibp"
            );
            println!("enriched: devto, codewars, vimeo, speedrun, modrinth, npm, pypi, dockerhub, stackexchange, reddit, keybase");
            println!("public research: emailrep, xposedornot, openpgp, crtsh, wayback_availability, wayback_cdx, commoncrawl, urlscan, internetdb, ripestat, bgpview, ipinfo, duckduckgo_exact, wikidata, wikipedia, openalex, crossref, gdelt, blockstream_bitcoin, solana_rpc, website_metadata");
            let catalog = openlens_sources::research_catalog::catalog_stats();
            let keyed = openlens_sources::available_keyed_connectors();
            println!(
                "research catalog: {} tools/resources from {} CSV rows; {} optional keyed connectors ({} configured)",
                catalog.tool_count,
                catalog.source_row_count,
                keyed.len(),
                keyed.iter().filter(|connector| connector.configured).count()
            );
        }
        Some("catalog") => {
            let filter = args.next().unwrap_or_default();
            let tools = openlens_sources::research_catalog::search_catalog(&filter);
            for tool in tools.iter().take(200) {
                let ids = if tool.openlens_ids.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", tool.openlens_ids.join(","))
                };
                println!("{}\t{}{}", tool.integration.as_str(), tool.name, ids);
            }
            println!("{} matching research entr(ies)", tools.len());
        }
        Some("export") => {
            let format = args.next().context("missing format\n{USAGE}")?;
            if format != "json" && format != "csv" {
                bail!("format must be json or csv");
            }
            let value = args.next().context("missing query value\n{USAGE}")?;
            let query = Query::new(detect_kind(&value), value.clone());
            let findings = run_all(&query, 2, &store, true).await?;
            let safe: String = value
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let path = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| downloads_dir().join(format!("openlens-{safe}.{format}")));
            write_file(&path, &format, &findings)?;
            println!("{}", path.display());
        }
        Some("report") => {
            let value = args.next().context("missing query value\n{USAGE}")?;
            let query = Query::new(detect_kind(&value), value);
            let findings = run_all(&query, 2, &store, true).await?;
            let key = store
                .get_setting("ai_key")?
                .filter(|k| !k.is_empty())
                .context("no AI key set — run `openlens-cli set-ai-key <key>`")?;
            let endpoint = store
                .get_setting("ai_endpoint")?
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| AiConfig::default().base_url);
            let config = AiConfig {
                base_url: endpoint,
                api_key: key,
                ..Default::default()
            };
            println!("{}", ai_report(&Ctx::default(), &config, &query, &findings).await?);
        }
        Some("set-ai-key") => {
            let key = args.next().context("missing key")?;
            store.set_setting("ai_key", &key)?;
            println!("AI key saved locally");
        }
        Some("set-ai-endpoint") => {
            let endpoint = args.next().context("missing endpoint URL")?;
            store.set_setting("ai_endpoint", &endpoint)?;
            println!("AI endpoint saved: {endpoint}");
        }
        Some("history") => {
            for entry in store.history()? {
                println!(
                    "{}  {:?}  {}  {} result(s)",
                    entry.id, entry.kind, entry.value, entry.result_count
                );
            }
        }
        Some("clear-history") => {
            store.clear_history()?;
            println!("history cleared");
        }
        _ => println!("{USAGE}"),
    }

    Ok(())
}
