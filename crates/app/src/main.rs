use openlens_core::generate_report as ai_report;
use openlens_core::{
    group, summarize, AiConfig, Ctx, Engine, HistoryEntry, Profile, Query, QueryKind, SearchConfig,
    SearchEvent, Source, Store,
};
use openlens_sources::{
    bundled_site_count, default_sources, email_checkers::email_checkers, load_whatsmyname,
    phone_sources,
};
use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_opener::OpenerExt;
use tokio::sync::Mutex;

struct AppState {
    store: Mutex<Store>,
    cancel: Arc<AtomicBool>,
}

fn all_sources() -> Vec<Arc<dyn Source>> {
    default_sources()
}

fn detect_kind(value: &str) -> QueryKind {
    QueryKind::detect(value)
}

#[derive(Serialize)]
struct IdentitiesPayload {
    identities: Vec<openlens_core::model::Identity>,
    summary: openlens_core::Summary,
}

#[derive(Serialize)]
struct DonePayload {
    query: String,
    kind: QueryKind,
    results: usize,
    elapsed_ms: u128,
    summary: openlens_core::Summary,
    stopped: bool,
}

#[derive(Serialize)]
struct CoveragePayload {
    sources: usize,
    modules: usize,
    bundled_sites: usize,
    email_checks: usize,
    phone_checks: usize,
    research_tools: usize,
    research_rows: usize,
    keyed_connectors: usize,
    configured_connectors: usize,
}

#[tauri::command]
async fn start_search(
    app: AppHandle,
    state: State<'_, AppState>,
    query: String,
    depth: usize,
    kind: Option<String>,
) -> Result<(), String> {
    let trimmed = query.trim().to_owned();
    if trimmed.is_empty() {
        return Err("empty query".into());
    }
    state.cancel.store(false, Ordering::Relaxed);
    let cancel = state.cancel.clone();

    let kind = kind
        .as_deref()
        .and_then(QueryKind::from_name)
        .unwrap_or_else(|| detect_kind(&trimmed));
    let query = Query::new(kind, trimmed);

    let modules = match load_whatsmyname(&Ctx::default()) {
        Ok(registry) => registry.modules().to_vec(),
        Err(e) => {
            let _ = app.emit("openlens://log", format!("Site database load failed: {e}"));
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
        .with_config(config.clone());
    let mut events = engine.run(query.clone(), Ctx::default());

    let handle = app.clone();
    tokio::spawn(async move {
        let started = Instant::now();
        let mut findings = Vec::new();

        let _ = handle.emit(
            "openlens://start",
            serde_json::json!({
                "query": query.value,
                "kind": kind,
                "depth": config.max_depth,
            }),
        );

        while let Some(event) = events.recv().await {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if let SearchEvent::Finding(profile) = &event {
                findings.push(profile.clone());
            }
            if let Ok(payload) = serde_json::to_string(&event) {
                let _ = handle.emit("openlens://event", payload);
            }
            if matches!(event, SearchEvent::Done) {
                break;
            }
        }
        let stopped = cancel.load(Ordering::Relaxed);

        let summary = summarize(&findings);
        let identities = group(&findings);
        let _ = handle.emit(
            "openlens://identities",
            serde_json::to_string(&IdentitiesPayload {
                identities,
                summary: summary.clone(),
            })
            .unwrap_or_default(),
        );
        let _ = handle.emit(
            "openlens://done",
            serde_json::to_string(&DonePayload {
                query: query.value.clone(),
                kind: query.kind.clone(),
                results: findings.len(),
                elapsed_ms: started.elapsed().as_millis(),
                summary,
                stopped,
            })
            .unwrap_or_default(),
        );

        if let Ok(store) = Store::open(&Store::default_path()) {
            let _ = store.record_search(&query.kind, &query.value, findings.len());
        }
    });

    Ok(())
}

#[tauri::command]
async fn coverage() -> Result<CoveragePayload, String> {
    let stats = openlens_sources::research_catalog::catalog_stats();
    let connectors = openlens_sources::available_keyed_connectors();
    Ok(CoveragePayload {
        sources: all_sources().len(),
        modules: load_whatsmyname(&Ctx::default())
            .map(|r| r.modules().len())
            .unwrap_or(0),
        bundled_sites: bundled_site_count(),
        email_checks: email_checkers().len(),
        phone_checks: phone_sources().len(),
        research_tools: stats.tool_count,
        research_rows: stats.source_row_count,
        configured_connectors: connectors.iter().filter(|connector| connector.configured).count(),
        keyed_connectors: connectors.len(),
    })
}

#[tauri::command]
fn research_catalog() -> Result<serde_json::Value, String> {
    serde_json::to_value(serde_json::json!({
        "tools": openlens_sources::research_catalog::catalog(),
        "stats": openlens_sources::research_catalog::catalog_stats(),
        "connectors": openlens_sources::available_keyed_connectors(),
    }))
    .map_err(|error| error.to_string())
}

#[tauri::command]
async fn history(state: State<'_, AppState>) -> Result<Vec<HistoryEntry>, String> {
    state.store.lock().await.history().map_err(|e| e.to_string())
}

#[tauri::command]
async fn delete_history(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    state
        .store
        .lock()
        .await
        .delete_history(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn clear_history(state: State<'_, AppState>) -> Result<(), String> {
    state
        .store
        .lock()
        .await
        .clear_history()
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_findings(
    query: String,
    format: String,
    findings: Vec<Profile>,
) -> Result<String, String> {
    let dir = dirs_download();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let stamp = chrono::Utc::now().to_rfc3339().replace(':', "-");
    let safe_query: String = query
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let path = dir.join(format!("openlens-{safe_query}-{stamp}.{format}"));

    match format.as_str() {
        "json" => {
            let body = serde_json::to_string_pretty(&findings).map_err(|e| e.to_string())?;
            std::fs::write(&path, body).map_err(|e| e.to_string())?;
        }
        "csv" => write_csv(&path, &findings).map_err(|e| e.to_string())?,
        _ => return Err("format must be json or csv".into()),
    }

    Ok(path.display().to_string())
}

#[tauri::command]
async fn set_ai_key(state: State<'_, AppState>, key: String) -> Result<(), String> {
    state
        .store
        .lock()
        .await
        .set_setting("ai_key", &key)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_ai_endpoint(state: State<'_, AppState>, endpoint: String) -> Result<(), String> {
    state
        .store
        .lock()
        .await
        .set_setting("ai_endpoint", &endpoint)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn has_ai_key(state: State<'_, AppState>) -> Result<bool, String> {
    let key = state
        .store
        .lock()
        .await
        .get_setting("ai_key")
        .map_err(|e| e.to_string())?;
    Ok(key.is_some_and(|k| !k.is_empty()))
}

#[tauri::command]
async fn generate_report(query: String, findings: Vec<Profile>) -> Result<String, String> {
    let store = Store::open(&Store::default_path()).map_err(|e| e.to_string())?;
    let key = store
        .get_setting("ai_key")
        .map_err(|e| e.to_string())?
        .filter(|k| !k.is_empty())
        .ok_or("no AI key set")?;
    let endpoint = store
        .get_setting("ai_endpoint")
        .map_err(|e| e.to_string())?
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| AiConfig::default().base_url);

    let config = AiConfig {
        base_url: endpoint,
        api_key: key,
        ..Default::default()
    };
    let query = Query::new(detect_kind(&query), query);

    ai_report(&Ctx::default(), &config, &query, &findings)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn stop_search(state: State<'_, AppState>) -> Result<(), String> {
    state.cancel.store(true, Ordering::Relaxed);
    Ok(())
}

#[tauri::command]
async fn open_external(app: AppHandle, url: String) -> Result<(), String> {
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| e.to_string())
}

fn dirs_download() -> PathBuf {
    std::env::var_os("XDG_DOWNLOAD_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Downloads")))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn cell(value: impl AsRef<str>) -> String {
    format!("\"{}\"", value.as_ref().replace('"', "\"\""))
}

fn write_csv(path: &PathBuf, findings: &[Profile]) -> anyhow::Result<()> {
    let mut file = std::fs::File::create(path)?;
    writeln!(
        file,
        "platform,handle,url,display_name,avatar_url,bio,location,website,email,followers,following,joined_at,last_active,discovered_from,confidence"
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
            f.following.map(|v| v.to_string()).unwrap_or_default(),
            f.joined_at
                .map(|d| d.date_naive().to_string())
                .unwrap_or_default(),
            f.last_active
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
                .map(|value| cell(value))
                .collect::<Vec<_>>()
                .join(",")
        )?;
    }

    Ok(())
}

fn main() {
    let store = Store::open(&Store::default_path()).expect("could not open store");

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(AppState {
            store: Mutex::new(store),
            cancel: Arc::new(AtomicBool::new(false)),
        })
        .invoke_handler(tauri::generate_handler![
            start_search,
            coverage,
            research_catalog,
            history,
            delete_history,
            clear_history,
            export_findings,
            set_ai_key,
            set_ai_endpoint,
            has_ai_key,
            generate_report,
            open_external,
            stop_search
        ])
        .run(tauri::generate_context!())
        .expect("error while running OpenLens");
}
