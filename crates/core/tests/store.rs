use openlens_core::{QueryKind, Store};
use std::path::PathBuf;

fn temp_db() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "openlens-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    dir.join("openlens.db")
}

#[test]
fn history_round_trip() {
    let path = temp_db();
    let store = Store::open(&path).unwrap();

    store.record_search(&QueryKind::Username, "alice", 4).unwrap();
    store.record_search(&QueryKind::Email, "a@x.com", 1).unwrap();

    let history = store.history().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].value, "a@x.com");
    assert_eq!(history[0].kind, QueryKind::Email);
    assert_eq!(history[1].value, "alice");
    assert_eq!(history[1].result_count, 4);

    let id = history[1].id;
    store.delete_history(id).unwrap();
    assert_eq!(store.history().unwrap().len(), 1);

    store.clear_history().unwrap();
    assert!(store.history().unwrap().is_empty());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn settings_upsert() {
    let path = temp_db();
    let store = Store::open(&path).unwrap();

    assert_eq!(store.get_setting("ai_key").unwrap(), None);

    store.set_setting("ai_key", "one").unwrap();
    store.set_setting("ai_key", "two").unwrap();

    assert_eq!(store.get_setting("ai_key").unwrap().as_deref(), Some("two"));

    let _ = std::fs::remove_file(&path);
}
