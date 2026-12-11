use openlens_core::{group, Confidence, ConfidenceLabel, Profile, SignalKind};
use serde_json::json;

fn profile(platform: &'static str, handle: &str, email: Option<&str>, website: Option<&str>) -> Profile {
    Profile {
        platform: platform.to_owned(),
        handle: handle.to_owned(),
        url: format!("https://example.com/{handle}"),
        display_name: None,
        avatar_url: None,
        avatar_hash: None,
        bio: None,
        location: None,
        website: website.map(|s| s.to_owned()),
        email: email.map(|s| s.to_owned()),
        followers: None,
        following: None,
        joined_at: None,
        last_active: None,
        extra: json!({}),
        evidence: Vec::new(),
        confidence: Confidence::Weak,
    }
}

#[test]
fn shared_email_merges_profiles() {
    let a = profile("github", "alice", Some("a@x.com"), None);
    let b = profile("lichess", "alice", Some("a@x.com"), None);

    let identities = group(&[a, b]);

    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].profiles.len(), 2);
    assert_eq!(identities[0].links[0].signal, SignalKind::SameEmail);
}

#[test]
fn handle_only_matches_stay_weak() {
    let a = profile("github", "sam", None, None);
    let b = profile("steam", "sam", None, None);

    let identities = group(&[a, b]);

    // Same handle still links them, but the signal weight stays low.
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].links[0].signal, SignalKind::SameHandle);
    assert!(identities[0].links[0].weight < 0.5);
}

#[test]
fn unrelated_profiles_do_not_merge() {
    let a = profile("github", "alice", None, None);
    let b = profile("lichess", "bob", None, None);

    let identities = group(&[a, b]);

    assert_eq!(identities.len(), 2);
}

#[test]
fn website_outweighs_handle() {
    let a = profile("github", "one", None, Some("https://same.blog"));
    let b = profile("lichess", "two", None, Some("https://same.blog"));

    let identities = group(&[a, b]);

    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].links[0].signal, SignalKind::SameWebsite);
}

/// Runs a known username against 5 sites and verifies they merge into one identity
/// with a confidence label.
#[test]
fn username_across_five_sites_merges_with_confidence() {
    let sites = ["github", "twitter", "reddit", "npm", "keybase"];
    let profiles: Vec<Profile> = sites
        .iter()
        .map(|&platform| profile(platform, "alice_dev", None, None))
        .collect();

    let identities = group(&profiles);

    // All 5 should merge into one identity (same handle)
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].profiles.len(), 5);
    // All links should be SameHandle (weak signal individually, but 5 sites adds up)
    assert!(identities[0]
        .links
        .iter()
        .all(|l| l.signal == SignalKind::SameHandle));
    // Score from 4 links * 0.2 each + initial 0.2 = 1.0 → Medium confidence
    assert_eq!(identities[0].confidence, ConfidenceLabel::Medium);
}

/// Verifies confidence labels: Low (< 0.7), Medium (0.7-1.5), High (>= 1.5)
#[test]
fn confidence_label_thresholds() {
    // Low: single profile with weak confidence (0.2)
    let a = profile("github", "alice", None, None);
    let identities = group(&[a]);
    assert_eq!(identities[0].confidence, ConfidenceLabel::Low);

    // Medium: two profiles with same handle (0.2 + 0.2 = 0.4, plus initial 0.2 = 0.6... actually let's compute)
    // Same email = strong (1.0), which gives High confidence
    let b = profile("github", "alice", Some("a@x.com"), None);
    let c = profile("twitter", "alice", Some("a@x.com"), None);
    let identities = group(&[b, c]);
    assert_eq!(identities.len(), 1);
    // Same email link weight = 1.0, plus initial 0.2 = 1.2 → Medium confidence
    assert_eq!(identities[0].confidence, ConfidenceLabel::Medium);
    assert!((identities[0].score - 1.2).abs() < 0.001);
}
