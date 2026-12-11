use crate::model::{Confidence, ConfidenceLabel, Identity, Link, Profile, SignalKind};

/// Groups profiles into identities using shared signals. One signal never makes
/// a strong identity, and matching handles alone are weak evidence.
pub fn group(profiles: &[Profile]) -> Vec<Identity> {
    let mut identities: Vec<Identity> = Vec::new();

    for profile in profiles {
        let key = profile_key(profile);
        let mut best: Option<(usize, f32, SignalKind)> = None;

        for (idx, identity) in identities.iter().enumerate() {
            for member_key in &identity.profiles {
                let Some(member) = profiles.iter().find(|p| profile_key(p) == *member_key) else {
                    continue;
                };
                let (score, signal) = link_score(member, profile);
                if score > 0.0 && !best.as_ref().is_some_and(|(_, s, _)| score <= *s) {
                    best = Some((idx, score, signal));
                }
            }
        }

        match best {
            Some((idx, score, signal)) => {
                let from = identities[idx]
                    .profiles
                    .last()
                    .cloned()
                    .unwrap_or_else(|| key.clone());
                identities[idx].profiles.push(key.clone());
                identities[idx].links.push(Link {
                    from,
                    to: key,
                    signal,
                    weight: score,
                });
                identities[idx].score += score;
                identities[idx].confidence = ConfidenceLabel::from_score(identities[idx].score);
            }
            None => identities.push(Identity {
                id: format!("identity-{}", identities.len() + 1),
                profiles: vec![key],
                links: Vec::new(),
                score: confidence_weight(profile.confidence),
                confidence: ConfidenceLabel::from_score(confidence_weight(profile.confidence)),
            }),
        }
    }

    identities
}

fn profile_key(profile: &Profile) -> String {
    format!("{}:{}", profile.platform, profile.handle)
}

fn link_score(a: &Profile, b: &Profile) -> (f32, SignalKind) {
    if same_option(&a.email, &b.email) {
        return (1.0, SignalKind::SameEmail);
    }
    // A shared avatar hash is strong evidence: the same image is served by
    // multiple platforms for the same person (Gravatar is the common source).
    if same_option(&a.avatar_hash, &b.avatar_hash) {
        return (1.1, SignalKind::SameAvatarHash);
    }
    if same_option(&a.website, &b.website) {
        return (0.9, SignalKind::SameWebsite);
    }
    if same_option(&a.bio, &b.bio) && a.bio.as_deref().is_some_and(|s| s.len() > 20) {
        return (0.5, SignalKind::SameBio);
    }
    // Matching real name and city together is more meaningful than either alone.
    if same_option(&a.display_name, &b.display_name) && same_option(&a.location, &b.location) {
        return (0.4, SignalKind::CrossReference);
    }
    if shared_aka(a, b) {
        return (0.6, SignalKind::CrossReference);
    }
    if a.handle.eq_ignore_ascii_case(&b.handle) {
        return (0.2, SignalKind::SameHandle);
    }
    (0.0, SignalKind::SameHandle)
}

fn shared_aka(a: &Profile, b: &Profile) -> bool {
    let collect = |p: &Profile| -> Vec<String> {
        let mut values = Vec::new();
        for key in ["former_usernames", "previous_usernames", "old_usernames", "aka"] {
            if let Some(array) = p.extra.get(key).and_then(|v| v.as_array()) {
                for value in array {
                    if let Some(text) = value.as_str() {
                        values.push(text.trim_start_matches('@').to_ascii_lowercase());
                    }
                }
            }
        }
        values
    };
    let a = collect(a);
    let b = collect(b);
    a.iter().any(|value| b.contains(value))
}

fn same_option(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => !a.is_empty() && a == b,
        _ => false,
    }
}

fn confidence_weight(confidence: Confidence) -> f32 {
    match confidence {
        Confidence::Weak => 0.2,
        Confidence::Medium => 0.5,
        Confidence::Strong => 1.0,
    }
}