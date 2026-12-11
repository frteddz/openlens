use crate::{Ctx, Profile};
use anyhow::Result;
use async_trait::async_trait;
use std::sync::Arc;

/// An enrichment hook: given a profile discovered by the engine, return extra
/// profiles that dig deeper into something the profile carries — e.g. WHOIS
/// records for its website, or reverse-image matches for its avatar.
///
/// Enrichers run once per accepted profile, after the profile is emitted, so
/// they never block the streaming search.
#[async_trait]
pub trait Enricher: Send + Sync {
    fn id(&self) -> &'static str;
    fn label(&self) -> &'static str;

    /// Return true when this enricher has something to do with the profile
    /// (it has a website, an avatar, …).
    fn accepts(&self, profile: &Profile) -> bool;

    async fn enrich(&self, profile: &Profile, ctx: &Ctx) -> Result<Vec<Profile>>;
}

pub type EnricherRef = Arc<dyn Enricher>;
