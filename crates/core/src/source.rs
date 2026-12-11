use crate::{Ctx, Profile, Query, QueryKind};
use anyhow::Result;
use async_trait::async_trait;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceMode {
    Automatic,
    Handoff,
}

#[async_trait]
pub trait Source: Send + Sync {
    fn id(&self) -> &'static str;
    fn label(&self) -> &'static str;
    fn supports(&self) -> &'static [QueryKind];
    fn trust(&self) -> f32;

    fn mode(&self) -> SourceMode {
        SourceMode::Automatic
    }

    fn handoff_url(&self, _query: &Query) -> Option<String> {
        None
    }

    async fn lookup(&self, query: &Query, ctx: &Ctx) -> Result<Vec<Profile>>;
}
