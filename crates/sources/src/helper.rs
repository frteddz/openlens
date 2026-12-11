use anyhow::{Context, Result};
use openlens_core::Ctx;
use serde::de::DeserializeOwned;

pub async fn get_json<T: DeserializeOwned>(ctx: &Ctx, url: &str) -> Result<Option<T>> {
    let response = ctx
        .http
        .get(url)
        .send()
        .await
        .with_context(|| format!("request failed: {url}"))?;

    if response.status().as_u16() == 404 {
        return Ok(None);
    }

    let response = response
        .error_for_status()
        .with_context(|| format!("source returned an error: {url}"))?;

    let value = response
        .json()
        .await
        .with_context(|| format!("could not parse response: {url}"))?;

    Ok(Some(value))
}
