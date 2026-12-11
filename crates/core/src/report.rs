use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: String,
}

impl Default for AiConfig {
    fn default() -> Self {
        // AI report feature is opt-in.
        // 1. Set your endpoint:  `openlens-cli set-ai-endpoint <URL>`
        // 2. Set your key:       `openlens-cli set-ai-key <KEY>`
        // 3. Generate a report: `openlens-cli report <query>`
        //
        // Defaults point at OpenAI for out‑of‑the‑box compatibility.
        // Replace the URL and key to use any provider (OpenCode, Anthropic, etc.).
        Self {
            base_url: "https://api.openai.com/v1".to_owned(),
            model: "gpt-4o-mini".to_owned(),
            api_key: String::new(),
        }
    }
}

/// Turns findings into one readable report using a chat completion endpoint.
/// Only this call uses the user supplied key.
pub async fn generate(
    ctx: &crate::Ctx,
    config: &AiConfig,
    query: &crate::Query,
    findings: &[crate::Profile],
) -> Result<String> {
    let url = format!("{}/chat/completions", config.base_url.trim_end_matches('/'));

    let body = json!({
        "model": config.model,
        "messages": [
            {
                "role": "system",
                "content": "You are an OSINT analyst. You get JSON findings from public \
                    sources about one query. Write a short, plain report: what was found, \
                    which sources agree, and how confident the picture is. Never invent \
                    facts that are not in the data. Note weak evidence as weak."
            },
            {
                "role": "user",
                "content": format!(
                    "Query kind: {:?}\nQuery value: {}\n\nFindings:\n{}",
                    query.kind,
                    query.value,
                    serde_json::to_string_pretty(findings)?
                )
            }
        ]
    });

    let response = ctx
        .http
        .post(&url)
        .bearer_auth(&config.api_key)
        .json(&body)
        .send()
        .await
        .context("AI request failed")?;

    let response = response
        .error_for_status()
        .with_context(|| format!("AI endpoint returned an error: {url}"))?;

    #[derive(Deserialize)]
    struct Completion {
        choices: Vec<Choice>,
    }
    #[derive(Deserialize)]
    struct Choice {
        message: Message,
    }
    #[derive(Deserialize)]
    struct Message {
        content: Option<String>,
    }

    let completion: Completion = response
        .json()
        .await
        .context("could not parse AI response")?;

    completion
        .choices
        .first()
        .and_then(|c| c.message.content.clone())
        .context("AI response had no content")
}
