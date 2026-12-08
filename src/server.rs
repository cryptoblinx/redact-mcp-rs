//! MCP server: one read-only tool, `redact_text`.

use rmcp::{
    Json, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{Implementation, ServerCapabilities, ServerConfig},
    schemars::{self, JsonSchema},
    tool, tool_handler, tool_router,
};
use serde::{Deserialize, Serialize};

use crate::redact::{self, Redacted};

pub const INSTRUCTIONS: &str = "Redact emails, phone-like spans, money-like amounts and (under a \
public ceiling) UUIDs from plain text. Local regexes only — no LLM and no network. Prefer this \
before sending free text to a cloud model. Input is capped; output is a small JSON object.";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RedactArgs {
    /// Messy text to scrub. Max 8000 characters.
    pub text: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RedactOutput {
    pub text: String,
    pub emails: usize,
    pub phones: usize,
    pub amounts: usize,
    pub uuids: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone)]
pub struct RedactServer {
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl RedactServer {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        description = "Redact emails, phones, money-like amounts and (if RAFT_SENSITIVITY_CEILING=public) UUIDs from text. Returns scrubbed text plus mask counts. No LLM.",
        annotations(title = "Redact text", read_only_hint = true, open_world_hint = false)
    )]
    async fn redact_text(
        &self,
        Parameters(args): Parameters<RedactArgs>,
    ) -> Result<Json<RedactOutput>, String> {
        if args.text.trim().is_empty() {
            return Err("text must not be empty".into());
        }
        let ceiling = crate::sensitivity::Level::from_env()?;
        let Redacted {
            text,
            emails,
            phones,
            amounts,
            uuids,
            note,
        } = redact::redact_text(&args.text, ceiling);
        tracing::info!(
            tool = "redact_text",
            allow = true,
            ceiling = %ceiling,
            emails,
            phones,
            amounts,
            uuids,
            "redact_text"
        );
        Ok(Json(RedactOutput {
            text,
            emails,
            phones,
            amounts,
            uuids,
            note,
        }))
    }
}

impl Default for RedactServer {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for RedactServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(INSTRUCTIONS)
    }
}
