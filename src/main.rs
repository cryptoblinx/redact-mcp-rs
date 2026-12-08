use rmcp::{ServiceExt, transport::stdio};
use tracing_subscriber::EnvFilter;
use redact_mcp_rs::RedactServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let server = RedactServer::new();
    tracing::info!("serving redact_text over stdio (no network)");
    server.serve(stdio()).await?.waiting().await?;
    Ok(())
}
