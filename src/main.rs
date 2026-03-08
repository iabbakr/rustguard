mod analyzer;
mod api;
mod cli;
mod config;
mod db;
mod error;
mod kafka;
mod models;
mod parser;

use clap::Parser;
use cli::{Cli, Commands};
use config::Config;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env before anything else
    dotenv::dotenv().ok();

    // Initialise structured tracing
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::new(
                std::env::var("RUST_LOG").unwrap_or_else(|_| "rustguard=info".into()),
            ),
        )
        .with(tracing_subscriber::fmt::layer().compact())
        .init();

    let config = Config::from_env()?;
    let cli    = Cli::parse();

    match cli.command {
        // ── parse ──────────────────────────────────────────────────────────────
        Commands::Parse { file, format, output, level, limit } => {
            cli::run_parse(file, format, output, level, limit).await?;
        }

        // ── analyze ────────────────────────────────────────────────────────────
        Commands::Analyze { file, format, output, kafka } => {
            cli::run_analyze(file, format, output, kafka, &config).await?;
        }

        // ── serve ──────────────────────────────────────────────────────────────
        Commands::Serve { port, workers } => {
            api::run(port, workers, config).await?;
        }

        // ── watch ──────────────────────────────────────────────────────────────
        Commands::Watch { file, format, kafka } => {
            cli::run_watch(file, format, kafka, &config).await?;
        }
    }

    Ok(())
}
