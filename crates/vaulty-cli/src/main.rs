use std::io;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use vaulty_cli::cli::{Cli, Commands};
use vaulty_cli::commands::dispatch;
use vaulty_cli::doctor::DoctorFailed;
use vaulty_core::VaultyPaths;

fn init_tracing(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let paths = VaultyPaths::resolve()?;

    match cli.command {
        None => {
            println!("Vaulty interactive TUI is coming in Task 5.3. Run `vaulty --help` for available commands.");
        }
        Some(Commands::Daemon) => {
            init_tracing("info");
            dispatch(&paths, Commands::Daemon, cli.json).await?;
        }
        Some(Commands::Up { foreground: true }) => {
            init_tracing("info");
            dispatch(&paths, Commands::Up { foreground: true }, cli.json).await?;
        }
        Some(cmd) => {
            // Keep stderr quiet unless RUST_LOG is explicitly set, and never log to stdout (critical for `bridge`).
            init_tracing("warn");
            dispatch(&paths, cmd, cli.json).await?;
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.is::<DoctorFailed>() => ExitCode::from(1),
        Err(err) => {
            eprintln!("Error: {err:?}");
            ExitCode::from(1)
        }
    }
}
