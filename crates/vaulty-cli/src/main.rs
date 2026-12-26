use std::io;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use vaulty_cli::bridge::run_bridge;
use vaulty_cli::daemon::run_daemon_until_signal;
use vaulty_cli::ipc_transport::IpcClient;
use vaulty_core::ipc::{DaemonStatusSnapshot, IpcRequest, IpcResponse};
use vaulty_core::VaultyPaths;

#[derive(Debug, Parser)]
#[command(name = "vaulty", version, about = "Vaulty MCP Hub & Secret Proxy")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the Vaulty background daemon
    Daemon,
    /// Bridge stdio MCP JSON-RPC traffic to the running Vaulty daemon (auto-spawning if needed)
    Bridge {
        /// Profile name to expose (defaults to "default" when neither --profile nor --server is set)
        #[arg(long, conflicts_with = "server")]
        profile: Option<String>,
        /// Expose a single configured upstream server without tool name prefixing
        #[arg(long, conflicts_with = "profile")]
        server: Option<String>,
        /// Logical client name recorded in approvals and audit logs
        #[arg(long, default_value = "mcp-stdio")]
        client: String,
    },
    /// Query the running Vaulty daemon status
    Status {
        /// Output raw JSON status
        #[arg(long)]
        json: bool,
    },
}

fn init_tracing(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let paths = VaultyPaths::resolve()?;

    match cli.command {
        Commands::Daemon => {
            init_tracing("info");
            run_daemon_until_signal(paths).await?;
        }
        Commands::Bridge {
            profile,
            server,
            client,
        } => {
            // Keep stderr quiet unless RUST_LOG is explicitly set, and never log to stdout.
            init_tracing("warn");
            run_bridge(&paths, profile, server, client).await?;
        }
        Commands::Status { json } => {
            init_tracing("warn");
            run_status(&paths, json).await?;
        }
    }

    Ok(())
}

const STATUS_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

async fn run_status(paths: &VaultyPaths, json_output: bool) -> anyhow::Result<()> {
    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(
        STATUS_REQUEST_TIMEOUT,
        IpcClient::request(&endpoint, &IpcRequest::Status),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { data })) => {
            if json_output {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let status: DaemonStatusSnapshot = serde_json::from_value(data)?;
                println!("Daemon running (PID {})", status.pid);
                println!(
                    "Vault: {}",
                    if status.vault_unlocked {
                        "unlocked"
                    } else {
                        "locked"
                    }
                );
                println!("HTTP bind: {}", status.http_bind);
                println!(
                    "Tunnel: {} (active: {}, profile: {})",
                    status.tunnel.driver, status.tunnel.active, status.tunnel.profile
                );
                println!("Pending approvals: {}", status.pending_approvals);
                println!("Servers ({}):", status.servers.len());
                for srv in status.servers {
                    println!(
                        "  - {} [enabled={}, state={:?}, tools={}]",
                        srv.name, srv.enabled, srv.state, srv.tool_count
                    );
                }
            }
            Ok(())
        }
        Ok(Ok(IpcResponse::Error { code, message })) => Err(anyhow::anyhow!("{code}: {message}")),
        Ok(Err(_)) => {
            if json_output {
                println!("{}", serde_json::json!({ "running": false }));
            } else {
                println!("Vaulty daemon is not running.");
            }
            Ok(())
        }
        Err(_) => Err(anyhow::anyhow!(
            "timed out waiting for Vaulty daemon at `{endpoint}`"
        )),
    }
}
