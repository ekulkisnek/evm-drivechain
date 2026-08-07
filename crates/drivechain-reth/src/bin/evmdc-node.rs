#![forbid(unsafe_code)]

use std::{env, fs, path::PathBuf, process::ExitCode};

use drivechain_reth::daemon::{
    AssembledNodeConfigV1, ParentRpcCredentialsV1, run_private_verifying_daemon_v1,
};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("evmdc-node SAFE_HALT: {error:#}");
            ExitCode::from(1)
        }
    }
}

async fn run() -> eyre::Result<()> {
    let mut arguments = env::args_os().skip(1);
    let config_path = PathBuf::from(
        arguments
            .next()
            .ok_or_else(|| eyre::eyre!("usage: evmdc-node <assembled-node-config.json>"))?,
    );
    eyre::ensure!(
        arguments.next().is_none(),
        "usage: evmdc-node <assembled-node-config.json>"
    );
    let config: AssembledNodeConfigV1 = serde_json::from_slice(&fs::read(config_path)?)?;
    let credentials = ParentRpcCredentialsV1 {
        username: env::var("EVMD_PARENT_RPC_USER")?,
        password: env::var("EVMD_PARENT_RPC_PASSWORD")?,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });
    let applied = run_private_verifying_daemon_v1(config, credentials, shutdown_rx).await?;
    eprintln!("evmdc-node stopped after {applied} authenticated stream events");
    Ok(())
}
