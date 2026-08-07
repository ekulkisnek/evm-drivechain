#![forbid(unsafe_code)]

use std::{env, fs, net::SocketAddr, path::PathBuf, process::ExitCode, time::Duration};

use drivechain_adapter::{
    ExpectedIdentity,
    grpc::GrpcEnforcerAdapter,
    parent_rpc::{BitcoinParentRpc, HttpJsonRpc},
};
use drivechain_controller::{
    journal::JournalStore,
    reconcile::{ReconcileTarget, reconcile_to_tip},
};
use drivechain_types::Hash32;
use serde_json::json;
use sha2::{Digest, Sha256};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("controller probe failed closed: {error}");
            ExitCode::from(1)
        }
    }
}

async fn run() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let expected = ExpectedIdentity {
        parent_genesis: hash_env("EVMD_PARENT_GENESIS")?,
        slot: env::var("EVMD_SIDECHAIN_SLOT")?.parse()?,
        proposal_hash: hash_env("EVMD_PROPOSAL_HASH")?,
    };
    let manifest_path = PathBuf::from(env::var("EVMD_MANIFEST_PATH")?);
    let manifest_hash = hex::encode(Sha256::digest(fs::read(&manifest_path)?));
    let journal_path = PathBuf::from(env::var("EVMD_JOURNAL_PATH")?);
    let parent_address: SocketAddr = env::var("EVMD_PARENT_RPC_ADDR")?.parse()?;
    let parent = BitcoinParentRpc::new(HttpJsonRpc::new(
        parent_address,
        env::var("EVMD_PARENT_RPC_USER")?,
        env::var("EVMD_PARENT_RPC_PASSWORD")?,
        Duration::from_secs(5),
    ));
    let mut adapter =
        GrpcEnforcerAdapter::connect(&env::var("EVMD_ENFORCER_GRPC")?, expected).await?;
    let tip = adapter.canonical_tip().await?;
    let mut store = JournalStore::open(&journal_path, &manifest_hash, expected.slot)?;
    let start_exclusive = store
        .journal()
        .core()
        .parents
        .last()
        .map_or(expected.parent_genesis, |record| record.hash);
    reconcile_to_tip(
        &mut store,
        &mut adapter,
        &parent,
        ReconcileTarget {
            expected,
            start_exclusive,
            end_inclusive: tip.hash,
            max_blocks: env::var("EVMD_MAX_RECONCILE_BLOCKS")
                .ok()
                .map_or(Ok(4096), |value| value.parse())?,
            require_submissions: false,
        },
    )
    .await?;
    store.verify_rebuild()?;

    let commitment = store.journal().commitment()?;
    let persisted_rebuild_verified = env::var("EVMD_SKIP_PERSISTED_REBUILD").as_deref() != Ok("1");
    if persisted_rebuild_verified {
        let rebuild_path = journal_path.with_extension(format!("rebuild.{}", std::process::id()));
        let rebuilt = JournalStore::rebuild(
            &rebuild_path,
            &manifest_hash,
            expected.slot,
            store.journal().transitions(),
        )?;
        if rebuilt.journal().commitment()? != commitment
            || rebuilt.journal().supply() != store.journal().supply()
        {
            return Err("independent journal rebuild mismatch".into());
        }
        fs::remove_file(rebuild_path)?;
    }

    Ok(json!({
        "schema": "evmdc-controller-probe-v1",
        "generation": store.generation(),
        "parent_records": store.journal().core().parents.len(),
        "tip_height": tip.height,
        "tip_hash": hex::encode(tip.hash),
        "commitment": hex::encode(commitment),
        "supply": store.journal().supply(),
        "halted": store.journal().core().halted,
        "restart_safe": true,
        "rebuild_verified": true,
        "persisted_rebuild_verified": persisted_rebuild_verified,
    }))
}

fn hash_env(name: &str) -> Result<Hash32, Box<dyn std::error::Error>> {
    Ok(hex::decode(env::var(name)?)?
        .try_into()
        .map_err(|_| "hash length")?)
}
