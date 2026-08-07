#![forbid(unsafe_code)]

use std::{env, net::SocketAddr, process::ExitCode, time::Duration};

use drivechain_adapter::{
    ExpectedIdentity, ParentChainView,
    grpc::GrpcEnforcerAdapter,
    parent_rpc::{BitcoinParentRpc, HttpJsonRpc},
    validate_identity, verified_parent_anchor,
};
use drivechain_types::Hash32;
use serde_json::json;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("adapter probe failed closed: {error}");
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
    let endpoint = env::var("EVMD_ENFORCER_GRPC")?;
    let parent_address: SocketAddr = env::var("EVMD_PARENT_RPC_ADDR")?.parse()?;
    let parent = BitcoinParentRpc::new(HttpJsonRpc::new(
        parent_address,
        env::var("EVMD_PARENT_RPC_USER")?,
        env::var("EVMD_PARENT_RPC_PASSWORD")?,
        Duration::from_secs(5),
    ));
    let mut adapter = GrpcEnforcerAdapter::connect(&endpoint, expected).await?;
    let identity = adapter.identity().await?;
    validate_identity(&identity, expected, false)?;
    let tip = adapter.canonical_tip().await?;
    let authenticated_tip = verified_parent_anchor(&parent, expected.parent_genesis, tip)?;
    let ctip = adapter.ctip().await?;
    // Re-read the exact canonical anchor to ensure the parent did not move
    // between the initial comparison and output construction.
    let confirmed_tip = parent.canonical_anchor(tip.height)?;
    if confirmed_tip != authenticated_tip {
        return Err("parent moved during probe".into());
    }
    Ok(json!({
        "schema": "evmdc-adapter-probe-v1",
        "network": identity.network,
        "slot": identity.slot,
        "activation_height": identity.activation_height,
        "tip_height": tip.height,
        "tip_hash": hex::encode(tip.hash),
        "ctip": ctip.map(|value| json!({
            "txid": hex::encode(value.outpoint.txid),
            "vout": value.outpoint.vout,
            "value_parent_atomic": value.value_sats,
            "sequence": value.sequence,
        })),
        "bundle_details_available": identity.capabilities.bundle_details,
        "parent_cross_check": true,
    }))
}

fn hash_env(name: &str) -> Result<Hash32, Box<dyn std::error::Error>> {
    Ok(hex::decode(env::var(name)?)?
        .try_into()
        .map_err(|_| "hash length")?)
}
