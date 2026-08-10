#![forbid(unsafe_code)]

use std::sync::Arc;

use drivechain_adapter::{Ctip, ParentAnchor};
use drivechain_types::{BundleOutcome, Cursor, Hash32, SupplySnapshot};
use jsonrpsee::{
    RpcModule,
    core::{RegisterMethodError, RpcResult},
    types::ErrorObjectOwned,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const PUBLIC_METHODS: [&str; 8] = [
    "drivechain_getAnchor",
    "drivechain_getDeposit",
    "drivechain_getWithdrawal",
    "drivechain_getBundle",
    "drivechain_getFinality",
    "drivechain_getCtip",
    "drivechain_getSupply",
    "drivechain_getCandidate",
];

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FinalityLabel {
    Latest,
    Safe,
    FinalizedApplicationLabel,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct FinalityStatus {
    pub label: FinalityLabel,
    pub parent_depth: u32,
    pub safe_depth: u32,
    pub finalized_depth: u32,
    pub is_ethereum_pos_finality: bool,
    pub explanation: String,
}

impl FinalityStatus {
    pub fn from_depth(parent_depth: u32, safe_depth: u32, finalized_depth: u32) -> Self {
        let label = if parent_depth >= finalized_depth {
            FinalityLabel::FinalizedApplicationLabel
        } else if parent_depth >= safe_depth {
            FinalityLabel::Safe
        } else {
            FinalityLabel::Latest
        };
        Self { label, parent_depth, safe_depth, finalized_depth, is_ethereum_pos_finality: false,
            explanation: "BMM anchor depth on the canonical parent chain; not Ethereum proof-of-stake finality".into() }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DepositStatus {
    pub deposit_id: Hash32,
    pub parent_anchor: ParentAnchor,
    pub applied_evm_block: Option<Hash32>,
    pub canonical: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WithdrawalStatus {
    pub request_id: Hash32,
    pub state: String,
    pub bundle_id: Option<Hash32>,
    pub canonical_parent_outcome: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BundleStatus {
    pub bundle_id: Hash32,
    pub m6id: Hash32,
    pub state: String,
    pub broadcast_attempted: bool,
    pub broadcast_acknowledged: bool,
    pub parent_anchor: Option<ParentAnchor>,
    pub raw_transaction_authenticated: bool,
    pub submitted_at: Option<Cursor>,
    pub replaced_by: Option<Hash32>,
    pub terminal_outcome: Option<BundleOutcome>,
    pub terminal_at: Option<Cursor>,
    pub successful_parent_transaction: Option<Vec<u8>>,
    pub ctip_transition_authenticated: bool,
}

/// Content-addressed candidate package returned by an untrusted read-only
/// source. Importers must verify both hashes and decode/validate the package
/// under their frozen network identity before changing any state.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CandidatePackageStatus {
    pub candidate_hash: Hash32,
    pub package_sha256: Hash32,
    pub package_json: String,
}

pub trait DrivechainReadApi {
    fn anchor(&self, evm_hash: Hash32) -> Result<Option<ParentAnchor>, DrivechainReadError>;
    fn deposit(&self, id: Hash32) -> Result<Option<DepositStatus>, DrivechainReadError>;
    fn withdrawal(&self, id: Hash32) -> Result<Option<WithdrawalStatus>, DrivechainReadError>;
    fn bundle(&self, id: Hash32) -> Result<Option<BundleStatus>, DrivechainReadError>;
    fn finality(&self, evm_hash: Hash32) -> Result<Option<FinalityStatus>, DrivechainReadError>;
    fn ctip(&self) -> Result<Option<Ctip>, DrivechainReadError>;
    fn supply(&self) -> Result<SupplySnapshot, DrivechainReadError>;
    fn candidate(
        &self,
        hash: Hash32,
    ) -> Result<Option<CandidatePackageStatus>, DrivechainReadError>;
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DrivechainReadError {
    #[error("Drivechain read state is unavailable or inconsistent")]
    Unavailable,
}

/// Builds the eight read-only Drivechain methods as a mergeable Reth RPC
/// module. No operator, bid, canonicalization, mint, burn, or system-operation
/// method is registered here.
pub fn read_only_rpc_module<A>(api: Arc<A>) -> Result<RpcModule<Arc<A>>, RegisterMethodError>
where
    A: DrivechainReadApi + Send + Sync + 'static,
{
    let mut module = RpcModule::new(api);
    module.register_method("drivechain_getAnchor", |params, api, _| -> RpcResult<_> {
        api.anchor(parse_hash_param(params)?).map_err(read_error)
    })?;
    module.register_method("drivechain_getDeposit", |params, api, _| -> RpcResult<_> {
        api.deposit(parse_hash_param(params)?).map_err(read_error)
    })?;
    module.register_method(
        "drivechain_getWithdrawal",
        |params, api, _| -> RpcResult<_> {
            api.withdrawal(parse_hash_param(params)?)
                .map_err(read_error)
        },
    )?;
    module.register_method("drivechain_getBundle", |params, api, _| -> RpcResult<_> {
        api.bundle(parse_hash_param(params)?).map_err(read_error)
    })?;
    module.register_method("drivechain_getFinality", |params, api, _| -> RpcResult<_> {
        api.finality(parse_hash_param(params)?).map_err(read_error)
    })?;
    module.register_method("drivechain_getCtip", |params, api, _| -> RpcResult<_> {
        parse_no_params(params)?;
        api.ctip().map_err(read_error)
    })?;
    module.register_method("drivechain_getSupply", |params, api, _| -> RpcResult<_> {
        parse_no_params(params)?;
        api.supply().map_err(read_error)
    })?;
    module.register_method(
        "drivechain_getCandidate",
        |params, api, _| -> RpcResult<_> {
            api.candidate(parse_hash_param(params)?).map_err(read_error)
        },
    )?;
    Ok(module)
}

fn parse_hash_param(params: jsonrpsee::types::Params<'_>) -> RpcResult<Hash32> {
    let encoded = params.one::<String>().map_err(invalid_params)?;
    encoded
        .strip_prefix("0x")
        .filter(|value| value.len() == 64)
        .and_then(decode_hash)
        .ok_or_else(|| invalid_params("expected one canonical 0x-prefixed 32-byte hash"))
}

fn parse_no_params(params: jsonrpsee::types::Params<'_>) -> RpcResult<()> {
    let values = params
        .parse::<Option<Vec<serde_json::Value>>>()
        .map_err(invalid_params)?;
    if values.as_ref().is_none_or(Vec::is_empty) {
        Ok(())
    } else {
        Err(invalid_params("expected no parameters"))
    }
}

fn decode_hash(value: &str) -> Option<Hash32> {
    let mut output = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(output)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn invalid_params(error: impl std::fmt::Display) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32602, "invalid params", Some(error.to_string()))
}

fn read_error(error: DrivechainReadError) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        -32000,
        "Drivechain state unavailable",
        Some(error.to_string()),
    )
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Vec<Value>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RequestError {
    #[error("invalid JSON-RPC request")]
    InvalidRequest,
    #[error("method is not a public drivechain RPC method")]
    UnknownMethod,
    #[error("invalid parameter count or encoding")]
    InvalidParams,
}

pub fn validate_request(bytes: &[u8]) -> Result<JsonRpcRequest, RequestError> {
    let request: JsonRpcRequest =
        serde_json::from_slice(bytes).map_err(|_| RequestError::InvalidRequest)?;
    if request.jsonrpc != "2.0"
        || matches!(request.id, Value::Null | Value::Array(_) | Value::Object(_))
    {
        return Err(RequestError::InvalidRequest);
    }
    if !PUBLIC_METHODS.contains(&request.method.as_str()) {
        return Err(RequestError::UnknownMethod);
    }
    let expected = match request.method.as_str() {
        "drivechain_getCtip" | "drivechain_getSupply" => 0,
        _ => 1,
    };
    if request.params.len() != expected {
        return Err(RequestError::InvalidParams);
    }
    if expected == 1 {
        let hash = request.params[0]
            .as_str()
            .ok_or(RequestError::InvalidParams)?;
        let value = hash.strip_prefix("0x").ok_or(RequestError::InvalidParams)?;
        if value.len() != 64 || hex_decode(value).is_none() {
            return Err(RequestError::InvalidParams);
        }
    }
    Ok(request)
}

fn hex_decode(value: &str) -> Option<()> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit())
        .then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockReadApi;

    impl DrivechainReadApi for MockReadApi {
        fn anchor(&self, _: Hash32) -> Result<Option<ParentAnchor>, DrivechainReadError> {
            Ok(None)
        }
        fn deposit(&self, _: Hash32) -> Result<Option<DepositStatus>, DrivechainReadError> {
            Ok(None)
        }
        fn withdrawal(&self, _: Hash32) -> Result<Option<WithdrawalStatus>, DrivechainReadError> {
            Ok(None)
        }
        fn bundle(&self, _: Hash32) -> Result<Option<BundleStatus>, DrivechainReadError> {
            Ok(None)
        }
        fn finality(&self, _: Hash32) -> Result<Option<FinalityStatus>, DrivechainReadError> {
            Ok(None)
        }
        fn ctip(&self) -> Result<Option<Ctip>, DrivechainReadError> {
            Ok(None)
        }
        fn supply(&self) -> Result<SupplySnapshot, DrivechainReadError> {
            Ok(SupplySnapshot::default())
        }
        fn candidate(
            &self,
            _: Hash32,
        ) -> Result<Option<CandidatePackageStatus>, DrivechainReadError> {
            Ok(None)
        }
    }

    #[test]
    fn finality_never_claims_pos() {
        let status = FinalityStatus::from_depth(100, 6, 100);
        assert_eq!(status.label, FinalityLabel::FinalizedApplicationLabel);
        assert!(!status.is_ethereum_pos_finality);
    }
    #[test]
    fn request_validation_is_strict_and_offline() {
        let valid = br#"{"jsonrpc":"2.0","id":1,"method":"drivechain_getSupply","params":[]}"#;
        assert_eq!(
            validate_request(valid).unwrap().method,
            "drivechain_getSupply"
        );
        assert_eq!(validate_request(br#"{"jsonrpc":"2.0","id":1,"method":"drivechain_getSupply","params":[],"extra":true}"#), Err(RequestError::InvalidRequest));
        assert_eq!(
            validate_request(
                br#"{"jsonrpc":"2.0","id":1,"method":"drivechain_getAnchor","params":["0x01"]}"#
            ),
            Err(RequestError::InvalidParams)
        );
        assert_eq!(
            validate_request(
                br#"{"jsonrpc":"2.0","id":1,"method":"eth_sendTransaction","params":[]}"#
            ),
            Err(RequestError::UnknownMethod)
        );
    }

    #[test]
    fn rpc_module_registers_exactly_the_frozen_read_only_surface() {
        let module = read_only_rpc_module(Arc::new(MockReadApi)).unwrap();
        let mut methods = module.method_names().collect::<Vec<_>>();
        methods.sort_unstable();
        let mut expected = PUBLIC_METHODS.to_vec();
        expected.sort_unstable();
        assert_eq!(methods, expected);
        assert_eq!(
            parse_hash_param(jsonrpsee::types::Params::new(Some(
                r#"["0x0101010101010101010101010101010101010101010101010101010101010101"]"#,
            )))
            .unwrap(),
            [1; 32]
        );
        assert!(parse_hash_param(jsonrpsee::types::Params::new(Some(r#"["01"]"#))).is_err());
        assert!(parse_no_params(jsonrpsee::types::Params::new(Some("[]"))).is_ok());
        assert!(parse_no_params(jsonrpsee::types::Params::new(None)).is_ok());
        assert!(parse_no_params(jsonrpsee::types::Params::new(Some("[1]"))).is_err());
    }
}
