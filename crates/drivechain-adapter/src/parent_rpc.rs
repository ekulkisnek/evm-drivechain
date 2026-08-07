//! Authenticated Bitcoin-family parent JSON-RPC transport.
//!
//! The implementation intentionally supports plain HTTP only: production
//! deployments must bind it to loopback or a protected private transport.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use serde_json::{Value, json};

use crate::{AdapterError, ParentAnchor, ParentChainView};
use drivechain_types::Hash32;

const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

pub trait JsonRpcTransport: Send + Sync {
    fn call(&self, method: &str, params: Value) -> Result<Value, AdapterError>;
}

#[derive(Clone, Debug)]
pub struct HttpJsonRpc {
    address: SocketAddr,
    username: String,
    password: String,
    timeout: Duration,
}

impl HttpJsonRpc {
    pub fn new(
        address: SocketAddr,
        username: impl Into<String>,
        password: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            address,
            username: username.into(),
            password: password.into(),
            timeout,
        }
    }
}

impl JsonRpcTransport for HttpJsonRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, AdapterError> {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "1.0",
            "id": "evmdc-parent-v1",
            "method": method,
            "params": params,
        }))
        .map_err(|_| AdapterError::Malformed)?;
        let credentials = base64(format!("{}:{}", self.username, self.password).as_bytes());
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.address,
            credentials,
            body.len()
        );
        let mut stream = TcpStream::connect_timeout(&self.address, self.timeout)
            .map_err(|_| AdapterError::Unavailable)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|_| AdapterError::Unavailable)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|_| AdapterError::Unavailable)?;
        stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.write_all(&body))
            .map_err(|_| AdapterError::Unavailable)?;
        let mut response = Vec::new();
        stream
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut response)
            .map_err(|_| AdapterError::Unavailable)?;
        parse_http_response(&response)
    }
}

pub struct BitcoinParentRpc<T> {
    transport: T,
}

impl<T> BitcoinParentRpc<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }
}

impl<T: JsonRpcTransport> ParentChainView for BitcoinParentRpc<T> {
    fn genesis_hash(&self) -> Result<Hash32, AdapterError> {
        let value = self.transport.call("getblockhash", json!([0]))?;
        decode_display_hash(value.as_str().ok_or(AdapterError::Malformed)?)
    }

    fn canonical_anchor(&self, height: u32) -> Result<ParentAnchor, AdapterError> {
        let hash_value = self.transport.call("getblockhash", json!([height]))?;
        let hash_text = hash_value.as_str().ok_or(AdapterError::Malformed)?;
        let hash = decode_display_hash(hash_text)?;
        let header = self
            .transport
            .call("getblockheader", json!([hash_text, true]))?;
        let object = header.as_object().ok_or(AdapterError::Malformed)?;
        let returned_height = object
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(AdapterError::Malformed)?;
        if returned_height != height
            || object.get("hash").and_then(Value::as_str) != Some(hash_text)
        {
            return Err(AdapterError::TipDisagreement);
        }
        let previous_hash = match object.get("previousblockhash") {
            Some(Value::String(value)) => decode_display_hash(value)?,
            None if height == 0 => [0; 32],
            _ => return Err(AdapterError::Malformed),
        };
        let mut cumulative_work = decode_display_hash(
            object
                .get("chainwork")
                .and_then(Value::as_str)
                .ok_or(AdapterError::Malformed)?,
        )?;
        // Parent RPC displays uint256 chainwork big-endian; the enforcer proto
        // defines `work` as little-endian consensus bytes.
        cumulative_work.reverse();
        let timestamp = object
            .get("time")
            .and_then(Value::as_u64)
            .ok_or(AdapterError::Malformed)?;
        Ok(ParentAnchor {
            hash,
            previous_hash,
            height,
            timestamp,
            cumulative_work,
        })
    }
}

fn parse_http_response(response: &[u8]) -> Result<Value, AdapterError> {
    if response.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(AdapterError::Malformed);
    }
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(AdapterError::Malformed)?;
    let headers = std::str::from_utf8(&response[..split]).map_err(|_| AdapterError::Malformed)?;
    let mut lines = headers.lines();
    let status = lines.next().ok_or(AdapterError::Malformed)?;
    if !status.starts_with("HTTP/1.1 200 ") && !status.starts_with("HTTP/1.0 200 ") {
        return Err(AdapterError::Unavailable);
    }
    let body = &response[split + 4..];
    let mut declared_length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(AdapterError::Malformed)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            // This bounded client intentionally supports one unambiguous
            // framing mechanism. Accepting both transfer-encoding and a
            // content length would create request-smuggling ambiguity.
            return Err(AdapterError::Malformed);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if declared_length.is_some() {
                return Err(AdapterError::Malformed);
            }
            declared_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| AdapterError::Malformed)?,
            );
        }
    }
    let declared_length = declared_length.ok_or(AdapterError::Malformed)?;
    if declared_length != body.len() {
        return Err(AdapterError::Malformed);
    }
    let envelope: Value = serde_json::from_slice(body).map_err(|_| AdapterError::Malformed)?;
    if !envelope.get("error").is_none_or(Value::is_null) {
        return Err(AdapterError::Unavailable);
    }
    envelope
        .get("result")
        .cloned()
        .ok_or(AdapterError::Malformed)
}

fn decode_display_hash(value: &str) -> Result<Hash32, AdapterError> {
    hex::decode(value)
        .map_err(|_| AdapterError::Malformed)?
        .try_into()
        .map_err(|_| AdapterError::Malformed)
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(a >> 2) as usize] as char);
        output.push(TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            TABLE[(((b & 0x0f) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            TABLE[(c & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    output
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct MockTransport {
        values: BTreeMap<String, Value>,
    }

    impl JsonRpcTransport for MockTransport {
        fn call(&self, method: &str, params: Value) -> Result<Value, AdapterError> {
            self.values
                .get(&format!("{method}:{params}"))
                .cloned()
                .ok_or(AdapterError::Unavailable)
        }
    }

    #[test]
    fn parses_authenticated_parent_anchor_and_chainwork_order() {
        let hash = "11".repeat(32);
        let previous = "22".repeat(32);
        let chainwork = format!("{}01", "00".repeat(31));
        let values = BTreeMap::from([
            ("getblockhash:[0]".into(), Value::String("33".repeat(32))),
            ("getblockhash:[7]".into(), Value::String(hash.clone())),
            (
                format!("getblockheader:[\"{hash}\",true]"),
                json!({
                    "hash": hash,
                    "height": 7,
                    "time": 1_750_000_007_u64,
                    "previousblockhash": previous,
                    "chainwork": chainwork
                }),
            ),
        ]);
        let view = BitcoinParentRpc::new(MockTransport { values });
        assert_eq!(view.genesis_hash().unwrap(), [0x33; 32]);
        let anchor = view.canonical_anchor(7).unwrap();
        assert_eq!(anchor.hash, [0x11; 32]);
        assert_eq!(anchor.previous_hash, [0x22; 32]);
        assert_eq!(anchor.timestamp, 1_750_000_007);
        assert_eq!(anchor.cumulative_work[0], 1);
        assert_eq!(anchor.cumulative_work[1..], [0; 31]);
    }

    #[test]
    fn rejects_missing_negative_fractional_and_overflow_timestamps() {
        for invalid in [
            None,
            Some(json!(-1)),
            Some(json!(1.5)),
            Some(serde_json::from_str::<Value>("18446744073709551616").unwrap()),
        ] {
            let hash = "11".repeat(32);
            let mut header = json!({
                "hash": hash,
                "height": 7,
                "previousblockhash": "22".repeat(32),
                "chainwork": "00".repeat(32)
            });
            if let Some(value) = invalid {
                header["time"] = value;
            }
            let values = BTreeMap::from([
                ("getblockhash:[7]".into(), Value::String(hash.clone())),
                (format!("getblockheader:[\"{hash}\",true]"), header),
            ]);
            assert_eq!(
                BitcoinParentRpc::new(MockTransport { values }).canonical_anchor(7),
                Err(AdapterError::Malformed)
            );
        }
    }

    #[test]
    fn strict_http_parser_rejects_length_mismatch_and_rpc_error() {
        assert_eq!(
            parse_http_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{\"result\":1,\"error\":null}"
            ),
            Err(AdapterError::Malformed)
        );
        let body = br#"{"result":null,"error":{"code":-1}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        assert_eq!(
            parse_http_response(response.as_bytes()),
            Err(AdapterError::Unavailable)
        );
    }

    #[test]
    fn strict_http_parser_rejects_truncation_oversize_and_ambiguous_framing() {
        let body = br#"{"result":{"height":7},"error":null}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        )
        .into_bytes();
        assert_eq!(
            parse_http_response(&response).unwrap(),
            json!({"height": 7})
        );
        for length in 0..response.len() {
            assert!(
                parse_http_response(&response[..length]).is_err(),
                "accepted HTTP truncation at byte {length}"
            );
        }
        for invalid in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 24\r\nContent-Length: 24\r\n\r\n{}".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nMalformed-Header\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
        ] {
            assert_eq!(parse_http_response(invalid), Err(AdapterError::Malformed));
        }
        assert_eq!(
            parse_http_response(&vec![0; MAX_RESPONSE_BYTES as usize + 1]),
            Err(AdapterError::Malformed)
        );
        eprintln!(
            "HTTP_MUTATION_SWEEP truncations={} framing_mutations=3 oversize=1",
            response.len()
        );
    }

    #[test]
    fn basic_auth_encoding_matches_rfc4648_vector() {
        assert_eq!(base64(b"user:password"), "dXNlcjpwYXNzd29yZA==");
    }
}
