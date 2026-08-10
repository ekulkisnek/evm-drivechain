//! Direct, typed access to the pinned stock-enforcer protocol.
//! No log or shell-output parsing is used here.

use crate::{
    ADAPTER_PROTOCOL_VERSION, AdapterError, AuthenticatedBmmCommitment, AuthenticatedCtip,
    AuthenticatedHistory, AuthenticatedRange, Capabilities, Ctip, EventBlock, ExpectedIdentity,
    Identity, ParentAnchor, ParentStreamEvent, validate_range,
};
use drivechain_types::{Cursor, Deposit, Hash32, OutPoint, ParentEvent, ParentEventTag};
use prost::Message;
use sha2::{Digest, Sha256};
use tonic::transport::{Channel, Endpoint};

pub mod proto {
    pub mod cusf {
        pub mod common {
            pub mod v1 {
                tonic::include_proto!("cusf.common.v1");
            }
        }
        pub mod mainchain {
            pub mod v1 {
                tonic::include_proto!("cusf.mainchain.v1");
            }
        }
    }
}

use main::{
    validator_service_client::ValidatorServiceClient, wallet_service_client::WalletServiceClient,
};
use proto::cusf::{common::v1 as common, mainchain::v1 as main};

#[derive(Clone)]
pub struct GrpcEnforcerAdapter {
    slot: u8,
    expected: ExpectedIdentity,
    validator: ValidatorServiceClient<Channel>,
    wallet: WalletServiceClient<Channel>,
}

pub struct TypedEventStream {
    slot: u8,
    inner: tonic::Streaming<main::SubscribeEventsResponse>,
}

impl TypedEventStream {
    pub async fn next(&mut self) -> Result<Option<ParentStreamEvent>, AdapterError> {
        let response = self
            .inner
            .message()
            .await
            .map_err(|_| AdapterError::Unavailable)?;
        response
            .map(|response| convert_stream_event(response, self.slot))
            .transpose()
    }
}

impl GrpcEnforcerAdapter {
    pub async fn connect(endpoint: &str, expected: ExpectedIdentity) -> Result<Self, AdapterError> {
        let channel = Endpoint::from_shared(endpoint.to_owned())
            .map_err(|_| AdapterError::Unavailable)?
            .connect()
            .await
            .map_err(|_| AdapterError::Unavailable)?;
        Ok(Self {
            slot: expected.slot,
            expected,
            validator: ValidatorServiceClient::new(channel.clone()),
            wallet: WalletServiceClient::new(channel),
        })
    }

    pub async fn identity(&mut self) -> Result<Identity, AdapterError> {
        let chain = self
            .validator
            .get_chain_info(main::GetChainInfoRequest {})
            .await
            .map_err(|_| AdapterError::Unavailable)?
            .into_inner();
        let network =
            main::Network::try_from(chain.network).map_err(|_| AdapterError::Malformed)?;
        if matches!(network, main::Network::Unspecified | main::Network::Unknown) {
            return Err(AdapterError::Identity);
        }
        let sidechains = self
            .validator
            .get_sidechains(main::GetSidechainsRequest {})
            .await
            .map_err(|_| AdapterError::Unavailable)?
            .into_inner();
        let info = sidechains
            .sidechains
            .into_iter()
            .find(|s| s.sidechain_number == Some(u32::from(self.slot)))
            .ok_or(AdapterError::Identity)?;
        // SidechainDescription is a Vec<u8>, so ConsensusHex includes a
        // CompactSize length prefix. The proposal ID hashes only its payload.
        let description =
            decode_consensus_vec(info.description.as_ref().ok_or(AdapterError::Malformed)?)?;
        if sha256d(&description) != self.expected.proposal_hash {
            return Err(AdapterError::Identity);
        }
        Ok(Identity {
            protocol_version: ADAPTER_PROTOCOL_VERSION,
            network: network.as_str_name().to_owned(),
            // The enforcer API does not expose genesis. This configured value must be
            // independently checked through the parent RPC before state is advanced.
            parent_genesis: self.expected.parent_genesis,
            slot: self.slot,
            proposal_hash: self.expected.proposal_hash,
            activation_height: info.activation_height.ok_or(AdapterError::Malformed)?,
            capabilities: Capabilities {
                historical_ranges: true,
                connect_disconnect_stream: true,
                bmm_lookup: true,
                ctip_lookup: true,
                bundle_details: false,
                bmm_submission: true,
                // The pinned wallet handler validates and durably registers
                // the blinded M6. Withdrawal bundles are not ordinary mempool
                // transactions; this registration is the protocol operation
                // exercised by the upstream success/expiry integration lanes.
                bundle_broadcast: true,
            },
        })
    }

    pub async fn canonical_tip(&mut self) -> Result<ParentAnchor, AdapterError> {
        let response = self
            .validator
            .get_chain_tip(main::GetChainTipRequest {})
            .await
            .map_err(|_| AdapterError::Unavailable)?
            .into_inner();
        header(response.block_header_info.ok_or(AdapterError::Malformed)?)
    }

    pub async fn events_range(
        &mut self,
        start_exclusive: Hash32,
        end_inclusive: Hash32,
        limit: u32,
    ) -> Result<Vec<EventBlock>, AdapterError> {
        if limit == 0 {
            return Err(AdapterError::DiscontinuousRange);
        }
        Ok(self
            .authenticated_events_range(start_exclusive, end_inclusive, limit)
            .await?
            .blocks)
    }

    pub async fn authenticated_events_range(
        &mut self,
        start_exclusive: Hash32,
        end_inclusive: Hash32,
        limit: u32,
    ) -> Result<AuthenticatedRange, AdapterError> {
        // GetTwoWayPegData omits blocks with no sidechain events, so it cannot
        // authenticate a contiguous range. GetBlockInfo includes every header
        // and returns the requested block followed by newest-first ancestors.
        let history = self.authenticated_history(end_inclusive, limit).await?;
        let mut blocks = history.blocks;
        let start_index = blocks
            .iter()
            .position(|block| block.anchor.hash == start_exclusive)
            .ok_or(AdapterError::DiscontinuousRange)?;
        blocks.drain(..=start_index);
        validate_range(&blocks, start_exclusive, end_inclusive)?;
        Ok(AuthenticatedRange {
            blocks,
            raw_response: history.raw_response,
        })
    }

    /// Returns the requested block and all ancestors supplied by the pinned
    /// `GetBlockInfo` method, normalized oldest-first. Unlike
    /// `authenticated_events_range`, this is suitable for finding a common
    /// ancestor after a parent reorganization.
    pub async fn authenticated_history(
        &mut self,
        end_inclusive: Hash32,
        max_ancestors: u32,
    ) -> Result<AuthenticatedHistory, AdapterError> {
        if max_ancestors == 0 {
            return Err(AdapterError::DiscontinuousRange);
        }
        let response = self
            .validator
            .get_block_info(main::GetBlockInfoRequest {
                block_hash: Some(reverse(end_inclusive)),
                sidechain_id: Some(u32::from(self.slot)),
                max_ancestors: Some(max_ancestors),
            })
            .await
            .map_err(|_| AdapterError::Unavailable)?
            .into_inner();
        let raw_response = response.encode_to_vec();
        if response.infos.is_empty() || response.infos.len() > max_ancestors as usize + 1 {
            return Err(AdapterError::Capability);
        }
        let mut blocks = Vec::with_capacity(response.infos.len());
        for item in response.infos.into_iter().rev() {
            let anchor = header(item.header_info.ok_or(AdapterError::Malformed)?)?;
            let info = item.block_info.ok_or(AdapterError::Malformed)?;
            blocks.push(convert_block(anchor, info, self.slot)?);
        }
        if blocks.last().map(|block| block.anchor.hash) != Some(end_inclusive)
            || blocks.windows(2).any(|pair| {
                pair[1].anchor.previous_hash != pair[0].anchor.hash
                    || pair[1].anchor.height != pair[0].anchor.height.saturating_add(1)
            })
        {
            return Err(AdapterError::DiscontinuousRange);
        }
        Ok(AuthenticatedHistory {
            blocks,
            raw_response,
        })
    }

    pub async fn bmm_commitment(
        &mut self,
        parent_hash: Hash32,
    ) -> Result<Option<Hash32>, AdapterError> {
        Ok(self
            .authenticated_bmm_commitment(parent_hash)
            .await?
            .commitment)
    }

    pub async fn authenticated_bmm_commitment(
        &mut self,
        parent_hash: Hash32,
    ) -> Result<AuthenticatedBmmCommitment, AdapterError> {
        let response = self
            .validator
            .get_bmm_h_star_commitment(main::GetBmmHStarCommitmentRequest {
                block_hash: Some(reverse(parent_hash)),
                sidechain_id: Some(u32::from(self.slot)),
                max_ancestors: Some(0),
            })
            .await
            .map_err(|_| AdapterError::Unavailable)?
            .into_inner();
        let raw_response = response.encode_to_vec();
        use main::get_bmm_h_star_commitment_response::Result as R;
        let commitment = match response.result.ok_or(AdapterError::Malformed)? {
            R::BlockNotFound(_) => Err(AdapterError::Unavailable),
            R::Commitment(value) => value
                .commitment
                .as_ref()
                .map(decode_consensus_hash)
                .transpose(),
        }?;
        Ok(AuthenticatedBmmCommitment {
            commitment,
            raw_response,
        })
    }

    pub async fn ctip(&mut self) -> Result<Option<Ctip>, AdapterError> {
        Ok(self.authenticated_ctip().await?.ctip)
    }

    pub async fn authenticated_ctip(&mut self) -> Result<AuthenticatedCtip, AdapterError> {
        let response = self
            .validator
            .get_ctip(main::GetCtipRequest {
                sidechain_number: Some(u32::from(self.slot)),
            })
            .await
            .map_err(|_| AdapterError::Unavailable)?
            .into_inner();
        let raw_response = response.encode_to_vec();
        let ctip = response
            .ctip
            .map(|value| {
                Ok(Ctip {
                    outpoint: OutPoint {
                        txid: decode_reverse_hash(
                            value.txid.as_ref().ok_or(AdapterError::Malformed)?,
                        )?,
                        vout: value.vout,
                    },
                    value_sats: value.value,
                    sequence: value.sequence_number,
                })
            })
            .transpose()?;
        Ok(AuthenticatedCtip { ctip, raw_response })
    }

    /// Submits a BIP301 BMM critical-data transaction via the stock enforcer
    /// wallet.
    ///
    /// Stock enforcer requires `prev_bytes` to equal the **current mainchain
    /// tip** (not the previous sidechain/EVM hash). `previous_side_hash` is
    /// retained only for local BMM-intent accounting; it is not sent as
    /// `prev_bytes`. `height` is the sidechain block height and is encoded as
    /// the transaction's absolute nLockTime by the enforcer wallet.
    pub async fn submit_bmm_bid(
        &mut self,
        candidate: Hash32,
        height: u32,
        value_sats: u64,
        _previous_side_hash: Hash32,
    ) -> Result<Hash32, AdapterError> {
        // Fail closed on tip fetch: bidding against a stale or unknown tip is
        // rejected by the enforcer (`invalid prev_bytes … expected <tip>`).
        let mainchain_tip = self.canonical_tip().await?;
        let response = self
            .wallet
            .create_bmm_critical_data_transaction(main::CreateBmmCriticalDataTransactionRequest {
                sidechain_id: Some(u32::from(self.slot)),
                value_sats: Some(value_sats),
                height: Some(height),
                critical_hash: Some(consensus(candidate)),
                prev_bytes: Some(reverse(mainchain_tip.hash)),
            })
            .await
            .map_err(|_| AdapterError::Submission)?
            .into_inner();
        decode_reverse_hash(response.txid.as_ref().ok_or(AdapterError::Malformed)?)
    }

    pub async fn broadcast_bundle(&mut self, transaction: Vec<u8>) -> Result<(), AdapterError> {
        if transaction.is_empty() {
            return Err(AdapterError::Submission);
        }
        self.wallet
            .broadcast_withdrawal_bundle(main::BroadcastWithdrawalBundleRequest {
                sidechain_id: Some(u32::from(self.slot)),
                transaction: Some(transaction),
            })
            .await
            .map_err(|_| AdapterError::Submission)?;
        Ok(())
    }

    pub async fn subscribe_raw(
        &mut self,
    ) -> Result<tonic::Streaming<main::SubscribeEventsResponse>, AdapterError> {
        Ok(self
            .validator
            .subscribe_events(main::SubscribeEventsRequest {
                sidechain_id: Some(u32::from(self.slot)),
            })
            .await
            .map_err(|_| AdapterError::Unavailable)?
            .into_inner())
    }

    pub async fn subscribe(&mut self) -> Result<TypedEventStream, AdapterError> {
        Ok(TypedEventStream {
            slot: self.slot,
            inner: self.subscribe_raw().await?,
        })
    }
}

fn convert_stream_event(
    response: main::SubscribeEventsResponse,
    slot: u8,
) -> Result<ParentStreamEvent, AdapterError> {
    let raw_response = response.encode_to_vec();
    use main::subscribe_events_response::event::Event;
    match response
        .event
        .and_then(|wrapper| wrapper.event)
        .ok_or(AdapterError::Malformed)?
    {
        Event::ConnectBlock(connect) => {
            let anchor = header(connect.header_info.ok_or(AdapterError::Malformed)?)?;
            let block = convert_block(
                anchor,
                connect.block_info.ok_or(AdapterError::Malformed)?,
                slot,
            )?;
            Ok(ParentStreamEvent::Connect {
                block,
                raw_response,
            })
        }
        Event::DisconnectBlock(disconnect) => Ok(ParentStreamEvent::Disconnect {
            hash: decode_reverse_hash(
                disconnect
                    .block_hash
                    .as_ref()
                    .ok_or(AdapterError::Malformed)?,
            )?,
            raw_response,
        }),
    }
}

fn convert_block(
    anchor: ParentAnchor,
    info: main::BlockInfo,
    slot: u8,
) -> Result<EventBlock, AdapterError> {
    let bmm_commitment = info
        .bmm_commitment
        .as_ref()
        .map(decode_consensus_hash)
        .transpose()?;
    let mut events = Vec::with_capacity(info.events.len());
    for (index, wrapper) in info.events.into_iter().enumerate() {
        use main::block_info::event::Event;
        let (tag, payload) = match wrapper.event.ok_or(AdapterError::Malformed)? {
            Event::Deposit(value) => (ParentEventTag::Deposit, deposit_payload(value, slot)?),
            Event::WithdrawalBundle(value) => withdrawal_payload(value)?,
        };
        events.push(ParentEvent {
            cursor: Cursor {
                parent_height: anchor.height,
                parent_hash: anchor.hash,
                event_index: u32::try_from(index).map_err(|_| AdapterError::Malformed)?,
            },
            tag,
            payload,
        });
    }
    Ok(EventBlock {
        anchor,
        bmm_commitment,
        events,
    })
}

fn deposit_payload(value: main::Deposit, slot: u8) -> Result<Vec<u8>, AdapterError> {
    let point = value.outpoint.ok_or(AdapterError::Malformed)?;
    let output = value.output.ok_or(AdapterError::Malformed)?;
    let address = decode_plain(output.address.as_ref().ok_or(AdapterError::Malformed)?)?;
    let address = if address.len() == 40 {
        hex::decode(address).map_err(|_| AdapterError::Malformed)?
    } else {
        address
    };
    let recipient: [u8; 20] = address.try_into().map_err(|_| AdapterError::Malformed)?;
    Ok(Deposit {
        slot,
        sequence: value.sequence_number.ok_or(AdapterError::Malformed)?,
        outpoint: OutPoint {
            txid: decode_reverse_hash(point.txid.as_ref().ok_or(AdapterError::Malformed)?)?,
            vout: point.vout.ok_or(AdapterError::Malformed)?,
        },
        recipient,
        parent_atomic_amount: output.value_sats.ok_or(AdapterError::Malformed)?,
    }
    .encode())
}

fn withdrawal_payload(
    value: main::WithdrawalBundleEvent,
) -> Result<(ParentEventTag, Vec<u8>), AdapterError> {
    let mut payload = decode_consensus(value.m6id.as_ref().ok_or(AdapterError::Malformed)?)?;
    if payload.len() != 32 {
        return Err(AdapterError::Malformed);
    }
    // The proto uses consensus byte order; the controller uses displayed txid order.
    payload.reverse();
    use main::withdrawal_bundle_event::event::Event;
    let event = value
        .event
        .and_then(|v| v.event)
        .ok_or(AdapterError::Malformed)?;
    let tag = match event {
        Event::Failed(_) => ParentEventTag::BundleFailed,
        Event::Submitted(_) => ParentEventTag::BundleSubmitted,
        Event::Succeeded(value) => {
            payload.extend_from_slice(
                &value
                    .sequence_number
                    .ok_or(AdapterError::Malformed)?
                    .to_be_bytes(),
            );
            payload.extend(decode_consensus(
                value.transaction.as_ref().ok_or(AdapterError::Malformed)?,
            )?);
            ParentEventTag::BundleSucceeded
        }
    };
    Ok((tag, payload))
}

fn header(value: main::BlockHeaderInfo) -> Result<ParentAnchor, AdapterError> {
    Ok(ParentAnchor {
        hash: decode_reverse_hash(value.block_hash.as_ref().ok_or(AdapterError::Malformed)?)?,
        previous_hash: decode_reverse_hash(
            value
                .prev_block_hash
                .as_ref()
                .ok_or(AdapterError::Malformed)?,
        )?,
        height: value.height,
        timestamp: value.timestamp,
        cumulative_work: decode_consensus_hash(
            value.work.as_ref().ok_or(AdapterError::Malformed)?,
        )?,
    })
}
fn decode_reverse_hash(value: &common::ReverseHex) -> Result<Hash32, AdapterError> {
    decode_hash(value.hex.as_deref())
}
fn decode_consensus_hash(value: &common::ConsensusHex) -> Result<Hash32, AdapterError> {
    decode_hash(value.hex.as_deref())
}
fn decode_hash(value: Option<&str>) -> Result<Hash32, AdapterError> {
    hex::decode(value.ok_or(AdapterError::Malformed)?)
        .map_err(|_| AdapterError::Malformed)?
        .try_into()
        .map_err(|_| AdapterError::Malformed)
}
fn decode_consensus(value: &common::ConsensusHex) -> Result<Vec<u8>, AdapterError> {
    hex::decode(value.hex.as_deref().ok_or(AdapterError::Malformed)?)
        .map_err(|_| AdapterError::Malformed)
}
fn decode_consensus_vec(value: &common::ConsensusHex) -> Result<Vec<u8>, AdapterError> {
    let encoded = decode_consensus(value)?;
    let (&tag, rest) = encoded.split_first().ok_or(AdapterError::Malformed)?;
    let (length, payload) = match tag {
        0x00..=0xfc => (u64::from(tag), rest),
        0xfd => {
            let bytes: [u8; 2] = rest
                .get(..2)
                .ok_or(AdapterError::Malformed)?
                .try_into()
                .map_err(|_| AdapterError::Malformed)?;
            let length = u64::from(u16::from_le_bytes(bytes));
            if length < 0xfd {
                return Err(AdapterError::Malformed);
            }
            (length, &rest[2..])
        }
        0xfe => {
            let bytes: [u8; 4] = rest
                .get(..4)
                .ok_or(AdapterError::Malformed)?
                .try_into()
                .map_err(|_| AdapterError::Malformed)?;
            let length = u64::from(u32::from_le_bytes(bytes));
            if length <= u64::from(u16::MAX) {
                return Err(AdapterError::Malformed);
            }
            (length, &rest[4..])
        }
        0xff => {
            let bytes: [u8; 8] = rest
                .get(..8)
                .ok_or(AdapterError::Malformed)?
                .try_into()
                .map_err(|_| AdapterError::Malformed)?;
            let length = u64::from_le_bytes(bytes);
            if length <= u64::from(u32::MAX) {
                return Err(AdapterError::Malformed);
            }
            (length, &rest[8..])
        }
    };
    if usize::try_from(length).map_err(|_| AdapterError::Malformed)? != payload.len() {
        return Err(AdapterError::Malformed);
    }
    Ok(payload.to_vec())
}
fn decode_plain(value: &common::Hex) -> Result<Vec<u8>, AdapterError> {
    hex::decode(value.hex.as_deref().ok_or(AdapterError::Malformed)?)
        .map_err(|_| AdapterError::Malformed)
}
fn reverse(value: Hash32) -> common::ReverseHex {
    common::ReverseHex {
        hex: Some(hex::encode(value)),
    }
}
fn consensus(value: Hash32) -> common::ConsensusHex {
    common::ConsensusHex {
        hex: Some(hex::encode(value)),
    }
}
fn sha256d(value: &[u8]) -> Hash32 {
    let first = Sha256::digest(value);
    let mut displayed: Hash32 = Sha256::digest(first).into();
    displayed.reverse();
    displayed
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_hash_fails_closed() {
        assert_eq!(decode_hash(Some("00")), Err(AdapterError::Malformed));
        assert_eq!(decode_hash(Some("zz")), Err(AdapterError::Malformed));
    }
    #[test]
    fn consensus_vec_requires_canonical_exact_length() {
        let value = common::ConsensusHex {
            hex: Some("03616263".into()),
        };
        assert_eq!(decode_consensus_vec(&value).unwrap(), b"abc");

        for hex in ["fd0300616263", "02616263", "036162"] {
            let malformed = common::ConsensusHex {
                hex: Some(hex.into()),
            };
            assert_eq!(
                decode_consensus_vec(&malformed),
                Err(AdapterError::Malformed)
            );
        }
    }
    #[test]
    fn consensus_vec_boundary_and_truncation_corpus_is_exact() {
        for length in 0_u8..=0xfc {
            let mut encoded = vec![length];
            encoded.extend(std::iter::repeat_n(0x5a, usize::from(length)));
            let canonical = common::ConsensusHex {
                hex: Some(hex::encode(&encoded)),
            };
            assert_eq!(
                decode_consensus_vec(&canonical).unwrap(),
                &encoded[1..],
                "canonical CompactSize length {length}"
            );
            if length > 0 {
                encoded.pop();
                let truncated = common::ConsensusHex {
                    hex: Some(hex::encode(encoded)),
                };
                assert_eq!(
                    decode_consensus_vec(&truncated),
                    Err(AdapterError::Malformed),
                    "accepted truncated CompactSize length {length}"
                );
            }
        }
        for length in [0xfd_usize, 0xffff, 0x1_0000] {
            let mut encoded = if length <= usize::from(u16::MAX) {
                let mut prefix = vec![0xfd];
                prefix.extend_from_slice(&(length as u16).to_le_bytes());
                prefix
            } else {
                let mut prefix = vec![0xfe];
                prefix.extend_from_slice(&(length as u32).to_le_bytes());
                prefix
            };
            encoded.extend(std::iter::repeat_n(0xa5, length));
            let canonical = common::ConsensusHex {
                hex: Some(hex::encode(&encoded)),
            };
            assert_eq!(decode_consensus_vec(&canonical).unwrap().len(), length);
            encoded.push(0);
            let trailing = common::ConsensusHex {
                hex: Some(hex::encode(encoded)),
            };
            assert_eq!(
                decode_consensus_vec(&trailing),
                Err(AdapterError::Malformed)
            );
        }
        eprintln!(
            "COMPACTSIZE_CORPUS canonical_small=253 truncated_small=252 extended_boundaries=3 trailing_extended=3"
        );
    }
    #[test]
    fn deposit_address_accepts_ascii_hex_encoding() {
        let address = "1122334455667788990011223344556677889900";
        let value = main::Deposit {
            sequence_number: Some(3),
            outpoint: Some(main::OutPoint {
                txid: Some(reverse([7; 32])),
                vout: Some(2),
            }),
            output: Some(main::deposit::Output {
                address: Some(common::Hex {
                    hex: Some(hex::encode(address.as_bytes())),
                }),
                value_sats: Some(9),
            }),
        };
        assert_eq!(deposit_payload(value, 6).unwrap().len(), 74);
    }

    #[test]
    fn typed_disconnect_preserves_raw_response() {
        let response = main::SubscribeEventsResponse {
            event: Some(main::subscribe_events_response::Event {
                event: Some(
                    main::subscribe_events_response::event::Event::DisconnectBlock(
                        main::subscribe_events_response::event::DisconnectBlock {
                            block_hash: Some(reverse([9; 32])),
                        },
                    ),
                ),
            }),
        };
        let expected_raw = response.encode_to_vec();
        assert_eq!(
            convert_stream_event(response, 6).unwrap(),
            ParentStreamEvent::Disconnect {
                hash: [9; 32],
                raw_response: expected_raw
            }
        );
    }
}
