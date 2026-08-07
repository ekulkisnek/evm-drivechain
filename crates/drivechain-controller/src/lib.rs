#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod journal;
pub mod m6;
pub mod monetary;
pub mod portal;
pub mod reconcile;
pub mod store;
pub mod withdrawal_network_policy;
pub mod withdrawal_policy;

pub type Amount = u64;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Deposit {
    pub outpoint: String,
    pub sequence: u64,
    pub recipient: String,
    pub value_sats: Amount,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParentBlock {
    pub hash: String,
    pub previous_hash: String,
    pub height: u32,
    #[serde(default)]
    pub deposits: Vec<Deposit>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Connect { block: ParentBlock },
    Disconnect { hash: String },
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct State {
    chain: Vec<ParentBlock>,
    balances_sats: BTreeMap<String, Amount>,
    applied_outpoints: BTreeSet<String>,
}

impl State {
    pub fn chain(&self) -> &[ParentBlock] {
        &self.chain
    }
    pub fn applied_outpoints(&self) -> &BTreeSet<String> {
        &self.applied_outpoints
    }
    pub fn balances(&self) -> &BTreeMap<String, Amount> {
        &self.balances_sats
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("block does not extend the current parent tip")]
    NonExtendingBlock,
    #[error("disconnect does not match the current parent tip")]
    NonTipDisconnect,
    #[error("invalid 20-byte EVM recipient")]
    InvalidRecipient,
    #[error("zero-valued deposit")]
    ZeroDeposit,
    #[error("duplicate deposit outpoint")]
    DuplicateDeposit,
    #[error("deposit sequence is not contiguous")]
    DepositSequence,
    #[error("amount overflow")]
    Overflow,
}

impl State {
    pub fn tip(&self) -> Option<(&str, u32)> {
        self.chain.last().map(|b| (b.hash.as_str(), b.height))
    }

    pub fn balance(&self, recipient: &str) -> Amount {
        self.balances_sats
            .get(recipient)
            .copied()
            .unwrap_or_default()
    }

    pub fn apply(&mut self, input: Input) -> Result<(), Error> {
        match input {
            Input::Connect { block } => self.connect(block),
            Input::Disconnect { hash } => self.disconnect(&hash),
        }
    }

    fn connect(&mut self, block: ParentBlock) -> Result<(), Error> {
        if let Some(tip) = self.chain.last()
            && (block.previous_hash != tip.hash || block.height != tip.height + 1)
        {
            return Err(Error::NonExtendingBlock);
        }
        let expected_sequence = self
            .chain
            .iter()
            .flat_map(|b| &b.deposits)
            .map(|d| d.sequence)
            .max()
            .map_or(0, |n| n + 1);
        for (offset, deposit) in block.deposits.iter().enumerate() {
            let address = deposit
                .recipient
                .strip_prefix("0x")
                .unwrap_or(&deposit.recipient);
            if address.len() != 40 || hex::decode(address).is_err() {
                return Err(Error::InvalidRecipient);
            }
            if deposit.value_sats == 0 {
                return Err(Error::ZeroDeposit);
            }
            if self.applied_outpoints.contains(&deposit.outpoint) {
                return Err(Error::DuplicateDeposit);
            }
            if deposit.sequence != expected_sequence + offset as u64 {
                return Err(Error::DepositSequence);
            }
        }
        for deposit in &block.deposits {
            let balance = self
                .balances_sats
                .entry(deposit.recipient.clone())
                .or_default();
            *balance = balance
                .checked_add(deposit.value_sats)
                .ok_or(Error::Overflow)?;
            self.applied_outpoints.insert(deposit.outpoint.clone());
        }
        self.chain.push(block);
        Ok(())
    }

    fn disconnect(&mut self, hash: &str) -> Result<(), Error> {
        let Some(block) = self.chain.last() else {
            return Err(Error::NonTipDisconnect);
        };
        if block.hash != hash {
            return Err(Error::NonTipDisconnect);
        }
        for deposit in block.deposits.iter().rev() {
            let balance = self
                .balances_sats
                .get_mut(&deposit.recipient)
                .expect("applied deposit has balance");
            *balance -= deposit.value_sats;
            if *balance == 0 {
                self.balances_sats.remove(&deposit.recipient);
            }
            self.applied_outpoints.remove(&deposit.outpoint);
        }
        self.chain.pop();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(hash: &str, previous_hash: &str, height: u32, sequence: u64) -> ParentBlock {
        ParentBlock {
            hash: hash.into(),
            previous_hash: previous_hash.into(),
            height,
            deposits: vec![Deposit {
                outpoint: format!("tx{sequence}:0"),
                sequence,
                recipient: "f39fd6e51aad88f6f4ce6ab8827279cfffb92266".into(),
                value_sats: 100_000,
            }],
        }
    }

    #[test]
    fn connect_restart_disconnect_reconnect_is_deterministic() {
        let mut state = State::default();
        state
            .apply(Input::Connect {
                block: block("a", "0", 113, 0),
            })
            .unwrap();
        let persisted = serde_json::to_vec(&state).unwrap();
        let mut restarted: State = serde_json::from_slice(&persisted).unwrap();
        assert_eq!(
            restarted.balance("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"),
            100_000
        );
        restarted
            .apply(Input::Disconnect { hash: "a".into() })
            .unwrap();
        assert_eq!(
            restarted.balance("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"),
            0
        );
        restarted
            .apply(Input::Connect {
                block: block("b", "0", 113, 0),
            })
            .unwrap();
        assert_eq!(
            restarted.balance("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"),
            100_000
        );
    }

    #[test]
    fn duplicate_and_non_tip_reorg_are_rejected() {
        let mut state = State::default();
        state
            .apply(Input::Connect {
                block: block("a", "0", 113, 0),
            })
            .unwrap();
        assert_eq!(
            state.apply(Input::Connect {
                block: block("b", "a", 114, 1)
            }),
            Ok(())
        );
        assert_eq!(
            state.apply(Input::Disconnect { hash: "a".into() }),
            Err(Error::NonTipDisconnect)
        );
        let duplicate = ParentBlock {
            hash: "c".into(),
            previous_hash: "b".into(),
            height: 115,
            deposits: vec![block("x", "x", 0, 0).deposits[0].clone()],
        };
        assert_eq!(
            state.apply(Input::Connect { block: duplicate }),
            Err(Error::DuplicateDeposit)
        );
    }
}
