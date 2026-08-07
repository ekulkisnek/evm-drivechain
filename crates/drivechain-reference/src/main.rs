#![forbid(unsafe_code)]

use std::{env, fs, process::ExitCode};

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    schema: String,
    events: Vec<Event>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Deposit { id: String, amount: u64 },
    WithdrawalRequested { id: String, amount: u64 },
    WithdrawalSucceeded { id: String, fee: u64 },
    WithdrawalRequeued { id: String },
}

fn main() -> ExitCode {
    let Some(path) = env::args().nth(1) else {
        eprintln!("usage: drivechain-reference <scenario.json>");
        return ExitCode::from(2);
    };
    match fs::read_to_string(path)
        .map_err(|error| error.to_string())
        .and_then(|input| {
            serde_json::from_str::<Scenario>(&input).map_err(|error| error.to_string())
        })
        .and_then(run)
    {
        Ok(output) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&output).expect("serializable output")
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("reference model rejected scenario: {error}");
            ExitCode::from(1)
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct Output {
    schema: &'static str,
    deposits: u64,
    successful_withdrawals: u64,
    withdrawal_fees: u64,
    liquid_supply: u64,
    pending_withdrawals: u64,
}

fn run(scenario: Scenario) -> Result<Output, String> {
    if scenario.schema != "evm-drivechain-reference-scenario-v1" {
        return Err("unsupported scenario schema".into());
    }
    use std::collections::{BTreeMap, BTreeSet};
    let mut deposit_ids = BTreeSet::new();
    let mut requests = BTreeMap::<String, (u64, bool)>::new();
    let mut deposits = 0_u64;
    let mut successful = 0_u64;
    let mut fees = 0_u64;
    for event in scenario.events {
        match event {
            Event::Deposit { id, amount } => {
                if amount == 0 || !deposit_ids.insert(id) {
                    return Err("zero or duplicate deposit".into());
                }
                deposits = deposits.checked_add(amount).ok_or("deposit overflow")?;
            }
            Event::WithdrawalRequested { id, amount } => {
                if amount == 0 || requests.insert(id, (amount, false)).is_some() {
                    return Err("zero or duplicate withdrawal request".into());
                }
            }
            Event::WithdrawalSucceeded { id, fee } => {
                let (amount, complete) = requests.get_mut(&id).ok_or("unknown withdrawal")?;
                if *complete || fee > *amount {
                    return Err("duplicate withdrawal or fee exceeds amount".into());
                }
                *complete = true;
                successful = successful
                    .checked_add(*amount - fee)
                    .ok_or("withdrawal overflow")?;
                fees = fees.checked_add(fee).ok_or("fee overflow")?;
            }
            Event::WithdrawalRequeued { id } => {
                let (_, complete) = requests.get(&id).ok_or("unknown withdrawal")?;
                if *complete {
                    return Err("successful withdrawal cannot be requeued".into());
                }
            }
        }
    }
    let pending = requests
        .values()
        .filter(|(_, complete)| !*complete)
        .try_fold(0_u64, |sum, (amount, _)| {
            sum.checked_add(*amount).ok_or("pending overflow")
        })?;
    let liabilities = successful
        .checked_add(fees)
        .and_then(|v| v.checked_add(pending))
        .ok_or("liability overflow")?;
    if liabilities > deposits {
        return Err("withdrawal liabilities exceed deposits".into());
    }
    Ok(Output {
        schema: "evm-drivechain-reference-output-v1",
        deposits,
        successful_withdrawals: successful,
        withdrawal_fees: fees,
        liquid_supply: deposits - liabilities,
        pending_withdrawals: pending,
    })
}
