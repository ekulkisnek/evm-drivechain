#![no_main]

use drivechain_controller::withdrawal_network_policy::{
    MAX_UNBLINDED_M6_WEIGHT_WU, canonical_requests, construct_network_bundle,
    validate_exact_network_bundle,
};
use drivechain_controller::withdrawal_policy::{parse_destination, validate_request};
use drivechain_types::WithdrawalRequest;
use libfuzzer_sys::fuzz_target;

fn read_u64(input: &[u8], offset: usize) -> u64 {
    let mut bytes = [0_u8; 8];
    for (index, output) in bytes.iter_mut().enumerate() {
        *output = input.get(offset + index).copied().unwrap_or(0);
    }
    u64::from_le_bytes(bytes)
}

fn request(input: &[u8], rank: usize) -> WithdrawalRequest {
    let selector = input.get(rank).copied().unwrap_or(0) % 7;
    let payload = [input.get(16 + rank).copied().unwrap_or(rank as u8); 32];
    let parent_destination = match selector {
        0 => [
            vec![0x76, 0xa9, 0x14],
            payload[..20].to_vec(),
            vec![0x88, 0xac],
        ]
        .concat(),
        1 => [vec![0xa9, 0x14], payload[..20].to_vec(), vec![0x87]].concat(),
        2 => [vec![0x00, 0x14], payload[..20].to_vec()].concat(),
        3 => [vec![0x00, 0x20], payload.to_vec()].concat(),
        4 => [vec![0x51, 0x20], payload.to_vec()].concat(),
        _ => input.iter().skip(24 + rank).take(40).copied().collect(),
    };
    let amount = read_u64(input, 32 + rank * 8);
    let max_parent_fee = read_u64(input, 64 + rank * 8);
    WithdrawalRequest {
        evm_block_number: read_u64(input, 96).wrapping_add(rank as u64),
        transaction_index: rank as u32,
        evm_tx_hash: payload,
        evm_log_index: rank as u32,
        requester: [payload[0]; 20],
        parent_destination,
        parent_atomic_amount: amount,
        max_parent_fee,
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_destination(data);
    let count = usize::from(data.first().copied().unwrap_or(0) % 4) + 1;
    let requests: Vec<_> = (0..count).map(|rank| request(data, rank)).collect();
    for request in &requests {
        let _ = validate_request(request);
    }

    let Ok(requests) = canonical_requests(requests) else {
        return;
    };
    let Ok(selected) = construct_network_bundle(read_u64(data, 128), requests) else {
        return;
    };
    assert!(selected.weight_wu <= MAX_UNBLINDED_M6_WEIGHT_WU);
    let reconstructed = validate_exact_network_bundle(&selected.bundle).unwrap();
    assert_eq!(reconstructed.bundle, selected.bundle);

    let gross: u128 = selected
        .bundle
        .requests
        .iter()
        .map(|request| u128::from(request.parent_atomic_amount))
        .sum();
    let constructed =
        drivechain_controller::withdrawal_policy::validate_bundle(&selected.bundle).unwrap();
    let payouts: u128 = constructed
        .payouts
        .iter()
        .map(|value| u128::from(*value))
        .sum();
    assert_eq!(gross, payouts + u128::from(selected.bundle.parent_fee));

    let mut corrupted = selected.bundle.clone();
    corrupted.raw_parent_transaction[0] ^= 1;
    assert!(validate_exact_network_bundle(&corrupted).is_err());
});
