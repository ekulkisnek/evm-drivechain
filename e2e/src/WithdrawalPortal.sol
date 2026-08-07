// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.30;

/// Testable public ABI for the consensus-native withdrawal portal. Production
/// settlement is performed by the execution backend's semantic system
/// operation, never by a key or an externally callable privileged function.
contract WithdrawalPortal {
    uint256 public constant WEI_PER_PARENT_ATOMIC_UNIT = 10_000_000_000;
    uint256 public constant MAX_PARENT_MONEY = 2_100_000_000_000_000;

    event WithdrawalRequested(
        address indexed requester,
        bytes destination,
        uint256 parentAtomicAmount,
        uint256 maximumParentFee
    );

    error EmptyDestination();
    error InvalidDestination();
    error InexactAmount();
    error InvalidAmount();
    error InvalidFee();
    error DustPayout();

    function request(bytes calldata destination, uint256 maximumParentFee) external payable {
        if (destination.length == 0) revert EmptyDestination();
        uint256 dust = _dust(destination);
        if (msg.value == 0 || msg.value % WEI_PER_PARENT_ATOMIC_UNIT != 0) revert InexactAmount();
        uint256 amount = msg.value / WEI_PER_PARENT_ATOMIC_UNIT;
        if (amount > MAX_PARENT_MONEY) revert InvalidAmount();
        if (maximumParentFee >= amount) revert InvalidFee();
        if (amount - maximumParentFee < dust) revert DustPayout();
        emit WithdrawalRequested(msg.sender, destination, amount, maximumParentFee);
    }

    function _dust(bytes calldata destination) private pure returns (uint256) {
        if (
            destination.length == 25 && destination[0] == 0x76 && destination[1] == 0xa9
                && destination[2] == 0x14 && destination[23] == 0x88 && destination[24] == 0xac
        ) return 546;
        if (
            destination.length == 23 && destination[0] == 0xa9 && destination[1] == 0x14
                && destination[22] == 0x87
        ) return 540;
        if (destination.length == 22 && destination[0] == 0x00 && destination[1] == 0x14) {
            return 294;
        }
        if (destination.length == 34 && destination[0] == 0x00 && destination[1] == 0x20) {
            return 330;
        }
        if (destination.length == 34 && destination[0] == 0x51 && destination[1] == 0x20) {
            return 330;
        }
        revert InvalidDestination();
    }
}
