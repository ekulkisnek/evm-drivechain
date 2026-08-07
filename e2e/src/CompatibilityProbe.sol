// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.30;

contract CompatibilityProbe {
    uint256 public value;
    event ValueChanged(address indexed sender, uint256 oldValue, uint256 newValue);

    function set(uint256 newValue) external {
        uint256 oldValue = value;
        value = newValue;
        emit ValueChanged(msg.sender, oldValue, newValue);
    }
}
