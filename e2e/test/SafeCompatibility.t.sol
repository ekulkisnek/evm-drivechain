// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.30;

import {Safe} from "@safe-global/safe-smart-account/contracts/Safe.sol";
import {Enum} from "@safe-global/safe-smart-account/contracts/libraries/Enum.sol";
import {SafeProxy} from "@safe-global/safe-smart-account/contracts/proxies/SafeProxy.sol";
import {SafeProxyFactory} from "@safe-global/safe-smart-account/contracts/proxies/SafeProxyFactory.sol";

contract SafeCompatibilityTest {
    Safe private account;

    function setUp() public {
        Safe singleton = new Safe();
        SafeProxyFactory factory = new SafeProxyFactory();
        address[] memory owners = new address[](1);
        owners[0] = address(this);
        bytes memory initializer = abi.encodeCall(
            Safe.setup,
            (owners, 1, address(0), bytes(""), address(0), address(0), 0, payable(address(0)))
        );
        SafeProxy proxy = factory.createProxyWithNonce(address(singleton), initializer, 1337);
        account = Safe(payable(address(proxy)));
    }

    function testUpstreamSafeProxySetupAndPrevalidatedExecution() public {
        require(account.getThreshold() == 1, "wrong Safe threshold");
        address[] memory owners = account.getOwners();
        require(owners.length == 1 && owners[0] == address(this), "wrong Safe owner");

        (bool funded,) = address(account).call{value: 1 wei}("");
        require(funded, "Safe funding failed");
        address payable recipient = payable(address(0xBEEF));
        uint256 recipientBefore = recipient.balance;

        // Safe's v=1 signature form authenticates an owner that has already
        // approved the operation in the current call context.
        bytes memory signature = abi.encodePacked(bytes32(uint256(uint160(address(this)))), bytes32(0), bytes1(uint8(1)));
        bool success = account.execTransaction(
            recipient,
            1 wei,
            bytes(""),
            Enum.Operation.Call,
            0,
            0,
            0,
            address(0),
            payable(address(0)),
            signature
        );
        require(success, "Safe execution failed");
        require(recipient.balance == recipientBefore + 1 wei, "Safe value transfer failed");
        require(account.nonce() == 1, "Safe nonce not advanced");
    }
}
