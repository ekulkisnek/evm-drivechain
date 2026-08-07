// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.30;

import {WithdrawalPortal} from "../src/WithdrawalPortal.sol";

contract WithdrawalPortalTest {
    uint256 private constant UNIT = 10_000_000_000;

    WithdrawalPortal private portal;

    function setUp() public {
        portal = new WithdrawalPortal();
    }

    function testExactDustBoundaryIsLocked() public {
        portal.request{value: 294 * UNIT}(_p2wpkh(), 0);
        require(address(portal).balance == 294 * UNIT, "wrong escrow");
    }

    function testRejectsRounding() public {
        uint256 beforeBalance = address(portal).balance;
        (bool ok,) = address(portal).call{value: 294 * UNIT + 1}(
            abi.encodeCall(WithdrawalPortal.request, (_p2wpkh(), 0))
        );
        require(!ok, "accepted inexact amount");
        require(address(portal).balance == beforeBalance, "partial escrow");
    }

    function testRejectsEmptyDestination() public {
        (bool ok,) = address(portal).call{value: 294 * UNIT}(
            abi.encodeCall(WithdrawalPortal.request, (bytes(""), 0))
        );
        require(!ok, "accepted empty destination");
    }

    function testRejectsFeeEqualToAmount() public {
        (bool ok,) = address(portal).call{value: 294 * UNIT}(
            abi.encodeCall(WithdrawalPortal.request, (_p2wpkh(), 294))
        );
        require(!ok, "accepted excessive fee");
    }

    function testAcceptsEveryFrozenTemplateAtItsDustFloor() public {
        portal.request{value: 546 * UNIT}(hex"76a914111111111111111111111111111111111111111188ac", 0);
        portal.request{value: 540 * UNIT}(hex"a914222222222222222222222222222222222222222287", 0);
        portal.request{value: 294 * UNIT}(_p2wpkh(), 0);
        portal.request{value: 330 * UNIT}(
            hex"00204444444444444444444444444444444444444444444444444444444444444444", 0
        );
        portal.request{value: 330 * UNIT}(
            hex"51205555555555555555555555555555555555555555555555555555555555555555", 0
        );
        require(address(portal).balance == (546 + 540 + 294 + 330 + 330) * UNIT, "wrong total");
    }

    function testRejectsUnknownAndNonminimalDestinationsAtomically() public {
        uint256 beforeBalance = address(portal).balance;
        (bool opTrueOk,) = address(portal).call{value: 546 * UNIT}(
            abi.encodeCall(WithdrawalPortal.request, (hex"51", 0))
        );
        (bool nonminimalOk,) = address(portal).call{value: 546 * UNIT}(
            abi.encodeCall(WithdrawalPortal.request, (hex"76a94c14", 0))
        );
        require(!opTrueOk && !nonminimalOk, "accepted invalid destination");
        require(address(portal).balance == beforeBalance, "partial escrow");
    }

    function testWorstCaseFeeMustPreserveDust() public {
        (bool belowDustOk,) = address(portal).call{value: 294 * UNIT}(
            abi.encodeCall(WithdrawalPortal.request, (_p2wpkh(), 1))
        );
        require(!belowDustOk, "accepted worst-case dust payout");

        portal.request{value: 295 * UNIT}(_p2wpkh(), 1);
        require(address(portal).balance == 295 * UNIT, "rejected exact worst-case boundary");
    }

    function _p2wpkh() private pure returns (bytes memory) {
        return hex"00142222222222222222222222222222222222222222";
    }
}
