// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
import {Test} from "forge-std/Test.sol";
import {BusinessNetworkRegistry} from "../src/BusinessNetworkRegistry.sol";

contract BusinessNetworkRegistryTest is Test {
    BusinessNetworkRegistry r;
    address issuer = address(11);
    address human = address(12);
    address company = address(13);
    bytes32 h = bytes32(uint256(100));
    bytes32 e = bytes32(uint256(101));

    function setUp() public {
        r = new BusinessNetworkRegistry(address(this), issuer);
    }
    function offer(bytes32 id, address controller, BusinessNetworkRegistry.Kind kind, uint64 validUntil) internal {
        vm.prank(issuer);
        r.offerEnrollment(id, controller, kind, validUntil);
    }
    function enroll(bytes32 id, address controller, BusinessNetworkRegistry.Kind kind) internal {
        uint64 validUntil = uint64(block.timestamp + 7 days);
        offer(id, controller, kind, validUntil);
        uint64 epoch = r.issuerEpoch();
        vm.prank(controller);
        r.acceptEnrollment(id, kind, validUntil, epoch);
    }
    function testOptInBothKinds() public {
        uint64 validUntil = uint64(block.timestamp + 7 days);
        uint64 epoch = r.issuerEpoch();
        offer(h, human, BusinessNetworkRegistry.Kind.Human, validUntil);
        assertFalse(r.isActive(h));
        vm.prank(company);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, validUntil, epoch);
        vm.prank(human);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, validUntil, epoch);
        enroll(e, company, BusinessNetworkRegistry.Kind.Enterprise);
        assertTrue(r.isActive(h));
        assertTrue(r.isActive(e));
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, validUntil, epoch);
    }
    function testAcceptBindsInspectedTerms() public {
        uint64 inspected = uint64(block.timestamp + 7 days);
        uint64 epoch = r.issuerEpoch();
        offer(h, human, BusinessNetworkRegistry.Kind.Human, inspected);
        // Issuer replaces the offer after the controller inspected it (TOCTOU):
        // acceptance of the inspected terms must revert, not bind the new terms.
        uint64 replaced = uint64(block.timestamp + 1 days);
        offer(h, human, BusinessNetworkRegistry.Kind.Enterprise, replaced);
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, inspected, epoch);
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Enterprise, inspected, epoch);
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Enterprise, replaced, epoch + 1);
        assertFalse(r.isActive(h));
        vm.prank(human);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Enterprise, replaced, epoch);
        assertTrue(r.isActive(h));
    }
    function testIssuerSuspendNotFinalControllerRevokeFinal() public {
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.Human, uint64(block.timestamp + 7 days));
        enroll(h, human, BusinessNetworkRegistry.Kind.Human);
        // Issuer cannot final-revoke; only suspend.
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.revoke(h);
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.suspend(h);
        vm.prank(issuer);
        r.suspend(h);
        assertFalse(r.isActive(h));
        // Reinstatement requires a fresh offer plus controller acceptance.
        enroll(h, human, BusinessNetworkRegistry.Kind.Human);
        assertTrue(r.isActive(h));
        // Controller revocation is final: no re-offer afterwards.
        vm.prank(human);
        r.revoke(h);
        assertFalse(r.isActive(h));
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.AlreadyRegistered.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.Human, uint64(block.timestamp + 7 days));
    }
    function testIssuerRotationKeepsRecordsInvalidatesOffers() public {
        enroll(h, human, BusinessNetworkRegistry.Kind.Human);
        uint64 validUntil = uint64(block.timestamp + 7 days);
        offer(e, company, BusinessNetworkRegistry.Kind.Enterprise, validUntil);
        uint64 oldEpoch = r.issuerEpoch();
        r.setIssuer(address(14));
        // Accepted record survives rotation; outstanding offer does not.
        assertTrue(r.isActive(h));
        vm.prank(company);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.acceptEnrollment(e, BusinessNetworkRegistry.Kind.Enterprise, validUntil, oldEpoch);
        // Old issuer loses suspension power; new issuer can suspend individually.
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.suspend(h);
        issuer = address(14);
        enroll(e, company, BusinessNetworkRegistry.Kind.Enterprise);
        assertTrue(r.isActive(e));
        vm.prank(issuer);
        r.suspend(h);
        assertFalse(r.isActive(h));
        vm.warp(block.timestamp + 8 days);
        assertFalse(r.isActive(e));
    }
    function testRenewalCannotShortenAcrossRotation() public {
        enroll(h, human, BusinessNetworkRegistry.Kind.Human);
        r.setIssuer(address(14));
        issuer = address(14);
        uint64 extended = uint64(block.timestamp + 30 days);
        uint64 epoch = r.issuerEpoch();
        offer(h, human, BusinessNetworkRegistry.Kind.Human, extended);
        uint64 shorter = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.AlreadyRegistered.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.Human, shorter);
        uint64 same = uint64(block.timestamp + 7 days);
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.AlreadyRegistered.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.Human, same);
        // Existing valid extension offer remains intact and acceptable.
        vm.prank(human);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, extended, epoch);
        assertTrue(r.isActive(h));
    }
}
