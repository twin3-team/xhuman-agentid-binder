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

    event IssuerChanged(address indexed issuer, uint64 epoch);
    event EnrollmentOffered(bytes32 indexed id, address indexed controller, BusinessNetworkRegistry.Kind kind, uint64 validUntil, uint64 epoch);
    event Registered(bytes32 indexed id, address indexed controller, BusinessNetworkRegistry.Kind kind, uint64 validUntil, uint64 epoch);
    event Revoked(bytes32 indexed id);
    event Suspended(bytes32 indexed id);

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

    function testConstructorAndOwnershipControls() public {
        assertEq(r.owner(), address(this));
        assertEq(r.issuer(), issuer);
        assertEq(r.issuerEpoch(), 1);

        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        new BusinessNetworkRegistry(address(this), address(0));

        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.renounceOwnership();

        vm.prank(human);
        vm.expectRevert(abi.encodeWithSignature("OwnableUnauthorizedAccount(address)", human));
        r.renounceOwnership();

        address nextOwner = address(15);
        r.transferOwnership(nextOwner);
        assertEq(r.owner(), address(this));
        vm.prank(nextOwner);
        r.acceptOwnership();
        assertEq(r.owner(), nextOwner);

        vm.expectRevert(abi.encodeWithSignature("OwnableUnauthorizedAccount(address)", address(this)));
        r.setIssuer(address(16));

        vm.prank(nextOwner);
        r.setIssuer(address(16));
        assertEq(r.issuer(), address(16));
        assertEq(r.issuerEpoch(), 2);
    }

    function testSetIssuerValidationAndEvents() public {
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.setIssuer(address(0));

        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.setIssuer(issuer);

        address nextIssuer = address(14);
        vm.expectEmit(true, false, false, true);
        emit IssuerChanged(nextIssuer, 2);
        r.setIssuer(nextIssuer);
        assertEq(r.issuer(), nextIssuer);
        assertEq(r.issuerEpoch(), 2);
    }

    function testOfferValidationAndBoundaries() public {
        uint64 validUntil = uint64(block.timestamp + 7 days);

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.offerEnrollment(bytes32(0), human, BusinessNetworkRegistry.Kind.Human, validUntil);

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.offerEnrollment(h, address(0), BusinessNetworkRegistry.Kind.Human, validUntil);

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.None, validUntil);

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.Human, uint64(block.timestamp));

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.Human, uint64(block.timestamp + 365 days + 1));

        uint64 maxValidUntil = uint64(block.timestamp + 365 days);
        vm.expectEmit(true, true, false, true);
        emit EnrollmentOffered(h, human, BusinessNetworkRegistry.Kind.Human, maxValidUntil, 1);
        offer(h, human, BusinessNetworkRegistry.Kind.Human, maxValidUntil);

        vm.expectEmit(true, true, false, true);
        emit Registered(h, human, BusinessNetworkRegistry.Kind.Human, maxValidUntil, 1);
        vm.prank(human);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, maxValidUntil, 1);
        assertTrue(r.isActive(h));

        // Existing record cannot be re-offered to a different controller or kind.
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.AlreadyRegistered.selector);
        r.offerEnrollment(h, company, BusinessNetworkRegistry.Kind.Human, maxValidUntil);

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.AlreadyRegistered.selector);
        r.offerEnrollment(h, human, BusinessNetworkRegistry.Kind.Enterprise, maxValidUntil);
    }

    function testAcceptValidationAndRenewalPaths() public {
        uint64 epoch = r.issuerEpoch();

        // No pending offer reverts Denied.
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, uint64(block.timestamp + 1 days), epoch);

        // Offer expired at exact timestamp boundary reverts Invalid.
        uint64 shortExpiry = uint64(block.timestamp + 2 days);
        offer(h, human, BusinessNetworkRegistry.Kind.Human, shortExpiry);
        vm.warp(shortExpiry);
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, shortExpiry, epoch);

        // Enroll normally, then test equal-expiry renewal (rejected) and extended renewal (accepted).
        enroll(h, human, BusinessNetworkRegistry.Kind.Human);
        (, , uint64 currentValidUntil, , , ) = r.records(h);

        offer(h, human, BusinessNetworkRegistry.Kind.Human, currentValidUntil);
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.AlreadyRegistered.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, currentValidUntil, epoch);

        uint64 extended = currentValidUntil + 30 days;
        offer(h, human, BusinessNetworkRegistry.Kind.Human, extended);
        vm.prank(human);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, extended, epoch);
        (, , uint64 afterExtend, , , ) = r.records(h);
        assertEq(afterExtend, extended);

        // Exact expiry boundary makes isActive false; expired record can re-enroll.
        vm.warp(extended);
        assertFalse(r.isActive(h));
        enroll(h, human, BusinessNetworkRegistry.Kind.Human);
        assertTrue(r.isActive(h));
    }

    function testRevokeSuspendInvalidStatesAndOfferCleanup() public {
        // Non-existent record reverts Invalid on revoke and suspend.
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.revoke(h);

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.suspend(h);

        enroll(h, human, BusinessNetworkRegistry.Kind.Human);
        (, , uint64 origValidUntil, , , ) = r.records(h);

        // Create a pending renewal offer, then suspend: event emitted and pending offer cleared.
        uint64 renewal = origValidUntil + 10 days;
        offer(h, human, BusinessNetworkRegistry.Kind.Human, renewal);
        vm.expectEmit(true, false, false, false);
        emit Suspended(h);
        vm.prank(issuer);
        r.suspend(h);

        // Double suspend reverts Invalid.
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.suspend(h);

        // Pre-suspension offer was deleted.
        uint64 epoch = r.issuerEpoch();
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, renewal, epoch);

        // Suspended record can reinstate with shorter future terms than original validUntil.
        uint64 shorterFuture = uint64(block.timestamp + 1 days);
        offer(h, human, BusinessNetworkRegistry.Kind.Human, shorterFuture);
        vm.prank(human);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, shorterFuture, epoch);
        assertTrue(r.isActive(h));

        // Create a pending renewal offer, then revoke: event emitted and pending offer cleared.
        uint64 renewalBeforeRevoke = uint64(block.timestamp + 20 days);
        offer(h, human, BusinessNetworkRegistry.Kind.Human, renewalBeforeRevoke);
        vm.expectEmit(true, false, false, false);
        emit Revoked(h);
        vm.prank(human);
        r.revoke(h);

        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.acceptEnrollment(h, BusinessNetworkRegistry.Kind.Human, renewalBeforeRevoke, epoch);

        // Double revoke and suspend after revoke both revert Invalid.
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.revoke(h);

        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.Invalid.selector);
        r.suspend(h);
    }
}
