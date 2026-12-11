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
    function enroll(bytes32 id,address controller,BusinessNetworkRegistry.Kind kind) internal {
        vm.prank(issuer);
        r.offerEnrollment(id,controller,kind,uint64(block.timestamp+7 days));
        vm.prank(controller);
        r.acceptEnrollment(id);
    }
    function testOptInBothKinds() public {
        vm.prank(issuer);
        r.offerEnrollment(h,human,BusinessNetworkRegistry.Kind.Human,uint64(block.timestamp+7 days));
        assertFalse(r.isActive(h));
        vm.prank(company);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.acceptEnrollment(h);
        vm.prank(human);
        r.acceptEnrollment(h);
        enroll(e,company,BusinessNetworkRegistry.Kind.Enterprise);
        assertTrue(r.isActive(h));
        assertTrue(r.isActive(e));
        vm.prank(human);
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.acceptEnrollment(h);
    }
    function testIssuerAndRevocation() public {
        vm.expectRevert(BusinessNetworkRegistry.Denied.selector);
        r.offerEnrollment(h,human,BusinessNetworkRegistry.Kind.Human,uint64(block.timestamp+7 days));
        enroll(h,human,BusinessNetworkRegistry.Kind.Human);
        vm.prank(human);
        r.revoke(h);
        assertFalse(r.isActive(h));
        vm.prank(issuer);
        vm.expectRevert(BusinessNetworkRegistry.AlreadyRegistered.selector);
        r.offerEnrollment(h,human,BusinessNetworkRegistry.Kind.Human,uint64(block.timestamp+7 days));
    }
    function testIssuerRotationAndExpiry() public {
        enroll(h,human,BusinessNetworkRegistry.Kind.Human);
        r.setIssuer(address(14));
        assertFalse(r.isActive(h));
        issuer=address(14);
        enroll(h,human,BusinessNetworkRegistry.Kind.Human);
        assertTrue(r.isActive(h));
        vm.warp(block.timestamp+8 days);
        assertFalse(r.isActive(h));
    }
}
