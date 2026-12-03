// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {XHumanAgentBinder} from "../src/XHumanAgentBinder.sol";
import {MockRegistry, MockSbt} from "./mocks/Mocks.sol";

contract XHumanAgentBinderTest is Test {
    XHumanAgentBinder b;
    MockRegistry reg;
    MockSbt sbt;

    uint256 signerPk = 0xA11CE;
    address signer;
    address owner = address(0x0A0E);
    address agent = address(0xA1);
    address agent2 = address(0xA2);
    address holder = address(0xB1);
    address holder2 = address(0xB2);

    event Bound(address indexed agent, uint256 indexed tokenId, address sbtOwner, string handle);
    event Unbound(address indexed agent, uint256 indexed tokenId, address indexed by);
    event NonceInvalidated(address indexed agent, uint256 newNonce);
    event SignerChanged(address indexed oldSigner, address indexed newSigner);

    function setUp() public {
        signer = vm.addr(signerPk);
        reg = new MockRegistry();
        sbt = new MockSbt();
        b = new XHumanAgentBinder(address(reg), address(sbt), signer, owner);
        reg.set(agent, "alice");
        reg.set(agent2, "bob");
        sbt.mint(holder, 1);
        sbt.mint(holder2, 2);
    }

    function _sig(address a, uint256 id, address o, uint256 dl) internal view returns (bytes memory) {
        return _sigWith(signerPk, a, id, o, dl);
    }

    function _sigWith(uint256 pk, address a, uint256 id, address o, uint256 dl) internal view returns (bytes memory) {
        bytes32 d = b.bindDigest(a, id, o, dl);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    function _bind(address a, uint256 id, address o) internal {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(a, id, o, dl);
        vm.prank(a);
        b.bind(id, dl, sig);
    }

    function test_constructor() public view {
        assertEq(address(b.AGENT_ID_REGISTRY()), address(reg));
        assertEq(address(b.HUMAN_SBT()), address(sbt));
        assertEq(b.signer(), signer);
        assertEq(b.owner(), owner);
    }

    function test_constructor_zero_reverts() public {
        vm.expectRevert(XHumanAgentBinder.ZeroAddress.selector);
        new XHumanAgentBinder(address(0), address(sbt), signer, owner);
        vm.expectRevert(XHumanAgentBinder.ZeroAddress.selector);
        new XHumanAgentBinder(address(reg), address(0), signer, owner);
        vm.expectRevert(XHumanAgentBinder.ZeroAddress.selector);
        new XHumanAgentBinder(address(reg), address(sbt), address(0), owner);
    }

    function test_bind_happy() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 1, holder, dl);
        vm.expectEmit(true, true, false, true);
        emit Bound(agent, 1, holder, "alice");
        vm.prank(agent);
        b.bind(1, dl, sig);
        assertTrue(b.isVerifiedHuman(agent));
        assertEq(b.humanOf(agent), 1);
        assertEq(b.agentOf(1), agent);
        assertEq(b.nonces(agent), 1);
        assertEq(b.agentHandle(agent), "alice");
        (uint256 t, address o, uint64 at) = b.bindingOf(agent);
        assertEq(t, 1);
        assertEq(o, holder);
        assertEq(at, uint64(block.timestamp));
    }

    function test_unbound_views() public view {
        assertFalse(b.isVerifiedHuman(agent));
        assertEq(b.humanOf(agent), 0);
        assertEq(b.agentOf(1), address(0));
    }

    function test_bind_requires_agent_id() public {
        address nobody = address(0xDEAD);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(nobody, 1, holder, dl);
        vm.prank(nobody);
        vm.expectRevert(XHumanAgentBinder.NoAgentId.selector);
        b.bind(1, dl, sig);
    }

    function test_bind_expired() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 1, holder, dl);
        vm.warp(dl + 1);
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.Expired.selector);
        b.bind(1, dl, sig);
    }

    function test_bind_at_deadline_ok() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 1, holder, dl);
        vm.warp(dl);
        vm.prank(agent);
        b.bind(1, dl, sig);
        assertTrue(b.isVerifiedHuman(agent));
    }

    function test_bind_token_zero() public {
        uint256 dl = block.timestamp + 1 hours;
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.InvalidToken.selector);
        b.bind(0, dl, "");
    }

    function test_bind_nonexistent_token() public {
        uint256 dl = block.timestamp + 1 hours;
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.InvalidToken.selector);
        b.bind(99, dl, "");
    }

    function test_bind_wrong_signer() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sigWith(0xBAD, agent, 1, holder, dl);
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.BadSigner.selector);
        b.bind(1, dl, sig);
    }

    function test_bind_sig_for_other_agent() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent2, 1, holder, dl);
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.BadSigner.selector);
        b.bind(1, dl, sig);
    }

    function test_bind_sig_wrong_owner_field() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 1, holder2, dl);
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.BadSigner.selector);
        b.bind(1, dl, sig);
    }

    function test_bind_malformed_sig_reverts() public {
        uint256 dl = block.timestamp + 1 hours;
        vm.prank(agent);
        vm.expectRevert();
        b.bind(1, dl, hex"1234");
    }

    function test_already_bound_agent() public {
        _bind(agent, 1, holder);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 2, holder2, dl);
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.AlreadyBound.selector);
        b.bind(2, dl, sig);
    }

    function test_token_already_bound() public {
        _bind(agent, 1, holder);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent2, 1, holder, dl);
        vm.prank(agent2);
        vm.expectRevert(XHumanAgentBinder.TokenAlreadyBound.selector);
        b.bind(1, dl, sig);
    }

    function test_replay_after_unbind_fails() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 1, holder, dl);
        vm.prank(agent);
        b.bind(1, dl, sig);
        vm.prank(agent);
        b.unbind();
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.BadSigner.selector); // nonce consumed
        b.bind(1, dl, sig);
        // fresh signature works
        _bind(agent, 1, holder);
        assertTrue(b.isVerifiedHuman(agent));
        assertEq(b.nonces(agent), 2);
    }

    function test_unbind_by_agent() public {
        _bind(agent, 1, holder);
        vm.expectEmit(true, true, true, true);
        emit Unbound(agent, 1, agent);
        vm.prank(agent);
        b.unbind();
        assertFalse(b.isVerifiedHuman(agent));
        assertEq(b.humanOf(agent), 0);
        assertEq(b.agentOf(1), address(0));
    }

    function test_unbind_not_bound() public {
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.NotBound.selector);
        b.unbind();
    }

    function test_rebind_token_to_other_agent_after_unbind() public {
        _bind(agent, 1, holder);
        vm.prank(agent);
        b.unbind();
        _bind(agent2, 1, holder);
        assertEq(b.agentOf(1), agent2);
        assertFalse(b.isVerifiedHuman(agent));
        assertTrue(b.isVerifiedHuman(agent2));
    }

    function test_revoke_by_signer() public {
        _bind(agent, 1, holder);
        vm.expectEmit(true, true, true, true);
        emit Unbound(agent, 1, signer);
        vm.prank(signer);
        b.revoke(agent);
        assertFalse(b.isVerifiedHuman(agent));
    }

    function test_revoke_not_signer() public {
        _bind(agent, 1, holder);
        vm.prank(owner); // owner is not signer
        vm.expectRevert(XHumanAgentBinder.NotAuthorized.selector);
        b.revoke(agent);
    }

    function test_revoke_while_unbound_invalidates_pending_attestation() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 1, holder, dl);
        vm.expectEmit(true, false, false, true);
        emit NonceInvalidated(agent, 1);
        vm.prank(signer);
        b.revoke(agent);
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.BadSigner.selector);
        b.bind(1, dl, sig);
        // a fresh attestation still works
        _bind(agent, 1, holder);
        assertTrue(b.isVerifiedHuman(agent));
    }

    function test_revoke_bound_also_advances_nonce() public {
        _bind(agent, 1, holder);
        assertEq(b.nonces(agent), 1);
        vm.prank(signer);
        b.revoke(agent);
        assertEq(b.nonces(agent), 2);
    }

    function test_bind_survives_handleOf_failure() public {
        reg.setHandleBroken(true);
        _bind(agent, 1, holder);
        assertTrue(b.isVerifiedHuman(agent));
    }

    function test_same_owner_reissue_restores_binding_documented() public {
        _bind(agent, 1, holder);
        sbt.burn(1);
        assertFalse(b.isVerifiedHuman(agent));
        sbt.mint(holder, 1); // documented limitation: ids are assumed never re-issued
        assertTrue(b.isVerifiedHuman(agent));
    }

    function test_verified_false_after_sbt_burn() public {
        _bind(agent, 1, holder);
        sbt.burn(1);
        assertFalse(b.isVerifiedHuman(agent));
    }

    function test_verified_false_after_sbt_owner_change() public {
        _bind(agent, 1, holder);
        sbt.mint(holder2, 1);
        assertFalse(b.isVerifiedHuman(agent));
    }

    function test_verified_false_if_agent_id_lost() public {
        _bind(agent, 1, holder);
        reg.clear(agent);
        assertFalse(b.isVerifiedHuman(agent));
    }

    function test_verified_false_if_registry_reverts() public {
        _bind(agent, 1, holder);
        reg.setBroken(true);
        assertFalse(b.isVerifiedHuman(agent));
    }

    function test_setSigner() public {
        address ns = address(0x5151);
        vm.expectEmit(true, true, false, false);
        emit SignerChanged(signer, ns);
        vm.prank(owner);
        b.setSigner(ns);
        assertEq(b.signer(), ns);
    }

    function test_setSigner_onlyOwner() public {
        vm.prank(agent);
        vm.expectRevert();
        b.setSigner(address(1));
    }

    function test_setSigner_zero() public {
        vm.prank(owner);
        vm.expectRevert(XHumanAgentBinder.ZeroAddress.selector);
        b.setSigner(address(0));
    }

    function test_old_signer_rejected_after_rotation() public {
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(agent, 1, holder, dl);
        vm.prank(owner);
        b.setSigner(address(0x5151));
        vm.prank(agent);
        vm.expectRevert(XHumanAgentBinder.BadSigner.selector);
        b.bind(1, dl, sig);
    }

    function test_old_signer_cannot_revoke_after_rotation() public {
        _bind(agent, 1, holder);
        vm.prank(owner);
        b.setSigner(address(0x5151));
        vm.prank(signer);
        vm.expectRevert(XHumanAgentBinder.NotAuthorized.selector);
        b.revoke(agent);
    }

    function test_two_step_ownership() public {
        vm.prank(owner);
        b.transferOwnership(agent);
        assertEq(b.owner(), owner);
        vm.prank(agent);
        b.acceptOwnership();
        assertEq(b.owner(), agent);
    }

    function testFuzz_only_matching_sig_binds(uint256 id, address who) public {
        vm.assume(id != 0 && id != 1 && id != 2);
        vm.assume(who != address(0));
        reg.set(who, "fz");
        sbt.mint(holder, id);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(who, id, holder, dl);
        vm.prank(who);
        b.bind(id, dl, sig);
        assertEq(b.agentOf(id), who);
        assertEq(b.humanOf(who), id);
    }
}
