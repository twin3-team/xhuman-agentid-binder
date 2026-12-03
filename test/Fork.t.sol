// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {XHumanAgentBinder, IAgentIdRegistry, IHumanSbt} from "../src/XHumanAgentBinder.sol";

/// Fork test against BNB Chain mainnet (read-only state; nothing is broadcast).
/// Run: BSC_RPC_URL=https://bsc-rpc.publicnode.com forge test --match-contract ForkTest
contract ForkTest is Test {
    address constant REGISTRY = 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F;
    address constant SBT = 0xE3ec133e29adDfbBA26a412c38ed5De37195156f;
    address constant AGENT_HOLDER = 0xC66f64406F12f4B8a6e7fB51d441278908AE4485; // holds "joinal44" at fork time
    uint256 constant TOKEN_ID = 1;

    XHumanAgentBinder b;
    uint256 signerPk = 0xA11CE;
    bool forked;

    function setUp() public {
        string memory url = vm.envOr("BSC_RPC_URL", string(""));
        if (bytes(url).length == 0) return;
        vm.createSelectFork(url);
        forked = true;
        b = new XHumanAgentBinder(REGISTRY, SBT, vm.addr(signerPk), address(this));
    }

    modifier onFork() {
        if (!forked) {
            vm.skip(true);
        }
        _;
    }

    function test_fork_chain_and_registry() public onFork {
        assertEq(block.chainid, 56);
        assertGt(IAgentIdRegistry(REGISTRY).balanceOf(AGENT_HOLDER), 0);
        assertEq(IAgentIdRegistry(REGISTRY).handleOf(AGENT_HOLDER), "joinal44");
        assertEq(IAgentIdRegistry(REGISTRY).balanceOf(address(0xdead)), 0);
    }

    function test_fork_sbt_ownerOf() public onFork {
        address o = IHumanSbt(SBT).ownerOf(TOKEN_ID);
        assertTrue(o != address(0));
        vm.expectRevert();
        IHumanSbt(SBT).ownerOf(type(uint256).max);
    }

    function test_fork_bind_real_agent_to_real_sbt() public onFork {
        address sbtOwner = IHumanSbt(SBT).ownerOf(TOKEN_ID);
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, b.bindDigest(AGENT_HOLDER, TOKEN_ID, sbtOwner, dl));
        vm.prank(AGENT_HOLDER);
        b.bind(TOKEN_ID, dl, abi.encodePacked(r, s, v));
        assertTrue(b.isVerifiedHuman(AGENT_HOLDER));
        assertEq(b.humanOf(AGENT_HOLDER), TOKEN_ID);
        assertEq(b.agentHandle(AGENT_HOLDER), "joinal44");
        vm.prank(AGENT_HOLDER);
        b.unbind();
        assertFalse(b.isVerifiedHuman(AGENT_HOLDER));
    }

    function test_fork_non_agent_id_wallet_cannot_bind() public onFork {
        address sbtOwner = IHumanSbt(SBT).ownerOf(TOKEN_ID);
        address nobody = address(0xBEEF);
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, b.bindDigest(nobody, TOKEN_ID, sbtOwner, dl));
        vm.prank(nobody);
        vm.expectRevert(XHumanAgentBinder.NoAgentId.selector);
        b.bind(TOKEN_ID, dl, abi.encodePacked(r, s, v));
    }

    function test_fork_nonexistent_sbt_rejected() public onFork {
        uint256 dl = block.timestamp + 1 hours;
        vm.prank(AGENT_HOLDER);
        vm.expectRevert(XHumanAgentBinder.InvalidToken.selector);
        b.bind(type(uint256).max, dl, "");
    }
}
