// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {XHumanAgentBinder} from "../src/XHumanAgentBinder.sol";
import {TestnetAgentIdRegistry} from "./TestnetMocks.sol";

/// Mainnet (chain 56): registry + SBT are the real contracts; SIGNER / OWNER come from env.
///   SIGNER=0x.. OWNER=0x.. forge script script/Deploy.s.sol --rpc-url bsc --account <keystore> --broadcast
/// Testnet (chain 97): deploys a stand-in Agent ID registry and binds to the testnet Twin3 SBT.
contract Deploy is Script {
    address constant MAINNET_REGISTRY = 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F;
    address constant MAINNET_SBT = 0xE3ec133e29adDfbBA26a412c38ed5De37195156f;
    address constant TESTNET_SBT = 0x040Cab236D8c7E40F7162128C8B4Df8D77A0a72E;

    function run() external {
        address signer = vm.envAddress("SIGNER");
        address owner = vm.envAddress("OWNER");
        address registry;
        address sbt;
        vm.startBroadcast();
        if (block.chainid == 56) {
            registry = MAINNET_REGISTRY;
            sbt = MAINNET_SBT;
        } else if (block.chainid == 97) {
            registry = address(new TestnetAgentIdRegistry());
            sbt = TESTNET_SBT;
        } else {
            revert("unsupported chain");
        }
        XHumanAgentBinder b = new XHumanAgentBinder(registry, sbt, signer, owner);
        vm.stopBroadcast();
        console2.log("chainid", block.chainid);
        console2.log("registry", registry);
        console2.log("sbt", sbt);
        console2.log("binder", address(b));
    }
}
