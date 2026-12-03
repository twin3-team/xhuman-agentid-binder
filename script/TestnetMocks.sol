// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice TESTNET ONLY. The Binance Agent ID registry does not exist on BSC testnet, so the demo
///         deployment uses this permissionless stand-in. NEVER used on mainnet.
contract TestnetAgentIdRegistry {
    mapping(address => string) private _handle;
    mapping(address => uint256) private _bal;

    function claim(string calldata handle) external {
        require(_bal[msg.sender] == 0, "already claimed");
        _handle[msg.sender] = handle;
        _bal[msg.sender] = 1;
    }

    function balanceOf(address a) external view returns (uint256) {
        return _bal[a];
    }

    function handleOf(address a) external view returns (string memory) {
        return _handle[a];
    }
}
