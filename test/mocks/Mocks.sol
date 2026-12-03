// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

contract MockRegistry {
    mapping(address => string) public handles;
    mapping(address => uint256) public bal;
    bool public broken;
    bool public handleBroken;

    function set(address a, string calldata h) external {
        handles[a] = h;
        bal[a] = 1;
    }

    function clear(address a) external {
        delete handles[a];
        bal[a] = 0;
    }

    function setHandleBroken(bool b) external {
        handleBroken = b;
    }

    function setBroken(bool b) external {
        broken = b;
    }

    function balanceOf(address a) external view returns (uint256) {
        require(!broken, "broken");
        return bal[a];
    }

    function handleOf(address a) external view returns (string memory) {
        require(!handleBroken, "handle broken");
        return handles[a];
    }
}

contract MockSbt {
    mapping(uint256 => address) public owners;

    function mint(address to, uint256 id) external {
        owners[id] = to;
    }

    function burn(uint256 id) external {
        delete owners[id];
    }

    function ownerOf(uint256 id) external view returns (address) {
        address o = owners[id];
        require(o != address(0), "nonexistent");
        return o;
    }
}
