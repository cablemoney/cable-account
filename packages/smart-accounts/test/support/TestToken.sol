// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract TestToken is ERC20 {
    constructor() ERC20("Local Test Token", "LOCAL") {
        _mint(msg.sender, 100 ether);
    }

    function fail() external pure {
        revert("call deliberately reverted");
    }
}
