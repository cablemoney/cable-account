// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";
import {CableAccount} from "./CableAccount.sol";

interface IVerifierProfile {
    function PROFILE_TAG() external view returns (bytes32);
}

interface ISenderCreatorSource {
    function senderCreator() external view returns (address);
}

contract CableAccountFactory {
    uint32 public constant ACCOUNT_VERSION = 1;
    bytes32 public constant PROFILE = keccak256("shrincs-256s-keccak");

    CableAccount public immutable implementation;
    address public immutable senderCreator;

    error InvalidVerifiers();
    error InvalidEntryPoint();
    error UnauthorizedFactoryCaller();

    constructor(IEntryPoint entryPoint, address statefulVerifier, address statelessVerifier) {
        if (
            statefulVerifier == statelessVerifier || IVerifierProfile(statefulVerifier).PROFILE_TAG() != PROFILE
                || IVerifierProfile(statelessVerifier).PROFILE_TAG() != PROFILE
        ) revert InvalidVerifiers();
        senderCreator = ISenderCreatorSource(address(entryPoint)).senderCreator();
        if (senderCreator.code.length == 0) revert InvalidEntryPoint();
        implementation = new CableAccount(entryPoint, statefulVerifier, statelessVerifier);
    }

    function predict(bytes32 salt, CableAccount.RoleKeys[3] calldata keys) public view returns (address) {
        return Clones.predictDeterministicAddress(address(implementation), _deploymentSalt(salt, keys));
    }

    function createAccount(bytes32 salt, CableAccount.RoleKeys[3] calldata keys) external returns (CableAccount) {
        if (msg.sender != senderCreator) revert UnauthorizedFactoryCaller();
        address account = predict(salt, keys);
        if (account.code.length == 0) {
            account = Clones.cloneDeterministic(address(implementation), _deploymentSalt(salt, keys));
            CableAccount(payable(account)).initialize(keys);
        }
        return CableAccount(payable(account));
    }

    function _deploymentSalt(bytes32 salt, CableAccount.RoleKeys[3] calldata keys) private pure returns (bytes32) {
        return keccak256(abi.encode(ACCOUNT_VERSION, salt, keys));
    }
}
