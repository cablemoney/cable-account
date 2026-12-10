// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/draft-ERC4337Utils.sol";
import {IEntryPoint, PackedUserOperation} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Quip256sEnvelope} from "./Quip256sEnvelope.sol";

contract CableAccount is Account {
    struct RoleKeys {
        bytes32 statefulKeyId;
        bytes32 statefulCommitment;
        bytes32 statelessSeed;
        bytes32 statelessRoot;
    }

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct Proof {
        uint8 role;
        uint8 mode;
        uint256 end;
        uint32 leaf;
    }

    uint8 private constant DEVICE = 0;
    uint8 private constant CABLE = 1;
    uint8 private constant RECOVERY = 2;
    uint8 private constant STATEFUL = 0;
    uint8 private constant STATELESS = 1;
    uint32 public constant STATEFUL_LEAF_LIMIT = Quip256sEnvelope.LEAF_LIMIT;
    uint32 public constant STATELESS_USE_LIMIT = 1_048_576;
    bytes32 public constant AUTHORIZATION_TYPEHASH = keccak256(
        "CableAuthorizationV1(uint256 chainId,address entryPoint,address account,bytes32 userOpHash,uint64 epoch,bytes4 action,uint8 role,uint8 mode)"
    );

    IEntryPoint private immutable _entryPoint;
    address private immutable _factory;
    address public immutable statefulVerifier;
    address public immutable statelessVerifier;

    uint64 public epoch;
    RoleKeys[3] private _keys;
    mapping(bytes32 keyId => uint32 leaf) public lastLeaf;
    mapping(bytes32 keyId => bool installed) private _usedStatefulKeys;
    mapping(bytes32 keyId => uint32 uses) public statelessUses;

    event KeysInstalled(uint64 indexed epoch, bytes32 indexed configurationHash);

    error InvalidConfiguration();
    error InvalidInitialization();
    error InvalidExecutionEpoch();
    error InvalidTarget();

    constructor(IEntryPoint entryPoint_, address statefulVerifier_, address statelessVerifier_) {
        _entryPoint = entryPoint_;
        _factory = msg.sender;
        statefulVerifier = statefulVerifier_;
        statelessVerifier = statelessVerifier_;
        // Lock the implementation. A deterministic clone starts with epoch zero.
        epoch = 1;
    }

    function initialize(RoleKeys[3] calldata keys) external {
        if (msg.sender != _factory || epoch != 0) revert InvalidInitialization();
        _install(keys, 1);
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    function roleKeys(uint8 role) external view returns (RoleKeys memory) {
        return _keys[role];
    }

    function execute(uint64 expectedEpoch, Call[] calldata calls) external onlyEntryPoint {
        _requireEpoch(expectedEpoch);
        for (uint256 i; i < calls.length; ++i) {
            Call calldata item = calls[i];
            if (item.target == address(this) || item.target == address(0)) revert InvalidTarget();
            (bool success, bytes memory result) = item.target.call{value: item.value}(item.data);
            if (!success) {
                assembly ("memory-safe") {
                    revert(add(result, 32), mload(result))
                }
            }
        }
    }

    function rotate(uint64 expectedEpoch, RoleKeys[3] calldata keys) external onlyEntryPoint {
        _requireEpoch(expectedEpoch);
        _install(keys, expectedEpoch + 1);
    }

    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    function authorizationDigest(bytes32 userOpHash, uint64 expectedEpoch, bytes4 action, uint8 role, uint8 mode)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                AUTHORIZATION_TYPEHASH,
                block.chainid,
                address(_entryPoint),
                address(this),
                userOpHash,
                expectedEpoch,
                action,
                role,
                mode
            )
        );
    }

    function _validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash) internal override returns (uint256) {
        uint256 failed = ERC4337Utils.SIG_VALIDATION_FAILED;
        if (op.sender != address(this) || op.callData.length < 36 || epoch == 0) return failed;
        bytes4 action = bytes4(op.callData[:4]);
        if (action != this.execute.selector && action != this.rotate.selector) return failed;
        uint64 currentEpoch = epoch;
        if (uint256(bytes32(op.callData[4:36])) != currentEpoch) return failed;

        // The proof frame is version || epoch || exactly two (role, mode, size, bytes) tuples.
        bytes calldata envelope = op.signature;
        if (envelope.length < 9 || envelope[0] != 0x01 || uint64(bytes8(envelope[1:9])) != currentEpoch) return failed;
        Proof memory first = _readProof(envelope, 9);
        if (first.end == 0) return failed;
        Proof memory second = _readProof(envelope, first.end);
        if (second.end != envelope.length || first.role >= second.role) return failed;

        if (second.role == RECOVERY) {
            if (action != this.rotate.selector || second.mode != STATELESS) return failed;
        } else if (first.role != DEVICE || second.role != CABLE || first.mode != STATEFUL || second.mode != STATEFUL) {
            return failed;
        }

        bytes32 digest = authorizationDigest(userOpHash, currentEpoch, action, first.role, first.mode);
        if (!_verify(first, digest, envelope[15:first.end])) return failed;
        digest = authorizationDigest(userOpHash, currentEpoch, action, second.role, second.mode);
        if (!_verify(second, digest, envelope[first.end + 6:second.end])) return failed;

        _consume(first);
        _consume(second);
        return ERC4337Utils.SIG_VALIDATION_SUCCESS;
    }

    function _readProof(bytes calldata envelope, uint256 start) private pure returns (Proof memory proof) {
        if (envelope.length - start < 6) return proof;
        uint8 role = uint8(envelope[start]);
        uint8 mode = uint8(envelope[start + 1]);
        uint256 end = start + 6 + uint32(bytes4(envelope[start + 2:start + 6]));
        if (role > RECOVERY || mode > STATELESS || end > envelope.length || end == start + 6) return proof;
        return Proof(role, mode, end, 0);
    }

    function _verify(Proof memory proof, bytes32 digest, bytes calldata signature) private view returns (bool) {
        RoleKeys storage keys = _keys[proof.role];
        if (proof.mode == STATEFUL) {
            if (keys.statefulCommitment == bytes32(0)) return false;
            proof.leaf = Quip256sEnvelope.statefulLeaf(signature, keys.statefulKeyId);
            if (proof.leaf <= lastLeaf[keys.statefulKeyId]) return false;
            return SignatureChecker.isValidSignatureNow(
                abi.encodePacked(statefulVerifier, keys.statefulCommitment), digest, signature
            );
        }
        if (statelessUses[_statelessKeyId(keys)] >= STATELESS_USE_LIMIT || !Quip256sEnvelope.stateless(signature)) {
            return false;
        }
        return SignatureChecker.isValidSignatureNow(
            abi.encodePacked(statelessVerifier, keys.statelessSeed, keys.statelessRoot), digest, signature
        );
    }

    function _consume(Proof memory proof) private {
        RoleKeys storage keys = _keys[proof.role];
        if (proof.mode == STATEFUL) {
            lastLeaf[keys.statefulKeyId] = proof.leaf;
        } else {
            ++statelessUses[_statelessKeyId(keys)];
        }
    }

    function _install(RoleKeys[3] calldata keys, uint64 nextEpoch) private {
        bool changed;
        for (uint256 i; i < keys.length; ++i) {
            RoleKeys calldata candidate = keys[i];
            if (candidate.statelessSeed == 0 || candidate.statelessRoot == 0) revert InvalidConfiguration();
            if (i == RECOVERY) {
                if (candidate.statefulKeyId != 0 || candidate.statefulCommitment != 0) revert InvalidConfiguration();
            } else {
                if (candidate.statefulKeyId == 0 || candidate.statefulCommitment == 0) revert InvalidConfiguration();
                RoleKeys storage current = _keys[i];
                if (candidate.statefulKeyId != current.statefulKeyId) {
                    if (_usedStatefulKeys[candidate.statefulKeyId]) revert InvalidConfiguration();
                    _usedStatefulKeys[candidate.statefulKeyId] = true;
                } else if (candidate.statefulCommitment != current.statefulCommitment) {
                    revert InvalidConfiguration();
                }
            }
            for (uint256 j; j < i; ++j) {
                if (
                    candidate.statelessSeed == keys[j].statelessSeed || candidate.statelessRoot == keys[j].statelessRoot
                        || (candidate.statefulCommitment != 0
                            && candidate.statefulCommitment == keys[j].statefulCommitment)
                ) revert InvalidConfiguration();
            }
            if (keccak256(abi.encode(_keys[i])) != keccak256(abi.encode(candidate))) changed = true;
            _keys[i] = candidate;
        }
        if (!changed) revert InvalidConfiguration();
        epoch = nextEpoch;
        emit KeysInstalled(nextEpoch, keccak256(abi.encode(keys)));
    }

    function _statelessKeyId(RoleKeys storage keys) private view returns (bytes32) {
        return keccak256(abi.encode(keys.statelessSeed, keys.statelessRoot));
    }

    function _requireEpoch(uint64 expectedEpoch) private view {
        if (expectedEpoch != epoch || expectedEpoch == 0) revert InvalidExecutionEpoch();
    }

    // Every signature goes through UserOperation validation and its state writes.
    function _rawSignatureValidation(bytes32, bytes calldata) internal pure override returns (bool) {
        return false;
    }
}
