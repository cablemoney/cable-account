// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {IEntryPoint as OZEntryPoint} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SHRINCS} from "quip/contracts/SHRINCS.sol";
import {TestToken} from "./support/TestToken.sol";
import {CableAccount} from "../src/CableAccount.sol";
import {CableAccountFactory} from "../src/CableAccountFactory.sol";

contract TestVerifier {
    bytes32 public constant PROFILE_TAG = keccak256("shrincs-256s-keccak");

    function verify(bytes calldata key, bytes32 digest, bytes calldata proof) external pure returns (bytes4) {
        (SHRINCS.PublicKey memory bundle, SHRINCS.Signature memory sig) =
            abi.decode(proof, (SHRINCS.PublicKey, SHRINCS.Signature));
        if (sig.counter == type(uint32).max) revert();
        return sig.randomizer == digest && bytes32(bundle.publicKeyCommitment) == bytes32(key)
            ? this.verify.selector
            : bytes4(0xffffffff);
    }
}

contract CableAccountTest is Test {
    EntryPoint internal entryPoint;
    CableAccountFactory internal factory;
    CableAccount internal account;
    TestToken internal token;
    CableAccount.RoleKeys[3] internal initialKeys;
    bytes32[2] internal statefulSeeds;
    bytes32[2] internal statefulRoots;
    bytes32 internal constant SALT = keccak256("Cable factory unit test");
    address internal constant RECIPIENT = address(0xCA81E);

    function setUp() public {
        entryPoint = new EntryPoint();
        factory = new CableAccountFactory(
            OZEntryPoint(address(entryPoint)), address(new TestVerifier()), address(new TestVerifier())
        );
        token = new TestToken();
        for (uint256 i; i < 3; ++i) {
            initialKeys[i].statelessSeed = keccak256(abi.encode("fallback seed", i));
            initialKeys[i].statelessRoot = keccak256(abi.encode("fallback root", i));
            if (i < 2) {
                statefulSeeds[i] = keccak256(abi.encode("stateful seed", i));
                statefulRoots[i] = keccak256(abi.encode("stateful root", i));
                initialKeys[i].statefulKeyId = keccak256(abi.encode(statefulSeeds[i], statefulRoots[i]));
                initialKeys[i].statefulCommitment = keccak256(abi.encode("commitment", i));
            }
        }
        account = CableAccount(payable(factory.predict(SALT, initialKeys)));
        vm.deal(address(account), 10 ether);
        token.transfer(address(account), 6 ether);
    }

    function testFirstSpendAndIdempotentDeploymentWithLateDeposit() public {
        assertEq(address(account).code.length, 0);
        assertEq(address(account).balance, 10 ether);
        assertEq(token.balanceOf(address(account)), 6 ether);
        PackedUserOperation memory first = _spend(6 ether);
        _submit(_sign(first, 1, 1));
        assertEq(token.balanceOf(RECIPIENT), 6 ether);
        assertGt(address(account).code.length, 0);
        assertEq(account.epoch(), 1);
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 1);

        vm.prank(factory.senderCreator());
        assertEq(address(factory.createAccount(SALT, initialKeys)), address(account));
        token.transfer(address(account), 2 ether);
        _submit(_sign(_spend(2 ether), 2, 2));
        assertEq(token.balanceOf(RECIPIENT), 8 ether);
    }

    function testFactoryRejectsFrontRunReinitializationAndAlteredConfiguration() public {
        CableAccount.RoleKeys[3] memory altered = initialKeys;
        altered[1].statelessRoot = altered[0].statelessRoot;
        assertNotEq(factory.predict(SALT, altered), address(account));
        assertNotEq(factory.predict(bytes32(uint256(1)), initialKeys), address(account));
        vm.expectRevert(CableAccountFactory.UnauthorizedFactoryCaller.selector);
        factory.createAccount(SALT, initialKeys);

        CableAccount implementation = factory.implementation();
        vm.expectRevert(CableAccount.InvalidInitialization.selector);
        implementation.initialize(initialKeys);
        vm.prank(factory.senderCreator());
        vm.expectRevert(CableAccount.InvalidConfiguration.selector);
        factory.createAccount(SALT, altered);

        PackedUserOperation memory op = _spend(1 ether);
        op.initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (SALT, altered)));
        _expectFailedOp(_sign(op, 1, 1));
        assertEq(address(account).code.length, 0);

        _submit(_sign(_spend(1 ether), 1, 1));
        vm.expectRevert(CableAccount.InvalidInitialization.selector);
        account.initialize(altered);
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.execute(1, new CableAccount.Call[](0));
        vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, address(this)));
        account.rotate(1, altered);
        assertTrue(account.isValidSignature(bytes32(0), hex"00") == bytes4(0xffffffff));
        (bool installed,) =
            address(account).call(abi.encodeWithSignature("installModule(uint256,address,bytes)", 1, address(this), ""));
        assertFalse(installed);
    }

    function testRejectedSignatureLeavesAccountAndBalanceUntouched() public {
        PackedUserOperation memory op = _spend(1 ether);
        op = _sign(op, 1, 1);
        op.signature[9] = 0x01; // Duplicate Cable role.
        _expectFailedOp(op);
        assertEq(address(account).code.length, 0);
        assertEq(token.balanceOf(address(account)), 6 ether);

        op = _sign(_spend(1 ether), 1, 1);
        op.gasFees = bytes32(uint256(1 gwei + 1));
        _expectFailedOp(op);
        op = _sign(_spend(1 ether), 1, 1);
        op.callData = _spend(2 ether).callData;
        _expectFailedOp(op);
        op = _sign(_spend(1 ether), 1, 1);
        op.nonce = 1;
        _expectFailedOp(op);
    }

    function testMalformedSingleAndRevertingProofsFailClosed() public {
        PackedUserOperation memory op = _spend(1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory proof = _proof(hash, bytes4(op.callData), 0, 1, 0);
        op.signature = abi.encodePacked(uint8(1), uint64(1), proof);
        _expectFailedOp(op);

        op.signature =
            abi.encodePacked(uint8(1), uint64(1), proof, _proof(hash, bytes4(op.callData), 1, 1, type(uint32).max));
        _expectFailedOp(op);

        op = _sign(_spend(1 ether), 1, 1);
        op.signature = bytes.concat(op.signature, hex"00");
        _expectFailedOp(op);

        op = _sign(_spend(1 ether), 1, 1);
        op.signature[9 + 6 + 31] = 0x41; // Dirty stateful public key offset.
        _expectFailedOp(op);
    }

    function testLeafOrderAndExhaustion() public {
        _submit(_sign(_spend(1 ether), 3, 5));
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 3);
        assertEq(account.lastLeaf(initialKeys[1].statefulKeyId), 5);
        _expectFailedOp(_sign(_spend(1 ether), 2, 6));
        _expectFailedOp(_sign(_spend(1 ether), 3, 6));
        _submit(_sign(_spend(1 ether), 16, 16));
        _expectFailedOp(_sign(_spend(1 ether), 17, 17));
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 16);
    }

    function testRevertedExecutionConsumesLeaves() public {
        CableAccount.Call[] memory calls = new CableAccount.Call[](1);
        calls[0] = CableAccount.Call(address(token), 0, abi.encodeCall(token.fail, ()));
        _submit(_sign(_operation(abi.encodeCall(account.execute, (1, calls))), 1, 1));
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 1);
        assertEq(account.lastLeaf(initialKeys[1].statefulKeyId), 1);
        _expectFailedOp(_sign(_spend(1 ether), 1, 1));
        _submit(_sign(_spend(1 ether), 2, 2));
    }

    function testWholeBundleRevertAndSnapshotRollBackOnChainState() public {
        _submit(_sign(_spend(1 ether), 1, 1));
        uint256 snapshot = vm.snapshotState();
        _submit(_sign(_spend(1 ether), 2, 2));
        assertTrue(vm.revertToState(snapshot));
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 1);

        PackedUserOperation[] memory bundle = new PackedUserOperation[](2);
        bundle[0] = _sign(_spend(1 ether), 2, 2);
        bundle[1] = _sign(_spend(1 ether), 3, 3);
        vm.expectPartialRevert(IEntryPoint.FailedOp.selector);
        entryPoint.handleOps(bundle, payable(RECIPIENT));
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 1);
        assertEq(token.balanceOf(RECIPIENT), 1 ether);
    }

    function testEpochRotationInvalidatesOldProofAndDoesNotRecycleLeaves() public {
        _submit(_sign(_spend(1 ether), 1, 1));
        CableAccount.RoleKeys[3] memory rotated = initialKeys;
        rotated[0].statelessSeed = keccak256("rotated stateless seed");
        PackedUserOperation memory op = _operation(abi.encodeCall(account.rotate, (1, rotated)));
        _submit(_sign(op, 2, 2));
        assertEq(account.epoch(), 2);
        assertEq(account.roleKeys(0).statelessSeed, rotated[0].statelessSeed);
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 2);
        _expectFailedOp(_sign(_spend(1 ether), 2, 3));

        op = _sign(_spend(1 ether), 3, 3);
        op.signature[8] = 0x01; // Prior epoch.
        _expectFailedOp(op);
        _submit(_sign(_spend(1 ether), 3, 3));
    }

    function testChainAccountAndEntryPointDomainsRejectReplays() public {
        PackedUserOperation memory signed = _sign(_spend(1 ether), 1, 1);
        uint256 chain = vm.getChainId();
        vm.chainId(chain + 1);
        _expectFailedOp(signed);
        vm.chainId(chain);

        EntryPoint differentEntryPoint = new EntryPoint();
        PackedUserOperation[] memory bundle = new PackedUserOperation[](1);
        bundle[0] = abi.decode(abi.encode(signed), (PackedUserOperation));
        vm.expectPartialRevert(IEntryPoint.FailedOp.selector);
        differentEntryPoint.handleOps(bundle, payable(RECIPIENT));

        bytes32 alternateSalt = keccak256("isolated account");
        address alternate = factory.predict(alternateSalt, initialKeys);
        bundle[0].sender = alternate;
        bundle[0].initCode =
            abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (alternateSalt, initialKeys)));
        vm.deal(alternate, 10 ether);
        _expectFailedOp(bundle[0]);
        assertEq(alternate.code.length, 0);
        _submit(signed);
        assertEq(token.balanceOf(RECIPIENT), 1 ether);
    }

    function testBundleExecutionRechecksEpochAfterRotation() public {
        _submit(_sign(_spend(1 ether), 1, 1));
        CableAccount.RoleKeys[3] memory next = initialKeys;
        next[2].statelessRoot = keccak256("replacement recovery root");
        PackedUserOperation[] memory bundle = new PackedUserOperation[](2);
        bundle[0] = _sign(_operation(abi.encodeCall(account.rotate, (1, next))), 2, 2);
        bundle[1] = _spend(1 ether);
        ++bundle[1].nonce;
        bundle[1] = _sign(bundle[1], 3, 3);
        entryPoint.handleOps(bundle, payable(RECIPIENT));
        assertEq(account.epoch(), 2);
        assertEq(token.balanceOf(RECIPIENT), 1 ether);
        assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), 3);
    }

    function testFuzzOnlyIncreasingDistinctProofPairsSpend(uint8 firstLeaf, uint8 nextLeaf, bool duplicate) public {
        uint32 accepted = uint32(bound(firstLeaf, 1, 16));
        uint32 candidate = uint32(bound(nextLeaf, 1, 17));
        _submit(_sign(_spend(1 ether), accepted, accepted));
        PackedUserOperation memory op = _sign(_spend(1 ether), candidate, candidate);
        if (duplicate) op.signature[9] = 0x01;
        if (duplicate || candidate <= accepted || candidate > 16) {
            _expectFailedOp(op);
            assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), accepted);
            assertEq(account.lastLeaf(initialKeys[1].statefulKeyId), accepted);
            assertEq(token.balanceOf(RECIPIENT), 1 ether);
        } else {
            _submit(op);
            assertEq(account.lastLeaf(initialKeys[0].statefulKeyId), candidate);
            assertEq(account.lastLeaf(initialKeys[1].statefulKeyId), candidate);
            assertEq(token.balanceOf(RECIPIENT), 2 ether);
        }
    }

    function testInsufficientPrefundRollsBackDeployment() public {
        vm.deal(address(account), 0);
        _expectFailedOp(_sign(_spend(1 ether), 1, 1));
        assertEq(address(account).code.length, 0);
    }

    function testFuzzTruncatedProofCannotValidate(uint16 requestedLength) public {
        PackedUserOperation memory op = _sign(_spend(1 ether), 1, 1);
        uint256 length = bound(requestedLength, 0, op.signature.length - 1);
        bytes memory truncated = new bytes(length);
        for (uint256 i; i < length; ++i) {
            truncated[i] = op.signature[i];
        }
        op.signature = truncated;
        _expectFailedOp(op);
    }

    function _spend(uint256 amount) private view returns (PackedUserOperation memory) {
        CableAccount.Call[] memory calls = new CableAccount.Call[](1);
        calls[0] = CableAccount.Call(address(token), 0, abi.encodeCall(token.transfer, (RECIPIENT, amount)));
        uint64 current = _epoch();
        return _operation(abi.encodeCall(account.execute, (current, calls)));
    }

    function _operation(bytes memory callData) private view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = entryPoint.getNonce(address(account), 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(1_500_000) << 128) | 100_000);
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
        op.preVerificationGas = 150_000;
        if (address(account).code.length == 0) {
            op.initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (SALT, initialKeys)));
        }
    }

    function _sign(PackedUserOperation memory op, uint32 deviceLeaf, uint32 cableLeaf)
        private
        view
        returns (PackedUserOperation memory)
    {
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes4 action = bytes4(op.callData);
        op.signature = abi.encodePacked(
            uint8(1), _epoch(), _proof(hash, action, 0, deviceLeaf, 0), _proof(hash, action, 1, cableLeaf, 0)
        );
        return op;
    }

    function _proof(bytes32 hash, bytes4 action, uint8 role, uint32 leaf, uint32 counter)
        private
        view
        returns (bytes memory)
    {
        bytes32 digest = keccak256(
            abi.encode(
                factory.implementation().AUTHORIZATION_TYPEHASH(),
                block.chainid,
                address(entryPoint),
                address(account),
                hash,
                _epoch(),
                action,
                role,
                uint8(0)
            )
        );
        SHRINCS.PublicKey memory bundle = SHRINCS.PublicKey({
            statefulPublicKey: abi.encodePacked(statefulSeeds[role], statefulRoots[role], uint32(16)),
            publicKeyCommitment: abi.encode(initialKeys[role].statefulCommitment),
            pkSeed: abi.encode(initialKeys[role].statelessSeed),
            hypertreeRoot: abi.encode(initialKeys[role].statelessRoot)
        });
        SHRINCS.Signature memory signature = SHRINCS.Signature(digest, counter, new bytes32[](64), new bytes32[](leaf));
        bytes memory envelope = abi.encode(bundle, signature);
        return abi.encodePacked(role, uint8(0), uint32(envelope.length), envelope);
    }

    function _epoch() private view returns (uint64) {
        return address(account).code.length == 0 ? 1 : account.epoch();
    }

    function _submit(PackedUserOperation memory op) private {
        PackedUserOperation[] memory bundle = new PackedUserOperation[](1);
        bundle[0] = op;
        entryPoint.handleOps(bundle, payable(RECIPIENT));
    }

    function _expectFailedOp(PackedUserOperation memory op) private {
        vm.expectPartialRevert(IEntryPoint.FailedOp.selector);
        _submit(op);
    }
}
