// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {SignerECDSA} from "@openzeppelin/contracts/utils/cryptography/signers/SignerECDSA.sol";
import {IEntryPoint as OZEntryPoint} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {EntryPointSimulations} from "account-abstraction/core/EntryPointSimulations.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IEntryPointSimulations} from "account-abstraction/interfaces/IEntryPointSimulations.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SHRINCS256sKeccak} from "quip/contracts/SHRINCS256sKeccak.sol";
import {SPHINCSPlusC256sKeccak} from "quip/contracts/SPHINCSPlusC256sKeccak.sol";
import {CableAccount} from "../src/CableAccount.sol";
import {CableAccountFactory} from "../src/CableAccountFactory.sol";
import {TestToken} from "../test/support/TestToken.sol";

contract ECDSABaseline is Account, SignerECDSA {
    OZEntryPoint private immutable _entryPoint;

    constructor(OZEntryPoint entryPoint_, address signingAddress) SignerECDSA(signingAddress) {
        _entryPoint = entryPoint_;
    }

    function entryPoint() public view override returns (OZEntryPoint) {
        return _entryPoint;
    }

    function transfer(TestToken token, address to, uint256 amount) external onlyEntryPoint {
        require(token.transfer(to, amount));
    }
}

contract LocalResearchTest is Test {
    EntryPoint private entryPoint;
    CableAccountFactory private factory;
    CableAccount private account;
    TestToken private token;
    bytes private simulationCode;
    bytes32 private salt;
    CableAccount.RoleKeys[3] private keys;
    uint64[3] private keyEpochs = [uint64(1), uint64(1), uint64(1)];
    address private constant RECIPIENT = address(0xCA81E);
    bytes32 private constant USER_OP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");

    event Report(
        string path,
        uint256 validationGas,
        uint256 entryPointChargedGas,
        uint256 signatureBytes,
        uint256 operationBytes,
        uint256 signingMs
    );

    function testLocalResearch() public {
        _setupLocal();

        // Counterfactual token and ETH deposits arrive before the first UserOperation.
        assertEq(address(account).code.length, 0);
        vm.deal(address(account), 10 ether);
        token.transfer(address(account), 6 ether);
        assertEq(token.balanceOf(address(account)), 6 ether);
        uint256 snapshot = vm.snapshotState();
        vm.prank(factory.senderCreator());
        uint256 beforeDeployment = gasleft();
        factory.createAccount(salt, keys);
        emit log_named_uint("Standalone factory deployment call gas", beforeDeployment - gasleft());
        assertTrue(vm.revertToStateAndDelete(snapshot));

        PackedUserOperation memory first = _spend(6 ether);
        uint256 firstSize;
        uint256 firstMs;
        (first, firstSize, firstMs) = _sign(first, 0, 0, 1, 0);
        PackedUserOperation memory rejected = abi.decode(abi.encode(first), (PackedUserOperation));
        rejected.signature[9] = 0x01;
        vm.expectPartialRevert(IEntryPoint.FailedOp.selector);
        _submit(rejected);
        assertEq(address(account).code.length, 0);
        assertEq(token.balanceOf(address(account)), 6 ether);

        _measureAndSubmit("counterfactual ERC-20 transfer", first, firstSize, firstMs);
        assertGt(address(account).code.length, 0);
        assertEq(token.balanceOf(RECIPIENT), 6 ether);
        assertEq(account.lastLeaf(keys[0].statefulKeyId), 1);

        token.transfer(address(account), 2 ether);
        PackedUserOperation memory late = _spend(2 ether);
        uint256 lateSize;
        uint256 lateMs;
        (late, lateSize, lateMs) = _sign(late, 0, 0, 1, 0);
        (PackedUserOperation memory repeated,,) = _sign(_spend(2 ether), 0, 0, 1, 0);
        assertEq(late.signature, repeated.signature);
        _measureAndSubmit("late ERC-20 transfer", late, lateSize, lateMs);
        assertEq(token.balanceOf(RECIPIENT), 8 ether);

        _rotate("lost device, Cable stateful", 0, 1, 0);
        _rotate("Cable unavailable, device stateful", 1, 0, 0);
        _rotate("Cable unavailable and device journal lost", 0, 0, 1);
        _rotate("device unavailable and Cable journal lost", 1, 1, 1);

        token.transfer(address(account), 1 ether);
        PackedUserOperation memory afterRecovery = _spend(1 ether);
        uint256 afterSize;
        uint256 afterMs;
        (afterRecovery, afterSize, afterMs) = _sign(afterRecovery, 0, 0, 1, 0);
        _measureAndSubmit("ERC-20 transfer after recovery", afterRecovery, afterSize, afterMs);
        assertEq(token.balanceOf(RECIPIENT), 9 ether);
        _normalRotation();
        _ecdsaBaseline();
    }

    function _setupLocal() private {
        entryPoint = new EntryPoint();
        simulationCode = address(new EntryPointSimulations()).code;
        address stateful = address(new SHRINCS256sKeccak());
        address stateless = address(new SPHINCSPlusC256sKeccak());
        factory = new CableAccountFactory(OZEntryPoint(address(entryPoint)), stateful, stateless);
        token = new TestToken();
        bytes memory request = abi.encode(
            block.chainid, address(entryPoint), address(factory), address(factory.implementation()), stateful, stateless
        );
        address predicted;
        uint256 keygenMs;
        (salt, keys, predicted, keygenMs) =
            abi.decode(_bridge("setup", request), (bytes32, CableAccount.RoleKeys[3], address, uint256));
        assertEq(factory.predict(salt, keys), predicted);
        account = CableAccount(payable(predicted));
        emit log_named_address("Counterfactual address", predicted);
        emit log_named_uint("Genesis key generation wall time (ms)", keygenMs);
    }

    function _rotate(string memory label, uint8 replaced, uint8 surviving, uint8 mode) private {
        uint64 current = account.epoch();
        uint64 generation = current + 1;
        CableAccount.RoleKeys memory replacement =
            abi.decode(_bridge("key", abi.encode(replaced, generation)), (CableAccount.RoleKeys));
        CableAccount.RoleKeys[3] memory next = keys;
        next[replaced] = replacement;
        PackedUserOperation memory op = _operation(
            address(account),
            abi.encodeCall(account.rotate, (current, next)),
            mode == 0 ? 2_500_000 : 4_800_000,
            mode == 0 ? 1_650_000 : 3_200_000
        );
        uint256 bytesUsed;
        uint256 wallMs;
        (op, bytesUsed, wallMs) = _sign(op, surviving, mode, 2, 1);
        _measureAndSubmit(label, op, bytesUsed, wallMs);
        assertEq(account.epoch(), generation);
        assertEq(account.roleKeys(replaced).statefulCommitment, replacement.statefulCommitment);
        assertEq(account.lastLeaf(replacement.statefulKeyId), 0);
        keys = next;
        keyEpochs[replaced] = generation;
    }

    function _normalRotation() private {
        uint64 current = account.epoch();
        CableAccount.RoleKeys[3] memory next = keys;
        next[2] = abi.decode(_bridge("key", abi.encode(uint8(2), current + 1)), (CableAccount.RoleKeys));
        PackedUserOperation memory op =
            _operation(address(account), abi.encodeCall(account.rotate, (current, next)), 499_999, 180_000);
        uint256 bytesUsed;
        uint256 wallMs;
        (op, bytesUsed, wallMs) = _sign(op, 0, 0, 1, 0);
        _measureAndSubmit("device and Cable stateful rotation", op, bytesUsed, wallMs);
        assertEq(account.epoch(), current + 1);
        assertEq(account.roleKeys(2).statelessRoot, next[2].statelessRoot);
    }

    function _spend(uint256 amount) private view returns (PackedUserOperation memory op) {
        CableAccount.Call[] memory calls = new CableAccount.Call[](1);
        calls[0] = CableAccount.Call(address(token), 0, abi.encodeCall(token.transfer, (RECIPIENT, amount)));
        bool deployed = address(account).code.length != 0;
        uint64 epoch = deployed ? account.epoch() : 1;
        op = _operation(
            address(account), abi.encodeCall(account.execute, (epoch, calls)), deployed ? 499_999 : 1_200_000, 180_000
        );
        if (!deployed) {
            op.initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (salt, keys)));
        }
    }

    function _operation(address sender, bytes memory callData, uint256 verificationGas, uint256 preVerificationGas)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((verificationGas << 128) | 150_000);
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
        op.preVerificationGas = preVerificationGas;
    }

    function _sign(PackedUserOperation memory op, uint8 first, uint8 firstMode, uint8 second, uint8 secondMode)
        private
        returns (PackedUserOperation memory, uint256, uint256)
    {
        uint64 epoch = address(account).code.length == 0 ? 1 : account.epoch();
        bytes memory request = abi.encode(
            op, epoch, keys, [first, second], [firstMode, secondMode], [keyEpochs[first], keyEpochs[second]], RECIPIENT
        );
        (bytes memory signature, bytes32 sdkHash, uint256 bytesUsed, uint256 wallMs, bytes32 directCallHash) =
            abi.decode(_bridge("sign", request), (bytes, bytes32, uint256, uint256, bytes32));
        assertEq(sdkHash, entryPoint.getUserOpHash(op));
        op.signature = signature;
        assertEq(sdkHash, entryPoint.getUserOpHash(op));
        assertEq(directCallHash, keccak256(_handleOpsData(op)));
        return (op, bytesUsed, wallMs);
    }

    function _measureAndSubmit(string memory label, PackedUserOperation memory op, uint256 packedBytes, uint256 wallMs)
        private
    {
        uint256 snapshot = vm.snapshotState();
        vm.etch(address(entryPoint), simulationCode);
        IEntryPointSimulations.ValidationResult memory result =
            IEntryPointSimulations(address(entryPoint)).simulateValidation(op);
        assertEq(result.returnInfo.accountValidationData, 0);
        assertTrue(vm.revertToStateAndDelete(snapshot));

        vm.recordLogs();
        _submit(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == USER_OP_EVENT) {
                (, bool success,, uint256 chargedGas) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                assertTrue(success);
                uint256 validationGas = result.returnInfo.preOpGas - op.preVerificationGas;
                emit Report(label, validationGas, chargedGas, op.signature.length, packedBytes, wallMs);
                emit log_string(label);
                emit log_named_uint("validation gas", validationGas);
                emit log_named_uint("EntryPoint charged gas units", chargedGas);
                emit log_named_uint("signature bytes", op.signature.length);
                emit log_named_uint("packed operation bytes", packedBytes);
                emit log_named_uint("uncompressed handleOps calldata gas", _calldataGas(op));
                emit log_named_uint("signing wall time (ms)", wallMs);
                return;
            }
        }
        fail("missing UserOperationEvent");
    }

    function _calldataGas(PackedUserOperation memory op) private pure returns (uint256 total) {
        bytes memory data = _handleOpsData(op);
        for (uint256 i; i < data.length; ++i) {
            total += data[i] == 0 ? 4 : 16;
        }
    }

    function _handleOpsData(PackedUserOperation memory op) private pure returns (bytes memory) {
        PackedUserOperation[] memory bundle = new PackedUserOperation[](1);
        bundle[0] = op;
        return abi.encodeCall(EntryPoint.handleOps, (bundle, payable(RECIPIENT)));
    }

    function _ecdsaBaseline() private {
        uint256 privateKey = 123456;
        ECDSABaseline baseline = new ECDSABaseline(OZEntryPoint(address(entryPoint)), vm.addr(privateKey));
        vm.deal(address(baseline), 1 ether);
        token.transfer(address(baseline), 1 ether);
        PackedUserOperation memory op = _operation(
            address(baseline), abi.encodeCall(baseline.transfer, (token, RECIPIENT, 1 ether)), 100_000, 60_000
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, entryPoint.getUserOpHash(op));
        op.signature = abi.encodePacked(r, s, v);
        _measureAndSubmit("ECDSA deployed ERC-20 transfer", op, abi.encode(op).length, 0);
    }

    function _submit(PackedUserOperation memory op) private {
        PackedUserOperation[] memory bundle = new PackedUserOperation[](1);
        bundle[0] = op;
        entryPoint.handleOps(bundle, payable(RECIPIENT));
    }

    function _bridge(string memory command, bytes memory request) private returns (bytes memory) {
        string[] memory arguments = new string[](5);
        arguments[0] = "node";
        arguments[1] = "--disable-warning=ExperimentalWarning";
        arguments[2] = "scripts/demo-bridge.ts";
        arguments[3] = command;
        arguments[4] = vm.toString(request);
        return vm.ffi(arguments);
    }
}
