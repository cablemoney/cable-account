// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {SHRINCS256sKeccak} from "quip/contracts/SHRINCS256sKeccak.sol";
import {SPHINCSPlusC256sKeccak} from "quip/contracts/SPHINCSPlusC256sKeccak.sol";
import {SHRINCS} from "quip/contracts/SHRINCS.sol";
import {SPHINCSPlusC} from "quip/contracts/SPHINCSPlusC.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {SHRINCSTestSigner} from "quip/test/helpers/SHRINCSTestSigner.sol";

contract VerifierBaselineTest is Test {
    struct VectorKey {
        bytes statefulPublicKey;
        bytes pkSeed;
        bytes hypertreeRoot;
    }

    bytes4 internal constant MAGIC = IERC7913SignatureVerifier.verify.selector;
    string internal constant VECTOR = "vendor/hashsigs-solidity/test/test_vectors/shrincs_sphincs_256s_keccak.json";

    function testStatefulERC7913() public {
        SHRINCS256sKeccak verifier = new SHRINCS256sKeccak();
        (SHRINCS.SigningKey memory signingKey, SHRINCS.PublicKey memory publicKey, bool generated) =
            SHRINCSTestSigner.keygen("Cable baseline test key", 4);
        assertTrue(generated);
        bytes32 digest = keccak256("Cable baseline test message");
        (SHRINCS.Signature memory sig, bool signed) =
            SHRINCSTestSigner.signStatefulAdapterAtLeaf(signingKey, publicKey, 1, digest);
        assertTrue(signed);
        bytes memory envelope = abi.encode(publicKey, sig);

        vm.cool(address(verifier));
        uint256 beforeCall = gasleft();
        bytes4 result = verifier.verify(publicKey.publicKeyCommitment, digest, envelope);
        uint256 gasUsed = beforeCall - gasleft();
        assertEq(result, MAGIC);
        emit log_named_uint("256s SHRINCS cold call gas", gasUsed);
        emit log_named_uint("256s SHRINCS signature ABI bytes", envelope.length);
        emit log_named_uint("256s SHRINCS runtime bytes", address(verifier).code.length);

        assertTrue(verifier.verify(publicKey.publicKeyCommitment, keccak256("wrong"), envelope) != MAGIC);
        assertTrue(verifier.verify(abi.encode(bytes32(uint256(1))), digest, envelope) != MAGIC);
        sig.chains[0] = bytes32(uint256(sig.chains[0]) ^ 1);
        assertTrue(verifier.verify(publicKey.publicKeyCommitment, digest, abi.encode(publicKey, sig)) != MAGIC);
        assertFalse(_accepts(address(verifier), publicKey.publicKeyCommitment, digest, hex"ff"));
    }

    function testStatelessERC7913RustVector() public {
        SPHINCSPlusC256sKeccak verifier = new SPHINCSPlusC256sKeccak();
        // The vector's typed component signature signs .stateless.message.
        // Its bundled SHRINCS call instead receives .stateless.callerHash.
        string memory vector = vm.readFile(VECTOR);
        (bytes memory key, bytes32 message, SPHINCSPlusC.Signature memory sig) = _statelessVector(vector);
        bytes memory envelope = abi.encode(sig);

        vm.cool(address(verifier));
        uint256 beforeCall = gasleft();
        bytes4 result = verifier.verify(key, message, envelope);
        uint256 gasUsed = beforeCall - gasleft();
        assertEq(result, MAGIC);
        emit log_named_uint("256s SPHINCS+C cold call gas", gasUsed);
        emit log_named_uint("256s SPHINCS+C signature ABI bytes", envelope.length);
        emit log_named_uint("256s SPHINCS+C runtime bytes", address(verifier).code.length);

        assertFalse(_accepts(address(verifier), key, keccak256("wrong"), envelope));
        assertFalse(
            _accepts(address(verifier), abi.encode(bytes32(uint256(1)), bytes32(uint256(2))), message, envelope)
        );
        sig.fors.entries[0].secretLeaf[0] ^= 0x01;
        assertFalse(_accepts(address(verifier), key, message, abi.encode(sig)));
        assertFalse(_accepts(address(verifier), key, message, hex"ff"));
    }

    function _accepts(address verifier, bytes memory key, bytes32 digest, bytes memory envelope)
        private
        view
        returns (bool)
    {
        try IERC7913SignatureVerifier(verifier).verify(key, digest, envelope) returns (bytes4 result) {
            return result == MAGIC;
        } catch {
            return false;
        }
    }

    function _statelessVector(string memory vector)
        private
        pure
        returns (bytes memory key, bytes32 message, SPHINCSPlusC.Signature memory sig)
    {
        bytes memory args = Bytes.slice(vm.parseJsonBytes(vector, ".stateless.cases.valid.calldata"), 4);
        VectorKey memory bundle;
        bytes memory rawMessage;
        (bundle, rawMessage, sig) = abi.decode(args, (VectorKey, bytes, SPHINCSPlusC.Signature));
        key = bytes.concat(bundle.pkSeed, bundle.hypertreeRoot);
        message = bytes32(rawMessage);
    }
}
