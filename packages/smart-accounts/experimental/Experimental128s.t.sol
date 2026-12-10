// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {SHRINCS} from "quip/contracts/SHRINCS.sol";
import {SHRINCS128sQ18Keccak} from "quip/contracts/SHRINCS128sQ18Keccak.sol";
import {SHRINCS128sQ20Keccak} from "quip/contracts/SHRINCS128sQ20Keccak.sol";
import {SPHINCSPlusC} from "quip/contracts/SPHINCSPlusC.sol";
import {SPHINCSPlusC128sQ18Keccak} from "quip/contracts/SPHINCSPlusC128sQ18Keccak.sol";
import {SPHINCSPlusC128sQ20Keccak} from "quip/contracts/SPHINCSPlusC128sQ20Keccak.sol";
import {SHRINCSTestSigner} from "quip/test/helpers/SHRINCSTestSigner.sol";
import {SHRINCSParams} from "shrincs-profile/SHRINCSParams.sol";

interface ProfileTag {
    function PROFILE_TAG() external view returns (bytes32);
}

contract Experimental128sTest is Test {
    struct VectorBundle {
        bytes statefulPublicKey;
        bytes pkSeed;
        bytes hypertreeRoot;
    }

    bytes4 private constant MAGIC = IERC7913SignatureVerifier.verify.selector;

    function testExperimental128sStatefulLeafOne() public {
        assertEq(SHRINCSParams.HASH_LEN, 16);
        address sibling = _statelessVerifier();
        address target =
            _isQ18() ? address(new SHRINCS128sQ18Keccak(sibling)) : address(new SHRINCS128sQ20Keccak(sibling));
        assertEq(ProfileTag(target).PROFILE_TAG(), SHRINCSParams.PROFILE_ID);
        (SHRINCS.SigningKey memory signingKey, SHRINCS.PublicKey memory publicKey, bool generated) =
            SHRINCSTestSigner.keygen("Cable baseline test key", 4);
        assertTrue(generated);
        bytes32 digest = keccak256("Cable baseline test message");
        (SHRINCS.Signature memory sig, bool signed) =
            SHRINCSTestSigner.signStatefulAdapterAtLeaf(signingKey, publicKey, 1, digest);
        assertTrue(signed);
        _measure(target, publicKey.publicKeyCommitment, digest, abi.encode(publicKey, sig));
    }

    function testExperimental128sStatelessVector() public {
        assertEq(SHRINCSParams.HASH_LEN, 16);
        address target = _statelessVerifier();
        assertEq(ProfileTag(target).PROFILE_TAG(), SHRINCSParams.PROFILE_ID);
        string memory vector = vm.readFile(
            string.concat(
                "vendor/hashsigs-solidity/test/test_vectors/shrincs_sphincs_128s_",
                _isQ18() ? "q18" : "q20",
                "_keccak.json"
            )
        );
        bytes memory args = Bytes.slice(vm.parseJsonBytes(vector, ".stateless.cases.valid.calldata"), 4);
        (VectorBundle memory bundle, bytes memory message, SPHINCSPlusC.Signature memory signature) =
            abi.decode(args, (VectorBundle, bytes, SPHINCSPlusC.Signature));
        assertEq(message.length, 32);
        _measure(target, bytes.concat(bundle.pkSeed, bundle.hypertreeRoot), bytes32(message), abi.encode(signature));
    }

    function _measure(address target, bytes memory key, bytes32 digest, bytes memory proof) private {
        IERC7913SignatureVerifier verifier = IERC7913SignatureVerifier(target);
        vm.cool(target);
        uint256 beforeCall = gasleft();
        bytes4 result = verifier.verify(key, digest, proof);
        uint256 gasUsed = beforeCall - gasleft();
        assertEq(result, MAGIC);
        emit log_named_string("experimental profile", SHRINCSParams.PROFILE_NAME);
        emit log_named_uint("cold call gas", gasUsed);
        emit log_named_uint("signature ABI bytes", proof.length);
        emit log_named_uint("runtime bytes", target.code.length);
        assertTrue(verifier.verify(key, keccak256("wrong digest"), proof) != MAGIC);
    }

    function _statelessVerifier() private returns (address) {
        return _isQ18() ? address(new SPHINCSPlusC128sQ18Keccak()) : address(new SPHINCSPlusC128sQ20Keccak());
    }

    function _isQ18() private pure returns (bool) {
        return SHRINCSParams.STATELESS_SIGNATURE_LIMIT == 262_144;
    }
}
