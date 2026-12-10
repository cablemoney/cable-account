// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.36;

/// @dev Canonical framing for the pinned Quip Keccak 256s ERC-7913 inputs.
/// The verifier owns all cryptographic checks. UXMSS uses the verified
/// authentication path length as the one-time leaf index.
library Quip256sEnvelope {
    uint32 internal constant LEAF_LIMIT = 16;
    uint256 internal constant STATELESS_SIZE = 91_200;
    uint256 private constant STATEFUL_SIGNATURE_OFFSET = 512;
    uint256 private constant STATEFUL_CHAINS_OFFSET = 128;
    uint256 private constant STATEFUL_PATH_OFFSET = STATEFUL_CHAINS_OFFSET + 32 + 64 * 32;
    uint256 private constant STATEFUL_HEAD_SIZE = STATEFUL_SIGNATURE_OFFSET + STATEFUL_PATH_OFFSET + 32;

    function statefulLeaf(bytes calldata proof, bytes32 keyId) internal pure returns (uint32) {
        if (proof.length < STATEFUL_HEAD_SIZE || proof.length > STATEFUL_HEAD_SIZE + LEAF_LIMIT * 32) return 0;
        // Top-level offsets and PublicKey's four dynamic fields.
        if (
            _word(proof, 0) != 64 || _word(proof, 32) != STATEFUL_SIGNATURE_OFFSET || _word(proof, 64) != 128
                || _word(proof, 96) != 256 || _word(proof, 128) != 320 || _word(proof, 160) != 384
                || _word(proof, 192) != 68 || _word(proof, 288) != uint256(LEAF_LIMIT) << 224 || _word(proof, 320) != 32
                || _word(proof, 384) != 32 || _word(proof, 448) != 32 || keccak256(proof[224:288]) != keyId
        ) return 0;
        // Signature is (bytes32 randomizer, uint32 counter, bytes32[] chains, bytes32[] authPath).
        if (
            _word(proof, STATEFUL_SIGNATURE_OFFSET + 32) > type(uint32).max
                || _word(proof, STATEFUL_SIGNATURE_OFFSET + 64) != STATEFUL_CHAINS_OFFSET
                || _word(proof, STATEFUL_SIGNATURE_OFFSET + 96) != STATEFUL_PATH_OFFSET
                || _word(proof, STATEFUL_SIGNATURE_OFFSET + STATEFUL_CHAINS_OFFSET) != 64
        ) return 0;
        uint256 leaf = _word(proof, STATEFUL_HEAD_SIZE - 32);
        if (leaf == 0 || leaf > LEAF_LIMIT || proof.length != STATEFUL_HEAD_SIZE + leaf * 32) return 0;
        return uint32(leaf);
    }

    function stateless(bytes calldata proof) internal pure returns (bool) {
        if (proof.length != STATELESS_SIZE || _word(proof, 0) != 32 || _word(proof, 32) != 64) return false;

        // Signature is (FORS, hypertree[]). FORS is (bytes, uint32, Entry[])
        // and each entry is (bytes, bytes[]) with 14 authentication nodes.
        uint256 fors = 96;
        if (
            _word(proof, fors) != 96 || _word(proof, fors + 32) > type(uint32).max || _word(proof, fors + 64) != 160
                || _word(proof, fors + 96) != 32
        ) return false;
        uint256 entries = fors + 160;
        if (_word(proof, entries) != 21) return false;
        uint256 entryHead = entries + 32;
        uint256 entry = entryHead + 21 * 32;
        for (uint256 i; i < 21; ++i) {
            if (
                _word(proof, entryHead + i * 32) != entry - entryHead || _word(proof, entry) != 64
                    || _word(proof, entry + 32) != 128 || _word(proof, entry + 64) != 32
                    || !_arrayOf32ByteValues(proof, entry + 128, 14)
            ) return false;
            entry += 128 + 32 + 14 * 96;
        }

        // Each hypertree layer is (bytes, WOTS, bytes[]). WOTS is
        // (bytes, uint32, bytes[]) with 64 chains. Each layer has 8 auth nodes.
        uint256 tree = entry;
        if (_word(proof, 64) != tree - 32 || _word(proof, tree) != 8) return false;
        uint256 layerHead = tree + 32;
        uint256 layer = layerHead + 8 * 32;
        for (uint256 i; i < 8; ++i) {
            uint256 wots = layer + 160;
            uint256 path = wots + 160 + 32 + 64 * 96;
            if (
                _word(proof, layerHead + i * 32) != layer - layerHead || _word(proof, layer) != 96
                    || _word(proof, layer + 32) != wots - layer || _word(proof, layer + 64) != path - layer
                    || _word(proof, layer + 96) != 32 || _word(proof, wots) != 96
                    || _word(proof, wots + 32) > type(uint32).max || _word(proof, wots + 64) != 160
                    || _word(proof, wots + 96) != 32 || !_arrayOf32ByteValues(proof, wots + 160, 64)
                    || !_arrayOf32ByteValues(proof, path, 8)
            ) return false;
            layer = path + 32 + 8 * 96;
        }
        return layer == proof.length;
    }

    function _arrayOf32ByteValues(bytes calldata proof, uint256 array, uint256 count) private pure returns (bool) {
        if (_word(proof, array) != count) return false;
        uint256 head = array + 32;
        for (uint256 i; i < count; ++i) {
            uint256 offset = count * 32 + i * 64;
            if (_word(proof, head + i * 32) != offset || _word(proof, head + offset) != 32) return false;
        }
        return true;
    }

    function _word(bytes calldata proof, uint256 offset) private pure returns (uint256 value) {
        assembly ("memory-safe") {
            value := calldataload(add(proof.offset, offset))
        }
    }
}
