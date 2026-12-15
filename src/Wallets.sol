// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title PQWalletMock
/// @notice Delegate code for a migrated account (EIP-7851 `0xef0101`).
/// @dev Test fixture. `isValidSignature` compares a keccak placeholder where a real wallet would
/// verify a post-quantum signature, and `vouchAndCall` does not authenticate its caller, which a
/// real wallet must do before writing a vouch.
contract PQWalletMock {
    /// @dev keccak256("EIP-8151 vouch")
    bytes32 internal constant VOUCH_PREFIX = 0x0a49df071b52ad385cf3b868cfb9a22dcb15cf05316eb181a1c94a3b7ef68e19;

    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    /// @notice The 32-byte placeholder signature this wallet accepts for `hash`.
    function placeholderSignature(address account, bytes32 hash) public pure returns (bytes32) {
        return keccak256(abi.encode("PQ_PLACEHOLDER_SIGNATURE", account, hash));
    }

    /// @notice ERC-1271. Accepts only the placeholder signature for this account.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length == 32 && bytes32(signature) == placeholderSignature(address(this), hash)) {
            return ERC1271_MAGIC;
        }
        return 0xffffffff;
    }

    /// @notice Vouches for one exact `ecrecover` input (EIP-8151), makes the call, then clears the vouch.
    /// @dev The slot is written in this account's transient storage, which only this account's code can do.
    function vouchAndCall(bytes32 hash, uint8 v, bytes32 r, bytes32 s, address target, bytes calldata data)
        external
        returns (bytes memory)
    {
        bytes32 slot = keccak256(abi.encodePacked(VOUCH_PREFIX, hash, uint256(v), r, s));
        assembly {
            tstore(slot, 1)
        }
        (bool ok, bytes memory ret) = target.call(data);
        assembly {
            tstore(slot, 0)
        }
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}

/// @title ECDSA1271Delegate
/// @notice The common shape of current EIP-7702 delegates: ERC-1271 accepts a 65-byte ECDSA
/// signature from the account's own key, checked as `ecrecover(hash, v, r, s) == address(this)`.
contract ECDSA1271Delegate {
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        return ecrecover(hash, v, r, s) == address(this) ? ERC1271_MAGIC : bytes4(0xffffffff);
    }
}
