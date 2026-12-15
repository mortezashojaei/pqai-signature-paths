// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title FixedGasRecover
/// @notice Calls the `ecrecover` precompile with a fixed 3000 gas stipend (a pattern found in
/// deployed contracts) and with all available gas, for comparison.
contract FixedGasRecover {
    function recoverWithStipend(bytes32 hash, uint8 v, bytes32 r, bytes32 s)
        external
        view
        returns (bool ok, uint256 size, address signer)
    {
        return _recover(hash, v, r, s, 3000);
    }

    function recoverWithAllGas(bytes32 hash, uint8 v, bytes32 r, bytes32 s)
        external
        view
        returns (bool ok, uint256 size, address signer)
    {
        return _recover(hash, v, r, s, gasleft());
    }

    function _recover(bytes32 hash, uint8 v, bytes32 r, bytes32 s, uint256 stipend)
        private
        view
        returns (bool ok, uint256 size, address signer)
    {
        assembly {
            let p := mload(0x40)
            mstore(p, hash)
            mstore(add(p, 0x20), v)
            mstore(add(p, 0x40), r)
            mstore(add(p, 0x60), s)
            mstore(add(p, 0x80), 0)
            ok := staticcall(stipend, 0x01, p, 0x80, add(p, 0x80), 0x20)
            size := returndatasize()
            signer := mload(add(p, 0x80))
        }
    }
}
