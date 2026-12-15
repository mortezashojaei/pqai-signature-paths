// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @title OZPermitToken
/// @notice Unmodified OpenZeppelin v5.1 ERC-2612 token. `permit` verifies with `ECDSA.recover`
/// only and has no ERC-1271 path.
contract OZPermitToken is ERC20Permit {
    constructor() ERC20("OZ Permit Token", "OZP") ERC20Permit("OZ Permit Token") {}
}

/// @dev Shared ERC-3009 logic. `_balances` stays at storage slot 0, so balances can be set with a
/// state override.
abstract contract ERC3009Base is ERC20, EIP712 {
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );

    mapping(address => mapping(bytes32 => bool)) public authorizationState;

    constructor(string memory name_) ERC20(name_, "T3009") EIP712(name_, "2") {}

    function _authorizationDigest(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))
        );
    }

    function _settle(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce)
        internal
    {
        require(block.timestamp > validAfter, "authorization is not yet valid");
        require(block.timestamp < validBefore, "authorization is expired");
        require(!authorizationState[from][nonce], "authorization is used");
        authorizationState[from][nonce] = true;
        _transfer(from, to, value);
    }
}

/// @title CircleStyle3009Token
/// @notice Reproduces the signature routing of Circle FiatToken v2.2.0
/// (`contracts/v2/EIP3009.sol`, `contracts/util/SignatureChecker.sol`). The `v,r,s` overload packs
/// the signature and both overloads go through the same check: ERC-1271 when the signer has code
/// (`EXTCODESIZE > 0`), ECDSA recovery otherwise.
contract CircleStyle3009Token is ERC3009Base {
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    constructor() ERC3009Base("Circle-style 3009") {}

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        _transferWithAuthorization(from, to, value, validAfter, validBefore, nonce, abi.encodePacked(r, s, v));
    }

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes memory signature
    ) external {
        _transferWithAuthorization(from, to, value, validAfter, validBefore, nonce, signature);
    }

    function _transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes memory signature
    ) internal {
        bytes32 digest = _authorizationDigest(from, to, value, validAfter, validBefore, nonce);
        require(_isValidSignatureNow(from, digest, signature), "FiatTokenV2: invalid signature");
        _settle(from, to, value, validAfter, validBefore, nonce);
    }

    function _isValidSignatureNow(address signer, bytes32 digest, bytes memory signature)
        internal
        view
        returns (bool)
    {
        if (signer.code.length == 0) {
            return ECDSA.recover(digest, signature) == signer;
        }
        (bool ok, bytes memory result) = signer.staticcall(abi.encodeWithSelector(ERC1271_MAGIC, digest, signature));
        return ok && result.length >= 32 && abi.decode(result, (bytes32)) == bytes32(ERC1271_MAGIC);
    }
}

/// @title PlainEcrecover3009Token
/// @notice ERC-3009 verified with ECDSA recovery only, as in the ERC-3009 reference implementation
/// and Circle FiatToken v2.1.0. No ERC-1271 path.
contract PlainEcrecover3009Token is ERC3009Base {
    constructor() ERC3009Base("Plain ecrecover 3009") {}

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = _authorizationDigest(from, to, value, validAfter, validBefore, nonce);
        require(ECDSA.recover(digest, v, r, s) == from, "invalid signature");
        _settle(from, to, value, validAfter, validBefore, nonce);
    }
}
