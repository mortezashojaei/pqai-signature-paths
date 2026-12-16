# Results

| | |
|---|---|
| RPC | https://rpc.hegota-devnet-0.ethpandaops.io |
| Chain id | 705632405 |
| Client | `ethrex/v33.0.0-hegota-devnet-0-0972f6abe56973b7289955389346fa4cb6d45eec/x86_64-unknown-linux-gnu/rustc-v1.102.0-nightly` |
| Block | 17718 |
| Run at | 2026-12-16T22:32:28.200Z |

The relayer (`0x70997970C51812dc3A010C7d01b50e0d17dc79C8`) is the sender of every call. The payer is `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`.
"n/a" marks a combination where the payer cannot produce that input: only the PQ wallet accepts wallet
signatures and exposes `vouchAndCall`.

## Relayed signature paths

| Path | EOA | 7702 (`0xef0100`), ECDSA-1271 delegate | Migrated (`0xef0101`), PQ wallet | Migrated (`0xef0101`), delegate not updated |
|---|---|---|---|---|
| ERC-2612 `permit`, OpenZeppelin `ERC20Permit`, ECDSA signature | settles | settles | reverts: ECDSAInvalidSignature | reverts: ECDSAInvalidSignature |
| Same permit, inside the payer's `vouchAndCall` (EIP-8151 vouch) | n/a | n/a | settles | n/a |
| Control: same call, vouch for a different digest | n/a | n/a | reverts: ECDSAInvalidSignature | n/a |
| ERC-3009, ECDSA recovery only (`v,r,s`), ECDSA signature | settles | settles | reverts: ECDSAInvalidSignature | reverts: ECDSAInvalidSignature |
| ERC-3009, Circle v2.2 routing, `v,r,s` overload, ECDSA signature | settles | settles | reverts: "FiatTokenV2: invalid signature" | reverts: "FiatTokenV2: invalid signature" |
| ERC-3009, Circle v2.2 routing, `bytes` overload, wallet signature (ERC-1271) | n/a | n/a | settles | n/a |
| Permit2 `permitTransferFrom`, ECDSA signature | settles | settles | reverts: InvalidContractSignature | reverts: InvalidContractSignature |
| Permit2 `permitTransferFrom`, wallet signature (ERC-1271) | n/a | n/a | settles | n/a |

## `ecrecover` gas

| Call | Devnet (EIP-8151) | Mainnet |
|---|---|---|
| `staticcall(3000, 0x01, ...)`, valid signature, EOA signer | fails (success = false, returndatasize = 0) | returns the signer |
| `staticcall(gas(), 0x01, ...)`, valid signature, EOA signer | returns the signer | returns the signer |
