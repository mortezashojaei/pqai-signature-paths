# pqai-signature-paths

Which relayed token-signature paths still settle for an account that has migrated to post-quantum
authorization under the Hegotá proposals?

A migrated account holds an ECDSA-disabled delegation (EIP-7851, `0xef0101 || delegate`), and
`ecrecover` no longer returns an address whose code is neither empty nor an EIP-7702 delegation
indicator, unless that account vouches for the exact input (EIP-8151). This repository runs
ERC-2612, ERC-3009 and Permit2 flows, submitted by a relayer, against a devnet that implements both
EIPs, and records which ones still settle.

Results from the latest run are in [`RESULTS.md`](RESULTS.md).

## Method

The cases run on [hegota-devnet-0](https://notes.ethereum.org/@ethpandaops/hegota-devnet-0), which
includes EIP-8141, EIP-7851 and EIP-8151 at these spec commits:

| EIP | Spec |
|---|---|
| EIP-8151 | [`78597b80`](https://github.com/ethereum/EIPs/blob/78597b809ff30dec636687e60885710b3d227972/EIPS/eip-8151.md) |
| EIP-7851 | [`3e077bf4`](https://github.com/ethereum/EIPs/blob/3e077bf4a72708a04cf0afeb98eabf66eeabe190/EIPS/eip-7851.md) |
| EIP-8141 | [`2a8d5a46`](https://github.com/ethereum/EIPs/blob/2a8d5a46622e01fe04eb602965c33fdd1cc6d57f/EIPS/eip-8141.md) |

Every case is an `eth_call` with state overrides. Token, wallet and account code are injected per
call, so nothing is deployed and no funds are needed, while the devnet client executes the calls
with its own EIP-8151 `ecrecover`. A local EVM such as Anvil does not implement EIP-8151, so it
cannot be used here.

The relayer is the sender of every call. The payer is in one of four states:

| State | Payer code |
|---|---|
| EOA | empty |
| 7702, ECDSA-1271 delegate | `0xef0100 \|\| ECDSA1271Delegate`, the common shape of current 7702 delegates: ERC-1271 accepts the account's own ECDSA key |
| Migrated, PQ wallet | `0xef0101 \|\| PQWalletMock`: ERC-1271 accepts the wallet's own signature, and the wallet can set an EIP-8151 vouch |
| Migrated, delegate not updated | `0xef0101 \|\| ECDSA1271Delegate` |

Signature paths:

| Contract | Verification |
|---|---|
| `OZPermitToken` | Unmodified OpenZeppelin v5.1 `ERC20Permit`: `ECDSA.recover` only |
| `PlainEcrecover3009Token` | ERC-3009 with ECDSA recovery only, as in the ERC-3009 reference implementation and Circle FiatToken v2.1.0 |
| `CircleStyle3009Token` | The signature routing of Circle FiatToken v2.2.0: both overloads use ERC-1271 when `EXTCODESIZE > 0`, ECDSA recovery otherwise |
| Permit2 | The canonical Permit2 runtime code, read from mainnet and placed at its canonical address |

The gas section compares a call that forwards a fixed 3000 gas to `ecrecover` on the devnet and on
mainnet.

## Running

Requires [Foundry](https://getfoundry.sh) and Node.js 20 or later.

```bash
git clone --recurse-submodules https://github.com/mortezashojaei/pqai-signature-paths
cd pqai-signature-paths
forge build
npm install
node run.mjs
```

`node run.mjs <rpc-url>` targets another endpoint. `MAINNET_RPC` sets the mainnet endpoint used for
the Permit2 code and the gas comparison (default: `https://ethereum-rpc.publicnode.com`).

The public devnet RPC is a proxy over several clients. Set `RPC_UPSTREAM` to pin one, for example
`RPC_UPSTREAM='*geth*' node run.mjs`.

## Clients

On 2026-12-16 every case gave the same result on six clients, each pinned with `RPC_UPSTREAM`:

| Client | Version |
|---|---|
| Erigon | `erigon/3.10.0-dev-5b0d880c` |
| Geth | `Geth/v1.17.12-unstable-cdc57cb5-20261215` |
| Reth | `reth/v2.12.1-0799c5a` |
| Nethermind | `Nethermind/v2.4.0-preview+21bb37f3` |
| Besu | `besu/v26.12-develop-fb840c4` |
| ethrex | `ethrex/v33.0.0-hegota-devnet-0-0972f6ab` |

Nimbus is not listed: its RPC ignores `eth_call` state overrides, so these cases cannot run on it.

## Findings

1. **Paths that verify with ECDSA recovery only stop working for a migrated payer.** This includes
   OpenZeppelin `ERC20Permit` and ERC-3009 implementations without an ERC-1271 path. The
   [pq-chain-analysis](https://github.com/ethereum/pq-chain-analysis) census classifies this per
   contract as PQ-19.
2. **An EIP-8151 vouch restores them, but only when the payer's own code runs first** in the same
   transaction or frame. The vouch must cover the exact `(hash, v, r, s)`: a vouch for another
   digest does not help (control row). When a relayer submits the call, the payer's code does not
   run unless the wallet exposes an entrypoint the relayer can call.
3. **Paths that route accounts with code to ERC-1271 keep working** when the wallet's
   `isValidSignature` accepts its new signature: Circle FiatToken v2.2-style ERC-3009 and Permit2.
   Circle routes both overloads to ERC-1271, but only the `bytes` overload can carry a post-quantum
   signature; the wallet signature was tested through `bytes`. On these paths, ECDSA signatures
   from the old key stop counting.
4. **A delegate whose ERC-1271 check is `ecrecover(hash, sig) == address(this)` stops validating
   once the account is `0xef0101`** (PQ-20 in the census). A wallet has to change that logic when
   it disables ECDSA.
5. **A fixed 3000 gas stipend to `ecrecover` fails for every valid signature on the devnet,**
   including one from an account that never migrated: at the devnet's EIP-8151 commit (`78597b80`)
   a successful recovery costs 3200 gas warm or 6100 cold. The same call returns the signer on
   mainnet today (PQ-14). EIP-8151 has since lowered the base cost (`aa898f9d`) so that a warm
   recovery costs exactly 3000 gas: a fixed stipend then works when the signer is warm, for example
   through an access list, and still fails when it is cold.

## Limitations

- `PQWalletMock` accepts a 32-byte placeholder in place of a post-quantum signature, and its
  `vouchAndCall` does not authenticate the caller. A production wallet must verify a post-quantum
  signature over the request before it vouches. The repository tests signature routing, not
  post-quantum cryptography.
- `CircleStyle3009Token` reproduces Circle's verification logic. It is not Circle's bytecode.
- The proxy behind the public RPC can serve a cached answer from another client for an identical
  request. Each run signs with a fresh deadline, so its requests differ from earlier runs.
- Devnet specs change between releases. `RESULTS.md` records the client version and block of each
  run.

The keys in `run.mjs` are the public Foundry/Anvil development keys. Never use them for real funds.

## License

[MIT](LICENSE)
