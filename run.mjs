// Runs relayed token-signature paths against a devnet that implements EIP-7851 and EIP-8151.
//
// Every case is an eth_call with state overrides: token, wallet and account code are injected per
// call, so nothing is deployed and no funds are needed. The devnet client executes the calls,
// including its EIP-8151 ecrecover.
//
// Usage: forge build && node run.mjs [rpc-url]
// Env:   MAINNET_RPC  mainnet endpoint for the Permit2 bytecode and the gas comparison

import { readFileSync, writeFileSync } from "node:fs";
import {
  concat,
  createPublicClient,
  decodeErrorResult,
  decodeFunctionResult,
  encodeAbiParameters,
  encodeFunctionData,
  hashTypedData,
  http,
  isAddressEqual,
  keccak256,
  numberToHex,
  parseSignature,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

const DEVNET_RPC = process.argv[2] ?? "https://rpc.hegota-devnet-0.ethpandaops.io";
const MAINNET_RPC = process.env.MAINNET_RPC ?? "https://ethereum-rpc.publicnode.com";

// The public devnet RPC is a proxy over several clients. RPC_UPSTREAM (for example "*geth*")
// pins every request to one client through the proxy's X-ERPC-Use-Upstream header.
const UPSTREAM = process.env.RPC_UPSTREAM;
const devnet = createPublicClient({
  transport: http(DEVNET_RPC, UPSTREAM ? { fetchOptions: { headers: { "X-ERPC-Use-Upstream": UPSTREAM } } } : {}),
});
const mainnet = createPublicClient({ transport: http(MAINNET_RPC) });

// Public Foundry/Anvil development keys #0 and #1. Never use them for real funds.
const payer = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
const relayer = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");

const ADDR = {
  ozPermit: "0x00000000000000000000000000000000000a0001",
  circle3009: "0x00000000000000000000000000000000000a0002",
  plain3009: "0x00000000000000000000000000000000000a0003",
  pqWallet: "0x00000000000000000000000000000000000d0001",
  ecdsaDelegate: "0x00000000000000000000000000000000000d0002",
  fixedGas: "0x00000000000000000000000000000000000f0001",
  permit2: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
  recipient: "0x000000000000000000000000000000000000beef",
};

const AMOUNT = 1_000_000n;
const BALANCE = 10n ** 24n;
const DEADLINE = BigInt(Math.floor(Date.now() / 1000)) + 3600n;
const SLOT_BALANCES = 0n; // ERC20._balances
const SLOT_ALLOWANCES = 1n; // ERC20._allowances

const artifact = (file, name) => JSON.parse(readFileSync(`out/${file}/${name}.json`, "utf8"));
const ART = {
  ozPermit: artifact("Tokens.sol", "OZPermitToken"),
  circle3009: artifact("Tokens.sol", "CircleStyle3009Token"),
  plain3009: artifact("Tokens.sol", "PlainEcrecover3009Token"),
  pqWallet: artifact("Wallets.sol", "PQWalletMock"),
  ecdsaDelegate: artifact("Wallets.sol", "ECDSA1271Delegate"),
  fixedGas: artifact("FixedGasRecover.sol", "FixedGasRecover"),
};

const PERMIT2_ABI = [
  {
    type: "function",
    name: "permitTransferFrom",
    stateMutability: "nonpayable",
    outputs: [],
    inputs: [
      {
        name: "permit",
        type: "tuple",
        components: [
          {
            name: "permitted",
            type: "tuple",
            components: [
              { name: "token", type: "address" },
              { name: "amount", type: "uint256" },
            ],
          },
          { name: "nonce", type: "uint256" },
          { name: "deadline", type: "uint256" },
        ],
      },
      {
        name: "transferDetails",
        type: "tuple",
        components: [
          { name: "to", type: "address" },
          { name: "requestedAmount", type: "uint256" },
        ],
      },
      { name: "owner", type: "address" },
      { name: "signature", type: "bytes" },
    ],
  },
  { type: "error", name: "InvalidSigner", inputs: [] },
  { type: "error", name: "InvalidContractSignature", inputs: [] },
  { type: "error", name: "InvalidSignatureLength", inputs: [] },
  { type: "error", name: "InvalidSignature", inputs: [] },
];

const ERROR_ABI = [
  { type: "error", name: "Error", inputs: [{ name: "reason", type: "string" }] },
  ...[ART.ozPermit, ART.circle3009, ART.plain3009].flatMap((a) => a.abi.filter((x) => x.type === "error")),
  ...PERMIT2_ABI.filter((x) => x.type === "error"),
];

// ---------------------------------------------------------------------------------------------
// Helpers

const word = (n) => numberToHex(n, { size: 32 });
const mappingSlot = (key, slot) =>
  keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [key, slot]));
const nestedMappingSlot = (outer, inner, slot) =>
  keccak256(encodeAbiParameters([{ type: "address" }, { type: "bytes32" }], [inner, mappingSlot(outer, slot)]));

// eth_call without `to` runs the constructor on the target chain and returns the runtime code, so
// immutables such as the EIP-712 cached chain id are correct for that chain.
const runtimeCode = (client, art) =>
  client.request({ method: "eth_call", params: [{ data: art.bytecode.object }, "latest"] });

function revertData(error) {
  let found;
  error?.walk?.((e) => {
    if (typeof e?.data === "string" && e.data.startsWith("0x")) found = e.data;
    return false;
  });
  return found ?? error?.data;
}

function describeRevert(error) {
  const data = revertData(error);
  if (typeof data === "string" && data.length >= 10) {
    try {
      const decoded = decodeErrorResult({ abi: ERROR_ABI, data });
      return decoded.errorName === "Error" ? `"${decoded.args[0]}"` : decoded.errorName;
    } catch {
      return data.slice(0, 10);
    }
  }
  return (error?.shortMessage ?? String(error)).split("\n")[0];
}

const vrs = (sig) => {
  const { r, s, v, yParity } = parseSignature(sig);
  return { v: Number(v ?? 27n + BigInt(yParity)), r, s };
};

// The signature PQWalletMock accepts in place of a real post-quantum signature.
const placeholderSignature = (hash) =>
  keccak256(
    encodeAbiParameters(
      [{ type: "string" }, { type: "address" }, { type: "bytes32" }],
      ["PQ_PLACEHOLDER_SIGNATURE", payer.address, hash],
    ),
  );

// ---------------------------------------------------------------------------------------------
// Chain context and code

const [chainId, clientVersion, blockNumber] = await Promise.all([
  devnet.getChainId(),
  devnet.request({ method: "web3_clientVersion" }),
  devnet.getBlockNumber(),
]);
console.log(`devnet  ${DEVNET_RPC}\nchainId ${chainId}\nclient  ${clientVersion}\nblock   ${blockNumber}\n`);

const code = Object.fromEntries(
  await Promise.all(Object.entries(ART).map(async ([k, a]) => [k, await runtimeCode(devnet, a)])),
);
code.permit2 = await mainnet.getCode({ address: ADDR.permit2 });
if (!code.permit2 || code.permit2 === "0x") throw new Error("could not read Permit2 code from mainnet");

// ---------------------------------------------------------------------------------------------
// Payer states: the account code the payer holds in each column

const PAYER_STATES = [
  { label: "EOA", code: undefined, walletSigs: false, vouch: false },
  {
    label: "7702 (`0xef0100`), ECDSA-1271 delegate",
    code: concat(["0xef0100", ADDR.ecdsaDelegate]),
    walletSigs: false,
    vouch: false,
  },
  {
    label: "Migrated (`0xef0101`), PQ wallet",
    code: concat(["0xef0101", ADDR.pqWallet]),
    walletSigs: true,
    vouch: true,
  },
  {
    label: "Migrated (`0xef0101`), delegate not updated",
    code: concat(["0xef0101", ADDR.ecdsaDelegate]),
    walletSigs: false,
    vouch: false,
  },
];

function stateOverride(payerCode) {
  const payerBalance = { slot: mappingSlot(payer.address, SLOT_BALANCES), value: word(BALANCE) };
  const permit2Allowance = {
    slot: nestedMappingSlot(payer.address, ADDR.permit2, SLOT_ALLOWANCES),
    value: word(BALANCE),
  };
  const overrides = [
    { address: ADDR.ozPermit, code: code.ozPermit, stateDiff: [payerBalance, permit2Allowance] },
    { address: ADDR.circle3009, code: code.circle3009, stateDiff: [payerBalance] },
    { address: ADDR.plain3009, code: code.plain3009, stateDiff: [payerBalance] },
    { address: ADDR.pqWallet, code: code.pqWallet },
    { address: ADDR.ecdsaDelegate, code: code.ecdsaDelegate },
    { address: ADDR.fixedGas, code: code.fixedGas },
    { address: ADDR.permit2, code: code.permit2 },
  ];
  if (payerCode) overrides.push({ address: payer.address, code: payerCode });
  return overrides;
}

async function relay(to, data, payerCode) {
  try {
    await devnet.call({ account: relayer.address, to, data, stateOverride: stateOverride(payerCode), gas: 3_000_000n });
    return "settles";
  } catch (error) {
    return `reverts: ${describeRevert(error)}`;
  }
}

// ---------------------------------------------------------------------------------------------
// Signed payloads. Each is signed once with the payer's ECDSA key and replayed in every column.

// ERC-2612 permit on the OpenZeppelin token; the relayer is the spender.
const permitTyped = {
  domain: { name: "OZ Permit Token", version: "1", chainId, verifyingContract: ADDR.ozPermit },
  types: {
    Permit: [
      { name: "owner", type: "address" },
      { name: "spender", type: "address" },
      { name: "value", type: "uint256" },
      { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" },
    ],
  },
  primaryType: "Permit",
  message: { owner: payer.address, spender: relayer.address, value: AMOUNT, nonce: 0n, deadline: DEADLINE },
};
const permitDigest = hashTypedData(permitTyped);
const permitSig = vrs(await payer.signTypedData(permitTyped));
const permitCall = encodeFunctionData({
  abi: ART.ozPermit.abi,
  functionName: "permit",
  args: [payer.address, relayer.address, AMOUNT, DEADLINE, permitSig.v, permitSig.r, permitSig.s],
});
const permitViaVouch = encodeFunctionData({
  abi: ART.pqWallet.abi,
  functionName: "vouchAndCall",
  args: [permitDigest, permitSig.v, permitSig.r, permitSig.s, ADDR.ozPermit, permitCall],
});
// Control: the same call, but the vouch covers a different digest than the one `permit` recovers.
const permitViaWrongVouch = encodeFunctionData({
  abi: ART.pqWallet.abi,
  functionName: "vouchAndCall",
  args: [keccak256(permitDigest), permitSig.v, permitSig.r, permitSig.s, ADDR.ozPermit, permitCall],
});

// ERC-3009 transferWithAuthorization, payer to recipient.
const authTypes = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
};
const authMessage = {
  from: payer.address,
  to: ADDR.recipient,
  value: AMOUNT,
  validAfter: 0n,
  validBefore: DEADLINE,
  nonce: keccak256("0x01"),
};
const authArgs = [
  authMessage.from,
  authMessage.to,
  authMessage.value,
  authMessage.validAfter,
  authMessage.validBefore,
  authMessage.nonce,
];

async function signAuthorization(verifyingContract, name) {
  const typed = {
    domain: { name, version: "2", chainId, verifyingContract },
    types: authTypes,
    primaryType: "TransferWithAuthorization",
    message: authMessage,
  };
  return { digest: hashTypedData(typed), ...vrs(await payer.signTypedData(typed)) };
}
const circleAuth = await signAuthorization(ADDR.circle3009, "Circle-style 3009");
const plainAuth = await signAuthorization(ADDR.plain3009, "Plain ecrecover 3009");
const transferVrs = (abi, sig) =>
  encodeFunctionData({ abi, functionName: "transferWithAuthorization", args: [...authArgs, sig.v, sig.r, sig.s] });
const transferBytes = (abi, sig) =>
  encodeFunctionData({ abi, functionName: "transferWithAuthorization", args: [...authArgs, sig] });

// Permit2 SignatureTransfer; the relayer is the spender.
const permit2Typed = {
  domain: { name: "Permit2", chainId, verifyingContract: ADDR.permit2 },
  types: {
    PermitTransferFrom: [
      { name: "permitted", type: "TokenPermissions" },
      { name: "spender", type: "address" },
      { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" },
    ],
    TokenPermissions: [
      { name: "token", type: "address" },
      { name: "amount", type: "uint256" },
    ],
  },
  primaryType: "PermitTransferFrom",
  message: {
    permitted: { token: ADDR.ozPermit, amount: AMOUNT },
    spender: relayer.address,
    nonce: 0n,
    deadline: DEADLINE,
  },
};
const permit2Digest = hashTypedData(permit2Typed);
const permit2EcdsaSig = await payer.signTypedData(permit2Typed);
const permit2Call = (signature) =>
  encodeFunctionData({
    abi: PERMIT2_ABI,
    functionName: "permitTransferFrom",
    args: [
      { permitted: permit2Typed.message.permitted, nonce: 0n, deadline: DEADLINE },
      { to: ADDR.recipient, requestedAmount: AMOUNT },
      payer.address,
      signature,
    ],
  });

// ---------------------------------------------------------------------------------------------
// Cases. `applies` excludes combinations where the payer cannot produce the input.

const CASES = [
  {
    label: "ERC-2612 `permit`, OpenZeppelin `ERC20Permit`, ECDSA signature",
    run: (st) => relay(ADDR.ozPermit, permitCall, st.code),
  },
  {
    label: "Same permit, inside the payer's `vouchAndCall` (EIP-8151 vouch)",
    applies: (st) => st.vouch,
    run: (st) => relay(payer.address, permitViaVouch, st.code),
  },
  {
    label: "Control: same call, vouch for a different digest",
    applies: (st) => st.vouch,
    run: (st) => relay(payer.address, permitViaWrongVouch, st.code),
  },
  {
    label: "ERC-3009, ECDSA recovery only (`v,r,s`), ECDSA signature",
    run: (st) => relay(ADDR.plain3009, transferVrs(ART.plain3009.abi, plainAuth), st.code),
  },
  {
    label: "ERC-3009, Circle v2.2 routing, `v,r,s` overload, ECDSA signature",
    run: (st) => relay(ADDR.circle3009, transferVrs(ART.circle3009.abi, circleAuth), st.code),
  },
  {
    label: "ERC-3009, Circle v2.2 routing, `bytes` overload, wallet signature (ERC-1271)",
    applies: (st) => st.walletSigs,
    run: (st) =>
      relay(ADDR.circle3009, transferBytes(ART.circle3009.abi, placeholderSignature(circleAuth.digest)), st.code),
  },
  {
    label: "Permit2 `permitTransferFrom`, ECDSA signature",
    run: (st) => relay(ADDR.permit2, permit2Call(permit2EcdsaSig), st.code),
  },
  {
    label: "Permit2 `permitTransferFrom`, wallet signature (ERC-1271)",
    applies: (st) => st.walletSigs,
    run: (st) => relay(ADDR.permit2, permit2Call(placeholderSignature(permit2Digest)), st.code),
  },
];

const header = `| Path | ${PAYER_STATES.map((s) => s.label).join(" | ")} |`;
const rule = `|---|${PAYER_STATES.map(() => "---").join("|")}|`;
const rows = [];
for (const c of CASES) {
  const cells = [];
  for (const st of PAYER_STATES) cells.push(c.applies && !c.applies(st) ? "n/a" : await c.run(st));
  rows.push(`| ${c.label} | ${cells.join(" | ")} |`);
  console.log(`${c.label}\n  ${cells.join("  |  ")}`);
}

// ---------------------------------------------------------------------------------------------
// Gas: a valid signature from a plain EOA, recovered with a 3000 gas stipend and with all gas,
// on the devnet (EIP-8151 pricing) and on mainnet.

const gasRows = [];
const mainnetFixedGas = [{ address: ADDR.fixedGas, code: await runtimeCode(mainnet, ART.fixedGas) }];
for (const [fn, label] of [
  ["recoverWithStipend", "`staticcall(3000, 0x01, ...)`"],
  ["recoverWithAllGas", "`staticcall(gas(), 0x01, ...)`"],
]) {
  const data = encodeFunctionData({
    abi: ART.fixedGas.abi,
    functionName: fn,
    args: [permitDigest, permitSig.v, permitSig.r, permitSig.s],
  });
  const cells = [];
  for (const [client, overrides] of [
    [devnet, stateOverride(undefined)],
    [mainnet, mainnetFixedGas],
  ]) {
    const { data: ret } = await client.call({ to: ADDR.fixedGas, data, stateOverride: overrides });
    const [ok, size, signer] = decodeFunctionResult({ abi: ART.fixedGas.abi, functionName: fn, data: ret });
    cells.push(
      ok && isAddressEqual(signer, payer.address)
        ? "returns the signer"
        : `fails (success = ${ok}, returndatasize = ${size})`,
    );
  }
  gasRows.push(`| ${label}, valid signature, EOA signer | ${cells[0]} | ${cells[1]} |`);
}
console.log(`\n${gasRows.join("\n")}`);

// ---------------------------------------------------------------------------------------------
// Report

writeFileSync(
  "RESULTS.md",
  `# Results

| | |
|---|---|
| RPC | ${DEVNET_RPC} |
| Chain id | ${chainId} |
| Client | \`${clientVersion}\` |
| Block | ${blockNumber} |
| Run at | ${new Date().toISOString()} |

The relayer (\`${relayer.address}\`) is the sender of every call. The payer is \`${payer.address}\`.
"n/a" marks a combination where the payer cannot produce that input: only the PQ wallet accepts wallet
signatures and exposes \`vouchAndCall\`.

## Relayed signature paths

${header}
${rule}
${rows.join("\n")}

## \`ecrecover\` gas

| Call | Devnet (EIP-8151) | Mainnet |
|---|---|---|
${gasRows.join("\n")}
`,
);
console.log("\nWrote RESULTS.md");
