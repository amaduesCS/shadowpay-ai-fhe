# ShadowPay AI — Confidential FHE Agent Escrow & Sealed-Bid Task Settlement on BSC

> **BNB Chain Privacy Hackathon — Zama Track**
> Aligned with Zama's official *"payments for AI agents"* & *"sealed-bid"* privacy prompts.
> Built with **`@fhevm/solidity v0.14.9`**, **`@fhevm/forge v0.14.1`**, **`ZamaBscConfig`**, and **ERC-7984 (`cUSDC`)** on BNB Smart Chain.
>
> **Live Interactive FHE Demo**: https://shah-limon.github.io/devcrypto-hub/shadowpay/index.html

---

## Why Confidentiality Is Essential (Not Cosmetic)

Autonomous AI agents (x402 / MCP task routers, code-auditing swarms, GPU inference markets) read public mempools and contract storage continuously. On a standard transparent EVM escrow, confidentiality isn't a nice-to-have — **plaintext breaks the market**:

| Attack Vector | Plaintext EVM Escrow (Broken) | ShadowPay AI (`ShadowPayEscrow.sol` on Zama FHEVM) |
|---|---|---|
| **Budget Anchoring / Price Gouging** | Employer's max budget (`$500`) sits in calldata & storage; every worker quotes `$499.99`. | Employer locks an encrypted `euint64` reserve budget (`FHE.le` + `FHE.select` + `FHE.sub`). Workers never see the ceiling. |
| **Mempool Bid Sniping** | Rival agents read Worker B's `$380` bid and undercut by `$0.001` one block later. | Every bid is submitted as `externalEuint64` + input proof; leader updates run homomorphically (`FHE.lt`, `FHE.and`, `FHE.select`) in **O(1) FHE depth per bid**. |
| **Treasury Runway Exposure** | Public stablecoin balances reveal an AI org's remaining runway & burn rate. | Agent treasuries are encrypted `euint64` handles backed by **ERC-7984 (`cUSDCMock`)**, using branchless silent-zero overdraft guards. |
| **Clearing Price & Losing Bid Leakage** | Commit-reveal forces 2 rounds, leaks all losing bids, and allows reveal-griefing. | Single-round sealed bidding. Only `(bestBidder, hasValidWinner)` is revealed via Zama KMS (`FHE.checkSignatures`); **losing bids and even the winning clearing price remain permanently encrypted**. |

---

## Architecture

```mermaid
flowchart TD
    subgraph Agents["Autonomous AI Agents (MCP / x402)"]
        E["Employer AI Agent<br/>(Encrypted Budget & Treasury)"]
        W1["Worker Agent A<br/>(Sealed Bid: euint64)"]
        W2["Worker Agent B<br/>(Sealed Bid: euint64)"]
        W3["Worker Agent C<br/>(Sealed Bid: euint64)"]
    end

    subgraph BSC["BNB Smart Chain (ZamaBscConfig · Chain 97 / 56)"]
        T["ERC-7984 Settlement Token<br/>BSC Testnet cUSDCMock<br/>0xbD87...e78"]
        S["ShadowPayEscrow.sol<br/>• Confidential Treasuries (euint64)<br/>• O(1) Homomorphic Min-Bid Tracker<br/>• EIP-1153 Transient Reentrancy Guard"]
    end

    subgraph Zama["Zama FHEVM Infrastructure on BSC"]
        CP["FHE Coprocessor<br/>0x24f6...e08"]
        ACL["Zama ACL<br/>0x9Ada...c36"]
        KMS["KMS Verifier<br/>0x1F7C...dcB"]
    end

    E -- "1. setOperator + depositToTreasury(encAmount, proof)" --> S
    S -- "FHE.allowTransient + confidentialTransferFrom" --> T
    E -- "2. createTask(specHash, encMaxBudget, proof)" --> S
    W1 & W2 & W3 -- "3. submitSealedBid(taskId, encBid, proof)" --> S
    S <--> CP
    S <--> ACL
    S -- "4. closeBidding(): makePubliclyDecryptable(bestBidder, hasValidWinner)" --> KMS
    KMS -- "5. Threshold KMS Proof → finalizeWinnerSelection()" --> S
    W3 -- "6. submitDeliverable(taskId, deliverableHash)" --> S
    E -- "7. approveAndSettle(): FHE.add(winnerTreasury, encryptedPrice)" --> S
```

### Zero-Leakage Confidentiality Matrix

| On-Chain Variable | FHE Type | Who Can Decrypt (ACL) | Publicly Revealed? |
|---|---|---|---|
| `_treasuries[agent]` | `euint64` | Strictly `agent` + contract | **Never** |
| `task.maxBudget` | `euint64` | Strictly `employer` + contract | **Never** |
| `_bids[taskId][worker]` | `euint64` | Strictly `worker` + contract | **Never** (even after settlement!) |
| `task.escrowReserved` (clearing price) | `euint64` | `employer` (always) + `winner` (after award) | **Never** |
| `task.bestBidder` & `task.hasValidWinner` | `eaddress`, `ebool` | Contract only during bidding | **Only after `closeBidding()`** via Zama KMS `FHE.checkSignatures` |

---

## Core FHE Engineering Highlights

1. **O(1) Homomorphic Depth per Bid (Scales to Unlimited AI Bidders)**
   Rather than looping over `N` bids inside a single finalization transaction (which hits Zama's 5M per-tx HCU depth limit), `submitSealedBid()` updates the encrypted leader incrementally:
   ```solidity
   ebool nonZero = FHE.gt(bid, uint64(0));
   ebool withinBudget = FHE.le(bid, task.maxBudget);
   ebool isValid = FHE.and(nonZero, withinBudget);
   ebool beatsCurrent = FHE.or(FHE.not(task.hasValidWinner), FHE.lt(bid, task.bestBid));
   ebool isNewBest = FHE.and(isValid, beatsCurrent);

   task.bestBid = FHE.select(isNewBest, bid, task.bestBid);
   task.bestBidder = FHE.select(isNewBest, FHE.asEaddress(msg.sender), task.bestBidder);
   task.hasValidWinner = FHE.or(task.hasValidWinner, isNewBest);
   ```
   Strict `FHE.lt` guarantees earliest-bidder tie-breaking fairness, and `nonZero` blocks zero-bid spam.
2. **Real ERC-7984 Custody Accounting**
   Follows Zama & OpenZeppelin ERC-7984 security rules: pulls strictly from `msg.sender`, grants `FHE.allowTransient` to `settlementToken`, and credits ONLY the returned `transferred` handle (safely handling silent-zero transfers when a caller's token balance is insufficient).
3. **Zero-Leakage Unfunded-Employer Guard**
   If an employer attempts `createTask` with `maxBudget > treasury`, the contract never reverts (no balance oracle!); instead `lockedBudget` homomorphically becomes encrypted `0`, making `bid > 0 && bid <= 0` unsatisfiable so no phantom payout can ever occur.
4. **Timeout Escrow Safety**
   - `claimAfterReviewTimeout`: Winning agent auto-claims confidential escrow if the employer ghosts past `reviewWindow` (default 12h).
   - `reclaimOnWorkerTimeout`: Employer reclaims confidential escrow if the awarded agent fails to deliver within `deliveryWindow` (default 24h).

---

## Verified Foundry FHE Test Results (18 / 18 PASS)

Run locally with zero external network dependencies via `@fhevm/forge v0.14.1`:

```bash
cd contracts
forge soldeer install
forge test -vv
```

Exact verified output:

```text
Ran 18 tests for test/ShadowPayEscrow.t.sol:ShadowPayEscrowTest
[PASS] test_accessControlsAndValidationGuards() (gas: 2307435)
[PASS] test_allBidsExceedMaxBudget_NoValidWinnerAndFullRefund() (gas: 2875856)
[PASS] test_bscTestnetConstantsAndProtocolConfig() (gas: 19770)
[PASS] test_cancelBeforeBids_RefundsEscrowAndBlocksAfterFirstBid() (gas: 2777066)
[PASS] test_closeBiddingWithZeroBids_ImmediateRefundNoKmsNeeded() (gas: 1654421)
[PASS] test_confidentialTreasuryDepositAndWithdraw_ERC7984() (gas: 1322002)
[PASS] test_employerReclaimOnWorkerDeliveryTimeout() (gas: 2551652)
[PASS] test_erc7984SilentZeroDepositWhenTokenBalanceInsufficient() (gas: 764433)
[PASS] test_forgedKmsDecryptionProofReverts() (gas: 2896901)
[PASS] test_fullSealedBidLifecycle_LowestValidBidWinsAndSettlesConfidentially() (gas: 4372736)
[PASS] test_hcuBudgetWithinZamaProtocolLimits() (gas: 3184294)
Logs:
  createTask HCU tx / maxDepth: 366128 366000
  submitSealedBid HCU tx / maxDepth: 648034 282000
  finalizeWinnerSelection HCU tx / maxDepth: 324000 324000

[PASS] test_overdraftWithdrawSilentlyZeroesWithoutLeaking() (gas: 1309988)
[PASS] test_standaloneModeWithoutExternalToken() (gas: 2051294)
[PASS] test_strictConfidentialityACL_UnauthorizedDecryptionReverts() (gas: 2909131)
[PASS] test_tieBreaking_EarliestValidBidderWins() (gas: 3424706)
[PASS] test_unfundedEmployerTaskSilentlyLocksZeroAndProducesNoWinner() (gas: 2311064)
[PASS] test_workerAutoClaimAfterReviewTimeout() (gas: 2738452)
[PASS] test_zeroBidIsRejectedHomomorphically() (gas: 2877321)
Suite result: ok. 18 passed; 0 failed; 0 skipped; finished in 56.49ms (527.89ms CPU time)
```

### Measured Zama HCU Budgets

| Function | Transaction HCU | % of 20M Cap | Max Sequential Depth | % of 5M Depth Cap |
|---|---:|---:|---:|---:|
| `createTask` | `366,128` | `1.83%` | `366,000` | `7.32%` |
| `submitSealedBid` (per bid, O(1)) | `648,034` | `3.24%` | `282,000` | `5.64%` |
| `finalizeWinnerSelection` | `324,000` | `1.62%` | `324,000` | `6.48%` |

---

## BSC Testnet Deployment (Chain ID `97`)

`ShadowPayEscrow` inherits `ZamaBscConfig` (`@fhevm/solidity/config/ZamaConfig.sol`), automatically wiring Zama's official BNB Smart Chain coprocessor stack:

| Contract | BSC Testnet Address (Chain ID `97`) |
|---|---|
| **Zama BSC Testnet Registry** | `0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43` |
| **BSC Testnet `cUSDCMock` (ERC-7984)** | `0xbD875FBC6048461f703691793049Da082CeF9e78` |
| **Zama BSC Testnet ACL** | `0x9Adac873Ae2f737AF011f0778305Cff0B220ac36` |
| **Zama BSC Testnet Coprocessor** | `0x24f6bBCd97E2FE90E43cb9C32B89A9828d8Ece08` |
| **Zama BSC Testnet KMSVerifier** | `0x1F7CAD0c05fDED5F988683AdfDB4F242b310cdcB` |

### Deploy Command (Never Commit Private Keys!)

```bash
cd contracts

# 1. Export RPC & funded BSC Testnet deployer key (kept strictly in local shell / untracked .env)
export BSC_TESTNET_RPC_URL="https://data-seed-prebsc-1-s1.binance.org:8545/"
export DEPLOYER_PRIVATE_KEY="0xYOUR_TESTNET_PRIVATE_KEY"

# 2. Simulate first (dry-run)
forge script script/DeployShadowPay.s.sol:DeployShadowPay --rpc-url bsc_testnet

# 3. Broadcast to BSC Testnet (automatically binds cUSDCMock 0xbD87...e78 on chainId 97)
forge script script/DeployShadowPay.s.sol:DeployShadowPay \
  --rpc-url bsc_testnet \
  --broadcast \
  --verify
```

*(Optionally override `SETTLEMENT_TOKEN=0x0000000000000000000000000000000000000000` to deploy in standalone encrypted ledger mode.)*

---

## Interactive Web Demo

Open [`web/index.html`](web/index.html) directly in any browser or serve locally:

```bash
python3 -m http.server 8088 --directory web
# Open http://localhost:8088
```

Features:
- **Live ACL Perspective Switcher** (`Public Explorer`, `Employer Agent`, `Worker A/B/C`) demonstrating ciphertext handles vs ACL-authorized decryption.
- **Interactive 6-Step FHE Sealed-Bid Simulator** with presets (`Competitive`, `All Over-Budget`, `Tie-Break`, `Unfunded Employer`) and a **Forged KMS Proof Attack** simulation.
- **MetaMask BSC Testnet (Chain 97) Connect** + live `taskCount()` RPC reader + verified ABI/selector explorer.

---

## Repository Structure

```text
bnb-zama-agent-escrow/
├── README.md
├── .gitignore
├── contracts/
│   ├── foundry.toml
│   ├── remappings.txt
│   ├── soldeer.lock
│   ├── src/
│   │   ├── ShadowPayEscrow.sol          # Core Zama FHEVM confidential agent escrow
│   │   └── interfaces/
│   │       └── IERC7984.sol             # Minimal ERC-7984 confidential token interface
│   ├── test/
│   │   ├── ShadowPayEscrow.t.sol        # 18 comprehensive FHEVM + ACL + KMS + HCU tests
│   │   └── mocks/
│   │       └── MockConfidentialUSDC.sol # ERC-7984 test mock with silent-zero semantics
│   └── script/
│       └── DeployShadowPay.s.sol        # BSC Testnet & local deployment script
└── web/
    └── index.html                       # Self-contained interactive FHE demo & ABI explorer
```

## License

MIT
