# ShadowPay AI — Smart Contracts (`@fhevm/solidity v0.14.9`)

Foundry workspace for **ShadowPay AI — Confidential FHE Agent Escrow & Sealed-Bid Task Settlement on BSC**.
See the root [README.md](../README.md) for full architecture, privacy guarantees, and BSC Testnet deployment instructions.

## Quick Commands

```bash
forge soldeer install
forge test -vv
forge fmt --check
```

## BSC Testnet Deployment

```bash
export BSC_TESTNET_RPC_URL="https://data-seed-prebsc-1-s1.binance.org:8545/"
export DEPLOYER_PRIVATE_KEY="0xYOUR_KEY"
forge script script/DeployShadowPay.s.sol:DeployShadowPay --rpc-url bsc_testnet --broadcast --verify
```
