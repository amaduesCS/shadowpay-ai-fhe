// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Script, console2} from "forge-std/Script.sol";
import {ShadowPayEscrow} from "../src/ShadowPayEscrow.sol";

/// @title DeployShadowPay
/// @notice Deploys `ShadowPayEscrow` on BNB Smart Chain Testnet (chainId = 97) or local Anvil (31337).
/// @dev Reads `DEPLOYER_PRIVATE_KEY` and optional `SETTLEMENT_TOKEN` from environment variables.
///      Defaults `SETTLEMENT_TOKEN` to Zama's BSC Testnet `cUSDCMock` (`0xbD875FBC6048461f703691793049Da082CeF9e78`)
///      when running on BSC Testnet (chainId = 97), or `address(0)` standalone mode on local devnet.
///
///      Usage (BSC Testnet):
///        DEPLOYER_PRIVATE_KEY=0x... forge script script/DeployShadowPay.s.sol:DeployShadowPay \
///          --rpc-url bsc_testnet --broadcast --verify
contract DeployShadowPay is Script {
    address internal constant BSC_TESTNET_CUSDC_MOCK = 0xbD875FBC6048461f703691793049Da082CeF9e78;

    function run() external returns (ShadowPayEscrow deployed) {
        uint256 deployerKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        address defaultToken = block.chainid == 97 ? BSC_TESTNET_CUSDC_MOCK : address(0);
        address settlementToken = vm.envOr("SETTLEMENT_TOKEN", defaultToken);

        console2.log("=== ShadowPay AI Deployment ===");
        console2.log("Chain ID:                 ", block.chainid);
        console2.log("Deployer:                 ", vm.addr(deployerKey));
        console2.log("Settlement Token (ERC7984):", settlementToken);

        vm.startBroadcast(deployerKey);
        deployed = new ShadowPayEscrow(settlementToken);
        vm.stopBroadcast();

        (address registry, address cUsdcMock, address activeToken, uint256 protocolId) = deployed.zamaBscConfigInfo();
        console2.log("ShadowPayEscrow deployed: ", address(deployed));
        console2.log("Zama BSC Registry:        ", registry);
        console2.log("BSC Testnet cUSDCMock:    ", cUsdcMock);
        console2.log("Active Settlement Token:  ", activeToken);
        console2.log("Zama Protocol ID:         ", protocolId);
    }
}
