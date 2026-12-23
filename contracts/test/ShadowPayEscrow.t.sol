// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {TestFhevm} from "@fhevm/forge/TestFhevm.sol";
import {FhevmHCUMeter} from "@fhevm/forge/IFhevm.sol";
import {Plaintexts} from "@fhevm/forge/LibPlaintexts.sol";
import {console2} from "forge-std/console2.sol";
import {ebool, euint64, eaddress, externalEuint64} from "encrypted-types/EncryptedTypes.sol";
import {ShadowPayEscrow} from "../src/ShadowPayEscrow.sol";
import {MockConfidentialUSDC} from "./mocks/MockConfidentialUSDC.sol";

contract ShadowPayEscrowTest is TestFhevm {
    ShadowPayEscrow internal escrow;
    MockConfidentialUSDC internal cUsdc;
    address internal escrowAddr;

    Account internal employer;
    Account internal workerA;
    Account internal workerB;
    Account internal workerC;
    Account internal observer;

    uint64 internal constant USDC = 1_000_000; // 6 decimals
    bytes32 internal constant SPEC_HASH = keccak256("ipfs://QmShadowPayMCPTaskSpecV1");
    bytes32 internal constant DELIVERABLE_HASH = keccak256("ipfs://QmShadowPayDeliverableProofV1");

    function setUp() public override {
        super.setUp();
        cUsdc = new MockConfidentialUSDC();
        escrow = new ShadowPayEscrow(address(cUsdc));
        escrowAddr = address(escrow);

        employer = makeAccount("employer");
        workerA = makeAccount("workerA");
        workerB = makeAccount("workerB");
        workerC = makeAccount("workerC");
        observer = makeAccount("observer");
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _mintAndDeposit(Account memory agent, uint64 clearAmount) internal {
        cUsdc.mint(agent.addr, clearAmount);

        vm.prank(agent.addr);
        cUsdc.setOperator(escrowAddr, uint48(block.timestamp + 1 days));

        (externalEuint64 encAmt, bytes memory proof) = encryptUint64(clearAmount, escrowAddr, agent.addr);
        vm.prank(agent.addr);
        escrow.depositToTreasury(encAmt, proof);
    }

    function _createTask(Account memory emp, uint64 clearMaxBudget, uint64 bidDuration)
        internal
        returns (uint256 taskId)
    {
        (externalEuint64 encBudget, bytes memory proof) = encryptUint64(clearMaxBudget, escrowAddr, emp.addr);
        vm.prank(emp.addr);
        taskId = escrow.createTask(SPEC_HASH, bidDuration, 0, 0, encBudget, proof);
    }

    function _submitBid(uint256 taskId, Account memory worker, uint64 clearBid, string memory tag) internal {
        (externalEuint64 encBid, bytes memory proof) = encryptUint64(clearBid, escrowAddr, worker.addr);
        vm.prank(worker.addr);
        escrow.submitSealedBid(taskId, encBid, proof, keccak256(bytes(tag)));
    }

    function _closeAndFinalize(uint256 taskId) internal returns (address clearWinner, bool clearHasWinner) {
        escrow.closeBidding(taskId);
        (eaddress bestBidderHandle, ebool hasWinnerHandle) = escrow.getWinnerRevealHandles(taskId);

        (Plaintexts memory pt, bytes memory decryptionProof) =
            decryptPublicWithSignatures(eaddress.unwrap(bestBidderHandle), ebool.unwrap(hasWinnerHandle));

        clearWinner = pt.addressAt(0);
        clearHasWinner = pt.boolAt(1);

        escrow.finalizeWinnerSelection(taskId, clearWinner, clearHasWinner, decryptionProof);
    }

    // -------------------------------------------------------------------------
    // 1. Config & BSC Testnet Constants
    // -------------------------------------------------------------------------

    function test_bscTestnetConstantsAndProtocolConfig() public view {
        assertEq(escrow.ZAMA_BSC_TESTNET_REGISTRY(), 0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43);
        assertEq(escrow.BSC_TESTNET_CUSDC_MOCK(), 0xbD875FBC6048461f703691793049Da082CeF9e78);

        (address registry, address cUsdcMock, address activeToken, uint256 protocolId) = escrow.zamaBscConfigInfo();
        assertEq(registry, 0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43);
        assertEq(cUsdcMock, 0xbD875FBC6048461f703691793049Da082CeF9e78);
        assertEq(activeToken, address(cUsdc));
        assertEq(protocolId, type(uint256).max); // Local chainId 31337 protocolId
    }

    // -------------------------------------------------------------------------
    // 2. Confidential Agent Treasury (ERC-7984 Custody)
    // -------------------------------------------------------------------------

    function test_confidentialTreasuryDepositAndWithdraw_ERC7984() public {
        _mintAndDeposit(employer, 1_000 * USDC);

        uint64 treasuryBal = decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key);
        assertEq(treasuryBal, 1_000 * USDC);

        uint64 tokenBalAfterDeposit = decrypt(cUsdc.confidentialBalanceOf(employer.addr), address(cUsdc), employer.key);
        assertEq(tokenBalAfterDeposit, 0);

        // Partial withdrawal of 350 cUSDC
        (externalEuint64 encWithdraw, bytes memory proof) = encryptUint64(350 * USDC, escrowAddr, employer.addr);
        vm.prank(employer.addr);
        escrow.withdrawFromTreasury(encWithdraw, proof);

        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 650 * USDC);
        assertEq(decrypt(cUsdc.confidentialBalanceOf(employer.addr), address(cUsdc), employer.key), 350 * USDC);
    }

    function test_overdraftWithdrawSilentlyZeroesWithoutLeaking() public {
        _mintAndDeposit(employer, 200 * USDC);

        // Attempt to withdraw 500 cUSDC when only 200 cUSDC exists
        (externalEuint64 encOverdraft, bytes memory proof) = encryptUint64(500 * USDC, escrowAddr, employer.addr);
        vm.prank(employer.addr);
        escrow.withdrawFromTreasury(encOverdraft, proof);

        // Balance unchanged, token received is encrypted 0 (no revert / no balance leak)
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 200 * USDC);
        assertEq(decrypt(cUsdc.confidentialBalanceOf(employer.addr), address(cUsdc), employer.key), 0);
    }

    function test_erc7984SilentZeroDepositWhenTokenBalanceInsufficient() public {
        // Employer only holds 100 cUSDC in token contract
        cUsdc.mint(employer.addr, 100 * USDC);
        vm.prank(employer.addr);
        cUsdc.setOperator(escrowAddr, uint48(block.timestamp + 1 days));

        // Tries to deposit 500 cUSDC -> ERC-7984 transfers encrypted 0 -> escrow credits returned 0
        (externalEuint64 encAmt, bytes memory proof) = encryptUint64(500 * USDC, escrowAddr, employer.addr);
        vm.prank(employer.addr);
        escrow.depositToTreasury(encAmt, proof);

        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 0);
        assertEq(decrypt(cUsdc.confidentialBalanceOf(employer.addr), address(cUsdc), employer.key), 100 * USDC);
    }

    // -------------------------------------------------------------------------
    // 3. Full Sealed-Bid Lifecycle & Homomorphic Settlement
    // -------------------------------------------------------------------------

    function test_fullSealedBidLifecycle_LowestValidBidWinsAndSettlesConfidentially() public {
        // Employer funds treasury with 1,000 cUSDC and creates task with encrypted max budget 500 cUSDC
        _mintAndDeposit(employer, 1_000 * USDC);
        uint256 taskId = _createTask(employer, 500 * USDC, 1 hours);

        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 500 * USDC);
        assertEq(decrypt(escrow.getEncryptedMaxBudget(taskId), escrowAddr, employer.key), 500 * USDC);

        // Three AI worker agents submit competing sealed bids
        _submitBid(taskId, workerA, 650 * USDC, "workerA-over-budget"); // Exceeds 500 cUSDC ceiling
        _submitBid(taskId, workerB, 380 * USDC, "workerB-mid-quote"); // Valid
        _submitBid(taskId, workerC, 240 * USDC, "workerC-lowest-quote"); // Valid & lowest!

        assertEq(escrow.getTaskBidders(taskId).length, 3);
        assertEq(escrow.getTask(taskId).bidCount, 3);

        // Close bidding after deadline and finalize with KMS threshold signature proof
        vm.warp(block.timestamp + 1 hours + 1);
        (address winner, bool hasWinner) = _closeAndFinalize(taskId);

        assertTrue(hasWinner);
        assertEq(winner, workerC.addr);

        ShadowPayEscrow.TaskSummary memory summary = escrow.getTask(taskId);
        assertEq(uint8(summary.status), uint8(ShadowPayEscrow.TaskStatus.Awarded));
        assertEq(summary.winner, workerC.addr);

        // Employer immediately receives encrypted unused budget refund: 500 + (500 - 240) = 760 cUSDC
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 760 * USDC);

        // Escrow now holds strictly the encrypted winning price (240 cUSDC), readable by employer & winner
        assertEq(decrypt(escrow.getEncryptedEscrow(taskId), escrowAddr, employer.key), 240 * USDC);
        assertEq(decrypt(escrow.getEncryptedEscrow(taskId), escrowAddr, workerC.key), 240 * USDC);

        // Winning worker delivers result & employer settles confidentially
        vm.prank(workerC.addr);
        escrow.submitDeliverable(taskId, DELIVERABLE_HASH);
        assertEq(escrow.getTask(taskId).deliverableHash, DELIVERABLE_HASH);

        vm.prank(employer.addr);
        escrow.approveAndSettle(taskId);

        assertEq(uint8(escrow.getTask(taskId).status), uint8(ShadowPayEscrow.TaskStatus.Settled));
        assertEq(decrypt(escrow.confidentialTreasuryOf(workerC.addr), escrowAddr, workerC.key), 240 * USDC);
        assertEq(decrypt(escrow.getEncryptedEscrow(taskId), escrowAddr, employer.key), 0);

        // Worker C withdraws 240 cUSDC back to ERC-7984 wallet
        (externalEuint64 encOut, bytes memory outProof) = encryptUint64(240 * USDC, escrowAddr, workerC.addr);
        vm.prank(workerC.addr);
        escrow.withdrawFromTreasury(encOut, outProof);

        assertEq(decrypt(cUsdc.confidentialBalanceOf(workerC.addr), address(cUsdc), workerC.key), 240 * USDC);
        assertEq(decrypt(escrow.confidentialTreasuryOf(workerC.addr), escrowAddr, workerC.key), 0);
    }

    function externalDecryptUint64(euint64 handle, address contractAddr, uint256 userKey) external returns (uint64) {
        return decrypt(handle, contractAddr, userKey);
    }

    function externalDecryptPublicUint64(euint64 handle) external returns (uint64) {
        return decryptPublic(handle);
    }

    // -------------------------------------------------------------------------
    // 4. Strict ACL Privacy & Anti-Leak Verification
    // -------------------------------------------------------------------------

    function test_strictConfidentialityACL_UnauthorizedDecryptionReverts() public {
        _mintAndDeposit(employer, 1_000 * USDC);
        uint256 taskId = _createTask(employer, 400 * USDC, 1 hours);

        _submitBid(taskId, workerA, 350 * USDC, "workerA");
        _submitBid(taskId, workerB, 210 * USDC, "workerB");

        // Worker A CANNOT decrypt employer's max budget
        euint64 budgetHandle = escrow.getEncryptedMaxBudget(taskId);
        vm.expectRevert();
        this.externalDecryptUint64(budgetHandle, escrowAddr, workerA.key);

        // Worker B CANNOT decrypt Worker A's sealed bid
        euint64 workerABidHandle = escrow.getEncryptedBid(taskId, workerA.addr);
        vm.expectRevert();
        this.externalDecryptUint64(workerABidHandle, escrowAddr, workerB.key);

        // Employer CANNOT decrypt Worker A's losing bid
        vm.expectRevert();
        this.externalDecryptUint64(workerABidHandle, escrowAddr, employer.key);

        // Observer CANNOT decrypt employer's treasury balance
        euint64 empTreasury = escrow.confidentialTreasuryOf(employer.addr);
        vm.expectRevert();
        this.externalDecryptUint64(empTreasury, escrowAddr, observer.key);

        // Even AFTER auction finalizes, losing worker A CANNOT decrypt winning clearing price
        vm.warp(block.timestamp + 1 hours + 1);
        _closeAndFinalize(taskId);

        euint64 winningEscrowHandle = escrow.getEncryptedEscrow(taskId);
        vm.expectRevert();
        this.externalDecryptUint64(winningEscrowHandle, escrowAddr, workerA.key);

        // Winning clearing price is NEVER publicly decryptable!
        vm.expectRevert();
        this.externalDecryptPublicUint64(winningEscrowHandle);

        // Losing worker A can still privately audit their own losing bid
        assertEq(decrypt(workerABidHandle, escrowAddr, workerA.key), 350 * USDC);
    }

    // -------------------------------------------------------------------------
    // 5. KMS Proof Security & Anti-Forgery
    // -------------------------------------------------------------------------

    function test_forgedKmsDecryptionProofReverts() public {
        _mintAndDeposit(employer, 500 * USDC);
        uint256 taskId = _createTask(employer, 300 * USDC, 1 hours);
        _submitBid(taskId, workerA, 280 * USDC, "workerA");
        _submitBid(taskId, workerB, 150 * USDC, "workerB");

        vm.warp(block.timestamp + 1 hours + 1);
        escrow.closeBidding(taskId);

        (eaddress bestBidderHandle, ebool hasWinnerHandle) = escrow.getWinnerRevealHandles(taskId);
        (Plaintexts memory pt, bytes memory validProof) =
            decryptPublicWithSignatures(eaddress.unwrap(bestBidderHandle), ebool.unwrap(hasWinnerHandle));

        assertEq(pt.addressAt(0), workerB.addr);
        assertTrue(pt.boolAt(1));

        // Attacker attempts to swap winner from workerB to workerA with workerB's KMS proof
        vm.expectRevert();
        escrow.finalizeWinnerSelection(taskId, workerA.addr, true, validProof);

        // Attacker attempts empty proof
        vm.expectRevert();
        escrow.finalizeWinnerSelection(taskId, workerB.addr, true, "");

        // Legitimate call succeeds once
        escrow.finalizeWinnerSelection(taskId, workerB.addr, true, validProof);

        // Replay attempt reverts because stage advanced to Awarded
        vm.expectRevert(
            abi.encodeWithSelector(
                ShadowPayEscrow.InvalidStatus.selector,
                ShadowPayEscrow.TaskStatus.RevealingWinner,
                ShadowPayEscrow.TaskStatus.Awarded
            )
        );
        escrow.finalizeWinnerSelection(taskId, workerB.addr, true, validProof);
    }

    // -------------------------------------------------------------------------
    // 6. Auction Edge Cases (Over-Budget, Ties, Zero Bids, Unfunded Employer)
    // -------------------------------------------------------------------------

    function test_allBidsExceedMaxBudget_NoValidWinnerAndFullRefund() public {
        _mintAndDeposit(employer, 500 * USDC);
        uint256 taskId = _createTask(employer, 100 * USDC, 1 hours);

        _submitBid(taskId, workerA, 101 * USDC, "over-1");
        _submitBid(taskId, workerB, 250 * USDC, "over-2");

        vm.warp(block.timestamp + 1 hours + 1);
        (address winner, bool hasWinner) = _closeAndFinalize(taskId);

        assertFalse(hasWinner);
        assertEq(winner, address(0));
        assertEq(uint8(escrow.getTask(taskId).status), uint8(ShadowPayEscrow.TaskStatus.NoValidBids));
        // Full 100 cUSDC budget refunded to employer -> back to 500 cUSDC
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 500 * USDC);
    }

    function test_tieBreaking_EarliestValidBidderWins() public {
        _mintAndDeposit(employer, 500 * USDC);
        uint256 taskId = _createTask(employer, 300 * USDC, 1 hours);

        _submitBid(taskId, workerA, 200 * USDC, "first-200");
        _submitBid(taskId, workerB, 200 * USDC, "second-200");
        _submitBid(taskId, workerC, 250 * USDC, "higher-250");

        vm.warp(block.timestamp + 1 hours + 1);
        (address winner, bool hasWinner) = _closeAndFinalize(taskId);

        assertTrue(hasWinner);
        assertEq(winner, workerA.addr);
        assertEq(decrypt(escrow.getEncryptedEscrow(taskId), escrowAddr, workerA.key), 200 * USDC);
    }

    function test_zeroBidIsRejectedHomomorphically() public {
        _mintAndDeposit(employer, 500 * USDC);
        uint256 taskId = _createTask(employer, 200 * USDC, 1 hours);

        _submitBid(taskId, workerA, 0, "spam-zero");
        _submitBid(taskId, workerB, 180 * USDC, "valid-180");

        vm.warp(block.timestamp + 1 hours + 1);
        (address winner, bool hasWinner) = _closeAndFinalize(taskId);

        assertTrue(hasWinner);
        assertEq(winner, workerB.addr);
        assertEq(decrypt(escrow.getEncryptedEscrow(taskId), escrowAddr, workerB.key), 180 * USDC);
    }

    function test_unfundedEmployerTaskSilentlyLocksZeroAndProducesNoWinner() public {
        // Employer only has 100 cUSDC in treasury, tries to post a 500 cUSDC task
        _mintAndDeposit(employer, 100 * USDC);
        uint256 taskId = _createTask(employer, 500 * USDC, 1 hours);

        // No revert (no balance leak!), locked maxBudget silently became 0, treasury stays 100 cUSDC
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 100 * USDC);
        assertEq(decrypt(escrow.getEncryptedMaxBudget(taskId), escrowAddr, employer.key), 0);

        // Worker bids 50 cUSDC -> fails bid <= 0 -> no phantom payout possible!
        _submitBid(taskId, workerA, 50 * USDC, "workerA");

        vm.warp(block.timestamp + 1 hours + 1);
        (address winner, bool hasWinner) = _closeAndFinalize(taskId);

        assertFalse(hasWinner);
        assertEq(winner, address(0));
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 100 * USDC);
    }

    // -------------------------------------------------------------------------
    // 7. Cancellations & Timeout Protections
    // -------------------------------------------------------------------------

    function test_cancelBeforeBids_RefundsEscrowAndBlocksAfterFirstBid() public {
        _mintAndDeposit(employer, 400 * USDC);
        uint256 taskId1 = _createTask(employer, 150 * USDC, 1 hours);

        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 250 * USDC);

        vm.prank(employer.addr);
        escrow.cancelBeforeBids(taskId1);

        assertEq(uint8(escrow.getTask(taskId1).status), uint8(ShadowPayEscrow.TaskStatus.Cancelled));
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 400 * USDC);

        // Task 2 with a bid cannot be cancelled
        uint256 taskId2 = _createTask(employer, 150 * USDC, 1 hours);
        _submitBid(taskId2, workerA, 100 * USDC, "bid");

        vm.prank(employer.addr);
        vm.expectRevert(ShadowPayEscrow.CannotCancelWithBids.selector);
        escrow.cancelBeforeBids(taskId2);
    }

    function test_closeBiddingWithZeroBids_ImmediateRefundNoKmsNeeded() public {
        _mintAndDeposit(employer, 300 * USDC);
        uint256 taskId = _createTask(employer, 120 * USDC, 1 hours);

        vm.warp(block.timestamp + 1 hours + 1);
        escrow.closeBidding(taskId);

        assertEq(uint8(escrow.getTask(taskId).status), uint8(ShadowPayEscrow.TaskStatus.NoValidBids));
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 300 * USDC);
    }

    function test_workerAutoClaimAfterReviewTimeout() public {
        _mintAndDeposit(employer, 500 * USDC);
        uint256 taskId = _createTask(employer, 300 * USDC, 1 hours);
        _submitBid(taskId, workerA, 225 * USDC, "workerA");

        vm.warp(block.timestamp + 1 hours + 1);
        _closeAndFinalize(taskId);

        vm.prank(workerA.addr);
        escrow.submitDeliverable(taskId, DELIVERABLE_HASH);

        // Too early before 12h reviewWindow expires
        vm.prank(workerA.addr);
        vm.expectRevert(ShadowPayEscrow.WindowNotExpired.selector);
        escrow.claimAfterReviewTimeout(taskId);

        // After 12h reviewWindow, worker auto-claims confidential payout
        vm.warp(block.timestamp + 12 hours + 1);
        vm.prank(workerA.addr);
        escrow.claimAfterReviewTimeout(taskId);

        assertEq(uint8(escrow.getTask(taskId).status), uint8(ShadowPayEscrow.TaskStatus.Settled));
        assertEq(decrypt(escrow.confidentialTreasuryOf(workerA.addr), escrowAddr, workerA.key), 225 * USDC);
    }

    function test_employerReclaimOnWorkerDeliveryTimeout() public {
        _mintAndDeposit(employer, 500 * USDC);
        uint256 taskId = _createTask(employer, 300 * USDC, 1 hours);
        _submitBid(taskId, workerA, 200 * USDC, "workerA");

        vm.warp(block.timestamp + 1 hours + 1);
        _closeAndFinalize(taskId);
        // Employer treasury currently: 500 - 300 + 100 = 300 cUSDC (200 cUSDC in escrow)
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 300 * USDC);

        // Too early before 24h deliveryWindow expires
        vm.prank(employer.addr);
        vm.expectRevert(ShadowPayEscrow.WindowNotExpired.selector);
        escrow.reclaimOnWorkerTimeout(taskId);

        // Worker ghosts past 24h deliveryWindow -> employer reclaims full 200 cUSDC escrow
        vm.warp(block.timestamp + 24 hours + 1);
        vm.prank(employer.addr);
        escrow.reclaimOnWorkerTimeout(taskId);

        assertEq(uint8(escrow.getTask(taskId).status), uint8(ShadowPayEscrow.TaskStatus.Cancelled));
        assertEq(decrypt(escrow.confidentialTreasuryOf(employer.addr), escrowAddr, employer.key), 500 * USDC);
    }

    // -------------------------------------------------------------------------
    // 8. Access Control & Input Validation Guards
    // -------------------------------------------------------------------------

    function test_accessControlsAndValidationGuards() public {
        _mintAndDeposit(employer, 500 * USDC);
        uint256 taskId = _createTask(employer, 300 * USDC, 1 hours);

        // Employer cannot bid on own task
        (externalEuint64 encSelf, bytes memory selfProof) = encryptUint64(100 * USDC, escrowAddr, employer.addr);
        vm.prank(employer.addr);
        vm.expectRevert(ShadowPayEscrow.EmployerCannotBid.selector);
        escrow.submitSealedBid(taskId, encSelf, selfProof, keccak256("self"));

        // Duplicate bid rejected
        _submitBid(taskId, workerA, 200 * USDC, "first");
        (externalEuint64 encDup, bytes memory dupProof) = encryptUint64(150 * USDC, escrowAddr, workerA.addr);
        vm.prank(workerA.addr);
        vm.expectRevert(ShadowPayEscrow.AlreadyBid.selector);
        escrow.submitSealedBid(taskId, encDup, dupProof, keccak256("dup"));

        // Closing before deadline reverts
        vm.expectRevert(ShadowPayEscrow.BiddingStillOpen.selector);
        escrow.closeBidding(taskId);

        // Bidding after deadline reverts
        vm.warp(block.timestamp + 1 hours);
        (externalEuint64 encLate, bytes memory lateProof) = encryptUint64(100 * USDC, escrowAddr, workerB.addr);
        vm.prank(workerB.addr);
        vm.expectRevert(ShadowPayEscrow.BiddingClosed.selector);
        escrow.submitSealedBid(taskId, encLate, lateProof, keccak256("late"));

        // Finalize -> workerA wins -> workerB cannot submit deliverable
        _closeAndFinalize(taskId);
        vm.prank(workerB.addr);
        vm.expectRevert(ShadowPayEscrow.UnauthorizedCaller.selector);
        escrow.submitDeliverable(taskId, DELIVERABLE_HASH);
    }

    // -------------------------------------------------------------------------
    // 9. Standalone Mode (address(0) settlement token) & HCU Metering
    // -------------------------------------------------------------------------

    function test_standaloneModeWithoutExternalToken() public {
        ShadowPayEscrow standalone = new ShadowPayEscrow(address(0));
        address saAddr = address(standalone);

        (externalEuint64 encDep, bytes memory depProof) = encryptUint64(800 * USDC, saAddr, employer.addr);
        vm.prank(employer.addr);
        standalone.depositToTreasury(encDep, depProof);

        (externalEuint64 encBudget, bytes memory budProof) = encryptUint64(300 * USDC, saAddr, employer.addr);
        vm.prank(employer.addr);
        uint256 taskId = standalone.createTask(SPEC_HASH, 1 hours, 0, 0, encBudget, budProof);

        (externalEuint64 encBid, bytes memory bidProof) = encryptUint64(175 * USDC, saAddr, workerA.addr);
        vm.prank(workerA.addr);
        standalone.submitSealedBid(taskId, encBid, bidProof, keccak256("standalone-bid"));

        vm.warp(block.timestamp + 1 hours + 1);
        standalone.closeBidding(taskId);
        (eaddress bestBidderHandle, ebool hasWinnerHandle) = standalone.getWinnerRevealHandles(taskId);
        (Plaintexts memory pt, bytes memory kmProof) =
            decryptPublicWithSignatures(eaddress.unwrap(bestBidderHandle), ebool.unwrap(hasWinnerHandle));
        standalone.finalizeWinnerSelection(taskId, pt.addressAt(0), pt.boolAt(1), kmProof);

        vm.prank(employer.addr);
        standalone.approveAndSettle(taskId);

        assertEq(decrypt(standalone.confidentialTreasuryOf(workerA.addr), saAddr, workerA.key), 175 * USDC);
        assertEq(decrypt(standalone.confidentialTreasuryOf(employer.addr), saAddr, employer.key), 625 * USDC);
    }

    function test_hcuBudgetWithinZamaProtocolLimits() public {
        _mintAndDeposit(employer, 1_000 * USDC);

        // Measure HCU of createTask
        (externalEuint64 encBudget, bytes memory budProof) = encryptUint64(500 * USDC, escrowAddr, employer.addr);
        resetHCU();
        vm.prank(employer.addr);
        uint256 taskId = escrow.createTask(SPEC_HASH, 1 hours, 0, 0, encBudget, budProof);
        FhevmHCUMeter memory createHcu = lastHCU();
        console2.log("createTask HCU tx / maxDepth:", createHcu.transaction, createHcu.maxHandle);
        assertLt(createHcu.transaction, 20_000_000);
        assertLt(createHcu.maxHandle, 5_000_000);

        // Measure O(1) HCU of submitSealedBid
        (externalEuint64 encBid, bytes memory bidProof) = encryptUint64(250 * USDC, escrowAddr, workerA.addr);
        resetHCU();
        vm.prank(workerA.addr);
        escrow.submitSealedBid(taskId, encBid, bidProof, keccak256("hcu-bid"));
        FhevmHCUMeter memory bidHcu = lastHCU();
        console2.log("submitSealedBid HCU tx / maxDepth:", bidHcu.transaction, bidHcu.maxHandle);
        assertLt(bidHcu.transaction, 20_000_000);
        assertLt(bidHcu.maxHandle, 5_000_000);

        // Measure HCU of finalizeWinnerSelection
        vm.warp(block.timestamp + 1 hours + 1);
        escrow.closeBidding(taskId);
        (eaddress bestBidderHandle, ebool hasWinnerHandle) = escrow.getWinnerRevealHandles(taskId);
        (Plaintexts memory pt, bytes memory kmProof) =
            decryptPublicWithSignatures(eaddress.unwrap(bestBidderHandle), ebool.unwrap(hasWinnerHandle));
        resetHCU();
        escrow.finalizeWinnerSelection(taskId, pt.addressAt(0), pt.boolAt(1), kmProof);
        FhevmHCUMeter memory finHcu = lastHCU();
        console2.log("finalizeWinnerSelection HCU tx / maxDepth:", finHcu.transaction, finHcu.maxHandle);
        assertLt(finHcu.transaction, 20_000_000);
        assertLt(finHcu.maxHandle, 5_000_000);
    }
}
