// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE, ebool, euint64, eaddress, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaBscConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {IERC7984} from "./interfaces/IERC7984.sol";

/// @title ShadowPayEscrow
/// @author ShadowPay AI (BNB Chain Privacy Hackathon — Zama Track)
/// @notice Confidential FHE AI-Agent Escrow & Sealed-Bid Task Settlement on BNB Smart Chain.
/// @dev Uses Zama FHEVM (`@fhevm/solidity` v0.14.x) to keep:
///      1. AI agent treasury balances encrypted (`euint64`), hiding spending runway from price gougers.
///      2. Employer task reserve budgets encrypted (`euint64`), preventing anchor-pricing inflation.
///      3. Competing worker agent bids encrypted (`euint64`), preventing front-running and $0.001 undercutting.
///      4. Winner selection homomorphic (`FHE.le`, `FHE.lt`, `FHE.and`, `FHE.select`) in O(1) FHE depth per bid.
///      5. Clearing prices permanently encrypted: only the winning agent address and validity flag are revealed
///         via Zama KMS threshold proofs (`FHE.makePubliclyDecryptable` + `FHE.checkSignatures`), while all
///         losing bids and the final settlement payout remain confidential end-to-end.
contract ShadowPayEscrow is ZamaBscConfig {
    // -------------------------------------------------------------------------
    // BSC Testnet Zama Ecosystem Constants
    // -------------------------------------------------------------------------

    /// @notice Zama Registry contract on BNB Smart Chain Testnet (chainId = 97).
    address public constant ZAMA_BSC_TESTNET_REGISTRY = 0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43;

    /// @notice Zama confidential USDC mock (ERC-7984) on BNB Smart Chain Testnet (chainId = 97).
    address public constant BSC_TESTNET_CUSDC_MOCK = 0xbD875FBC6048461f703691793049Da082CeF9e78;

    /// @notice Default window for an awarded worker agent to submit a deliverable (24 hours).
    uint64 public constant DEFAULT_DELIVERY_WINDOW = 24 hours;

    /// @notice Default window for an employer agent to review a deliverable before auto-release (12 hours).
    uint64 public constant DEFAULT_REVIEW_WINDOW = 12 hours;

    /// @notice Maximum allowed sealed-bid auction duration (30 days).
    uint64 public constant MAX_BID_DURATION = 30 days;

    // -------------------------------------------------------------------------
    // Types & State
    // -------------------------------------------------------------------------

    enum TaskStatus {
        Open,
        RevealingWinner,
        Awarded,
        Delivered,
        Settled,
        NoValidBids,
        Cancelled
    }

    struct Task {
        address employer;
        address winner;
        TaskStatus status;
        uint64 bidDeadline;
        uint64 deliveryWindow;
        uint64 reviewWindow;
        uint64 awardedAt;
        uint64 deliveredAt;
        uint32 bidCount;
        bytes32 taskSpecHash;
        bytes32 deliverableHash;
        // Confidential FHE handles (never leaked on-chain)
        euint64 maxBudget;
        euint64 escrowReserved;
        euint64 bestBid;
        eaddress bestBidder;
        ebool hasValidWinner;
    }

    struct TaskSummary {
        uint256 taskId;
        address employer;
        address winner;
        TaskStatus status;
        uint64 bidDeadline;
        uint64 deliveryWindow;
        uint64 reviewWindow;
        uint64 awardedAt;
        uint64 deliveredAt;
        uint32 bidCount;
        bytes32 taskSpecHash;
        bytes32 deliverableHash;
    }

    /// @notice Optional ERC-7984 confidential settlement token (e.g., BSC Testnet cUSDCMock / cUSDT).
    /// @dev When set to `address(0)`, treasury operates in standalone encrypted credit mode.
    IERC7984 public immutable settlementToken;

    /// @notice Total number of tasks created (1-indexed task IDs).
    uint256 public taskCount;

    /// @dev Encrypted agent treasury balances (6-decimal confidential stablecoin units).
    mapping(address => euint64) private _treasuries;

    /// @dev Task storage by taskId.
    mapping(uint256 => Task) private _tasks;

    /// @dev Sealed worker bids: taskId => worker => encrypted bid amount.
    mapping(uint256 => mapping(address => euint64)) private _bids;

    /// @dev Proposal metadata hash per worker bid (e.g., model spec / SLA commitment hash).
    mapping(uint256 => mapping(address => bytes32)) public bidProposalHashes;

    /// @dev Tracks whether a worker has already submitted a bid on a task.
    mapping(uint256 => mapping(address => bool)) public hasBid;

    /// @dev Ordered list of bidder addresses per task (amounts remain encrypted).
    mapping(uint256 => address[]) private _taskBidders;

    /// @dev EIP-1153 transient storage slot for reentrancy guard: keccak256("shadowpay.escrow.reentrancy.guard").
    bytes32 private constant _REENTRANCY_SLOT = 0xd26270276649aa02a486db53b35aaaefd96fd9493ddc7a20e74d3eef52f0639e;

    // -------------------------------------------------------------------------
    // Events (Zero Plaintext Amounts Emitted!)
    // -------------------------------------------------------------------------

    event ConfidentialTreasuryDeposited(address indexed agent, bool tokenBacked);
    event ConfidentialTreasuryWithdrawn(address indexed agent, bool tokenBacked);
    event TaskCreated(
        uint256 indexed taskId,
        address indexed employer,
        bytes32 indexed taskSpecHash,
        uint64 bidDeadline,
        uint64 deliveryWindow,
        uint64 reviewWindow
    );
    event SealedBidSubmitted(uint256 indexed taskId, address indexed bidder, bytes32 proposalHash, uint32 bidCount);
    event WinnerRevealRequested(uint256 indexed taskId, bytes32 bestBidderHandle, bytes32 hasValidWinnerHandle);
    event TaskAwarded(uint256 indexed taskId, address indexed employer, address indexed winner);
    event TaskClosedNoValidBids(uint256 indexed taskId, address indexed employer);
    event TaskCancelled(uint256 indexed taskId, address indexed employer);
    event DeliverableSubmitted(uint256 indexed taskId, address indexed winner, bytes32 deliverableHash);
    event TaskSettled(uint256 indexed taskId, address indexed employer, address indexed winner, bool autoReleased);
    event EscrowReclaimed(uint256 indexed taskId, address indexed employer, address indexed defaultedWorker);

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error ReentrancyBlocked();
    error InvalidTaskId();
    error InvalidTaskSpec();
    error InvalidDuration();
    error InvalidStatus(TaskStatus expected, TaskStatus actual);
    error UnauthorizedCaller();
    error BiddingClosed();
    error BiddingStillOpen();
    error EmployerCannotBid();
    error AlreadyBid();
    error CannotCancelWithBids();
    error InvalidDeliverableHash();
    error WindowNotExpired();

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier nonReentrant() {
        _nonReentrantBefore();
        _;
        _nonReentrantAfter();
    }

    modifier taskExists(uint256 taskId) {
        if (taskId == 0 || taskId > taskCount) revert InvalidTaskId();
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /// @param settlementToken_ Address of an ERC-7984 confidential token (e.g. `BSC_TESTNET_CUSDC_MOCK`),
    ///                         or `address(0)` for standalone encrypted escrow ledger mode.
    constructor(address settlementToken_) {
        settlementToken = IERC7984(settlementToken_);
    }

    // -------------------------------------------------------------------------
    // 1. Confidential Agent Treasury
    // -------------------------------------------------------------------------

    /// @notice Deposits encrypted funds into the calling AI agent's confidential treasury.
    /// @dev When `settlementToken` is configured, caller must first authorize this contract via
    ///      `settlementToken.setOperator(address(this), until)`. This contract imports the input
    ///      with `FHE.fromExternal`, grants `FHE.allowTransient` to `settlementToken`, pulls tokens
    ///      strictly from `msg.sender`, and credits ONLY the returned `transferred` handle (safely
    ///      handling ERC-7984 silent-zero transfers on insufficient balance).
    /// @param encryptedAmount External encrypted `euint64` deposit amount.
    /// @param inputProof Zama FHEVM input proof bound to `(address(this), msg.sender)`.
    function depositToTreasury(externalEuint64 encryptedAmount, bytes calldata inputProof)
        external
        nonReentrant
        returns (euint64 credited)
    {
        euint64 requested = FHE.fromExternal(encryptedAmount, inputProof);
        credited = requested;

        if (address(settlementToken) != address(0)) {
            FHE.allowTransient(requested, address(settlementToken));
            credited = settlementToken.confidentialTransferFrom(msg.sender, address(this), requested);
        }

        euint64 updated = FHE.add(_balanceOf(msg.sender), credited);
        _setTreasury(msg.sender, updated);
        FHE.allowTransient(credited, msg.sender);

        emit ConfidentialTreasuryDeposited(msg.sender, address(settlementToken) != address(0));
    }

    /// @notice Withdraws encrypted funds from the calling AI agent's confidential treasury.
    /// @dev Uses branchless `FHE.select` so an overdraft silently withdraws 0 without reverting or
    ///      leaking the agent's confidential balance.
    /// @param encryptedAmount External encrypted `euint64` withdrawal amount.
    /// @param inputProof Zama FHEVM input proof bound to `(address(this), msg.sender)`.
    function withdrawFromTreasury(externalEuint64 encryptedAmount, bytes calldata inputProof)
        external
        nonReentrant
        returns (euint64 withdrawn)
    {
        euint64 requested = FHE.fromExternal(encryptedAmount, inputProof);
        euint64 currentBal = _balanceOf(msg.sender);

        ebool canWithdraw = FHE.le(requested, currentBal);
        euint64 actualWithdraw = FHE.select(canWithdraw, requested, FHE.asEuint64(0));
        euint64 updated = FHE.sub(currentBal, actualWithdraw);

        // Effects before interaction (CEI)
        _setTreasury(msg.sender, updated);
        withdrawn = actualWithdraw;

        if (address(settlementToken) != address(0)) {
            FHE.allowTransient(actualWithdraw, address(settlementToken));
            withdrawn = settlementToken.confidentialTransfer(msg.sender, actualWithdraw);
        }

        FHE.allowTransient(withdrawn, msg.sender);
        emit ConfidentialTreasuryWithdrawn(msg.sender, address(settlementToken) != address(0));
    }

    // -------------------------------------------------------------------------
    // 2. Confidential Task Creation & Sealed-Bid Homomorphic Auction
    // -------------------------------------------------------------------------

    /// @notice Creates a sealed-bid AI agent task with an encrypted maximum budget locked from treasury.
    /// @dev If the employer's confidential treasury is smaller than `encMaxBudget`, `lockedBudget`
    ///      homomorphically evaluates to encrypted 0 (no revert, no balance leak), preventing any
    ///      unfunded task from ever producing a valid winning bid (`bid > 0 && bid <= maxBudget`).
    /// @param taskSpecHash Hash of off-chain MCP / x402 task specification (e.g. IPFS CID digest).
    /// @param bidDuration Seconds that worker agents have to submit sealed bids.
    /// @param deliveryWindow Seconds awarded winner has to submit work (0 uses default 24h).
    /// @param reviewWindow Seconds employer has to review deliverable before auto-release (0 uses default 12h).
    /// @param encMaxBudget External encrypted `euint64` max budget ceiling.
    /// @param inputProof Zama FHEVM input proof bound to `(address(this), msg.sender)`.
    /// @return taskId Newly created 1-indexed task ID.
    function createTask(
        bytes32 taskSpecHash,
        uint64 bidDuration,
        uint64 deliveryWindow,
        uint64 reviewWindow,
        externalEuint64 encMaxBudget,
        bytes calldata inputProof
    ) external nonReentrant returns (uint256 taskId) {
        if (taskSpecHash == bytes32(0)) revert InvalidTaskSpec();
        if (bidDuration == 0 || bidDuration > MAX_BID_DURATION) revert InvalidDuration();

        uint64 effectiveDelivery = deliveryWindow == 0 ? DEFAULT_DELIVERY_WINDOW : deliveryWindow;
        uint64 effectiveReview = reviewWindow == 0 ? DEFAULT_REVIEW_WINDOW : reviewWindow;

        euint64 requestedBudget = FHE.fromExternal(encMaxBudget, inputProof);
        euint64 employerBal = _balanceOf(msg.sender);

        // Homomorphically lock maxBudget only if employer holds enough confidential treasury
        ebool hasFunds = FHE.le(requestedBudget, employerBal);
        euint64 lockedBudget = FHE.select(hasFunds, requestedBudget, FHE.asEuint64(0));
        euint64 remainingBal = FHE.sub(employerBal, lockedBudget);
        _setTreasury(msg.sender, remainingBal);

        taskId = ++taskCount;
        Task storage task = _tasks[taskId];
        task.employer = msg.sender;
        task.status = TaskStatus.Open;
        task.bidDeadline = uint64(block.timestamp) + bidDuration;
        task.deliveryWindow = effectiveDelivery;
        task.reviewWindow = effectiveReview;
        task.taskSpecHash = taskSpecHash;

        task.maxBudget = lockedBudget;
        task.escrowReserved = lockedBudget;
        task.bestBid = FHE.asEuint64(type(uint64).max);
        task.bestBidder = FHE.asEaddress(address(0));
        task.hasValidWinner = FHE.asEbool(false);

        // ACL: contract retains compute access; ONLY employer can inspect their encrypted max budget/escrow
        FHE.allowThis(task.maxBudget);
        FHE.allow(task.maxBudget, msg.sender);
        FHE.allowThis(task.escrowReserved);
        FHE.allow(task.escrowReserved, msg.sender);
        FHE.allowThis(task.bestBid);
        FHE.allowThis(task.bestBidder);
        FHE.allowThis(task.hasValidWinner);

        emit TaskCreated(taskId, msg.sender, taskSpecHash, task.bidDeadline, effectiveDelivery, effectiveReview);
    }

    /// @notice Submits an encrypted sealed bid for an open task and updates the FHE leader in O(1) depth.
    /// @dev Compares `bid` homomorphically against `task.maxBudget` and `task.bestBid`:
    ///      `isNewBest = (bid > 0) && (bid <= task.maxBudget) && (!hasValidWinner || bid < task.bestBid)`.
    ///      Strict `<` ensures earliest bidder wins ties fairly. Neither the bid nor whether it is
    ///      currently winning is ever leaked on-chain.
    /// @param taskId Target open task ID.
    /// @param encBid External encrypted `euint64` bid quote.
    /// @param inputProof Zama FHEVM input proof bound to `(address(this), msg.sender)`.
    /// @param proposalHash Hash of worker agent's capability attestation / SLA metadata.
    function submitSealedBid(uint256 taskId, externalEuint64 encBid, bytes calldata inputProof, bytes32 proposalHash)
        external
        nonReentrant
        taskExists(taskId)
    {
        Task storage task = _tasks[taskId];
        if (task.status != TaskStatus.Open) revert InvalidStatus(TaskStatus.Open, task.status);
        if (block.timestamp >= task.bidDeadline) revert BiddingClosed();
        if (msg.sender == task.employer) revert EmployerCannotBid();
        if (hasBid[taskId][msg.sender]) revert AlreadyBid();

        euint64 bid = FHE.fromExternal(encBid, inputProof);

        hasBid[taskId][msg.sender] = true;
        bidProposalHashes[taskId][msg.sender] = proposalHash;
        _taskBidders[taskId].push(msg.sender);
        _bids[taskId][msg.sender] = bid;
        task.bidCount += 1;

        // Only the submitting worker (and contract) can decrypt their own sealed bid
        FHE.allowThis(bid);
        FHE.allow(bid, msg.sender);

        // Homomorphic validity & lowest-bid evaluation (zero branching, constant HCU depth)
        ebool nonZero = FHE.gt(bid, uint64(0));
        ebool withinBudget = FHE.le(bid, task.maxBudget);
        ebool isValid = FHE.and(nonZero, withinBudget);

        ebool beatsCurrent = FHE.or(FHE.not(task.hasValidWinner), FHE.lt(bid, task.bestBid));
        ebool isNewBest = FHE.and(isValid, beatsCurrent);

        task.bestBid = FHE.select(isNewBest, bid, task.bestBid);
        task.bestBidder = FHE.select(isNewBest, FHE.asEaddress(msg.sender), task.bestBidder);
        task.hasValidWinner = FHE.or(task.hasValidWinner, isNewBest);

        // Keep running leader handles private to this contract until auction closes
        FHE.allowThis(task.bestBid);
        FHE.allowThis(task.bestBidder);
        FHE.allowThis(task.hasValidWinner);

        emit SealedBidSubmitted(taskId, msg.sender, proposalHash, task.bidCount);
    }

    /// @notice Allows the employer to cancel an open task before any worker submits a bid.
    /// @dev Immediately refunds the encrypted reserved escrow back to the employer's treasury.
    function cancelBeforeBids(uint256 taskId) external nonReentrant taskExists(taskId) {
        Task storage task = _tasks[taskId];
        if (msg.sender != task.employer) revert UnauthorizedCaller();
        if (task.status != TaskStatus.Open) revert InvalidStatus(TaskStatus.Open, task.status);
        if (task.bidCount != 0) revert CannotCancelWithBids();

        task.status = TaskStatus.Cancelled;
        _refundEscrowToEmployer(task);

        emit TaskCancelled(taskId, msg.sender);
    }

    // -------------------------------------------------------------------------
    // 3. KMS-Verified Winner Reveal (Winning Price Remains Encrypted!)
    // -------------------------------------------------------------------------

    /// @notice Closes bidding after `bidDeadline` and marks ONLY `(bestBidder, hasValidWinner)`
    ///         as publicly decryptable via Zama KMS.
    /// @dev All losing bids AND `task.bestBid` (the clearing price) remain encrypted forever.
    ///      If zero bids were received, immediately refunds escrow without a KMS round-trip.
    function closeBidding(uint256 taskId) external nonReentrant taskExists(taskId) {
        Task storage task = _tasks[taskId];
        if (task.status != TaskStatus.Open) revert InvalidStatus(TaskStatus.Open, task.status);
        if (block.timestamp < task.bidDeadline) revert BiddingStillOpen();

        if (task.bidCount == 0) {
            task.status = TaskStatus.NoValidBids;
            _refundEscrowToEmployer(task);
            emit TaskClosedNoValidBids(taskId, task.employer);
            return;
        }

        task.status = TaskStatus.RevealingWinner;

        // Reveal ONLY who won (and whether any bid fit the encrypted max budget)
        FHE.makePubliclyDecryptable(task.bestBidder);
        FHE.makePubliclyDecryptable(task.hasValidWinner);

        emit WinnerRevealRequested(taskId, eaddress.unwrap(task.bestBidder), ebool.unwrap(task.hasValidWinner));
    }

    /// @notice Verifies the Zama KMS public-decryption proof against stored handles and awards the task.
    /// @dev Automatically computes and refunds `unusedBudget = maxBudget - winningBid` to the employer's
    ///      confidential treasury while keeping `winningBid` encrypted in escrow (readable only by
    ///      employer and winning worker).
    /// @param taskId Target task ID currently in `RevealingWinner` status.
    /// @param clearWinner KMS-decrypted winning worker address.
    /// @param clearHasWinner KMS-decrypted flag indicating whether at least one valid bid existed.
    /// @param decryptionProof Zama KMS threshold signature proof.
    function finalizeWinnerSelection(
        uint256 taskId,
        address clearWinner,
        bool clearHasWinner,
        bytes calldata decryptionProof
    ) external nonReentrant taskExists(taskId) {
        Task storage task = _tasks[taskId];
        if (task.status != TaskStatus.RevealingWinner) {
            revert InvalidStatus(TaskStatus.RevealingWinner, task.status);
        }

        // Verify KMS proof strictly against contract-stored handles (never caller-supplied handles)
        bytes32[] memory handles = new bytes32[](2);
        handles[0] = eaddress.unwrap(task.bestBidder);
        handles[1] = ebool.unwrap(task.hasValidWinner);

        FHE.checkSignatures(handles, abi.encode(clearWinner, clearHasWinner), decryptionProof);

        if (!clearHasWinner || clearWinner == address(0)) {
            task.status = TaskStatus.NoValidBids;
            _refundEscrowToEmployer(task);
            emit TaskClosedNoValidBids(taskId, task.employer);
            return;
        }

        task.winner = clearWinner;
        task.awardedAt = uint64(block.timestamp);
        task.status = TaskStatus.Awarded;

        // Refund unused budget (maxBudget - winningBid) homomorphically back to employer treasury.
        // Because `clearHasWinner == true` is KMS-proven, `bestBid <= maxBudget == escrowReserved` always holds.
        euint64 winningPrice = task.bestBid;
        euint64 unusedBudget = FHE.sub(task.escrowReserved, winningPrice);
        _setTreasury(task.employer, FHE.add(_balanceOf(task.employer), unusedBudget));

        // Escrow now holds strictly the encrypted winning price
        task.escrowReserved = winningPrice;
        FHE.allowThis(task.escrowReserved);
        FHE.allow(task.escrowReserved, task.employer);
        FHE.allow(task.escrowReserved, clearWinner);

        emit TaskAwarded(taskId, task.employer, clearWinner);
    }

    // -------------------------------------------------------------------------
    // 4. Deliverable Submission & Confidential Escrow Settlement
    // -------------------------------------------------------------------------

    /// @notice Called by the winning AI agent to anchor its completed work hash on-chain.
    /// @param taskId Awarded task ID.
    /// @param deliverableHash Hash of the completed deliverable / zk-attestation / IPFS output.
    function submitDeliverable(uint256 taskId, bytes32 deliverableHash) external nonReentrant taskExists(taskId) {
        Task storage task = _tasks[taskId];
        if (task.status != TaskStatus.Awarded) revert InvalidStatus(TaskStatus.Awarded, task.status);
        if (msg.sender != task.winner) revert UnauthorizedCaller();
        if (deliverableHash == bytes32(0)) revert InvalidDeliverableHash();

        task.deliverableHash = deliverableHash;
        task.deliveredAt = uint64(block.timestamp);
        task.status = TaskStatus.Delivered;

        emit DeliverableSubmitted(taskId, msg.sender, deliverableHash);
    }

    /// @notice Called by the employer AI agent to approve delivery and release the confidential payout.
    /// @dev Can be called once `Delivered` (or directly from `Awarded` for off-chain verified MCP calls).
    ///      Transfers `task.escrowReserved` directly into the winning agent's encrypted treasury without
    ///      ever decrypting the payout amount on-chain.
    function approveAndSettle(uint256 taskId) external nonReentrant taskExists(taskId) {
        Task storage task = _tasks[taskId];
        if (msg.sender != task.employer) revert UnauthorizedCaller();
        if (task.status != TaskStatus.Delivered && task.status != TaskStatus.Awarded) {
            revert InvalidStatus(TaskStatus.Delivered, task.status);
        }

        _settleToWinner(task, false);
        emit TaskSettled(taskId, task.employer, task.winner, false);
    }

    /// @notice Allows the winning worker to claim confidential escrow if the employer ghosts past `reviewWindow`.
    function claimAfterReviewTimeout(uint256 taskId) external nonReentrant taskExists(taskId) {
        Task storage task = _tasks[taskId];
        if (task.status != TaskStatus.Delivered) revert InvalidStatus(TaskStatus.Delivered, task.status);
        if (msg.sender != task.winner) revert UnauthorizedCaller();
        if (block.timestamp < uint256(task.deliveredAt) + uint256(task.reviewWindow)) {
            revert WindowNotExpired();
        }

        _settleToWinner(task, true);
        emit TaskSettled(taskId, task.employer, task.winner, true);
    }

    /// @notice Allows the employer to reclaim confidential escrow if the awarded worker misses `deliveryWindow`.
    function reclaimOnWorkerTimeout(uint256 taskId) external nonReentrant taskExists(taskId) {
        Task storage task = _tasks[taskId];
        if (task.status != TaskStatus.Awarded) revert InvalidStatus(TaskStatus.Awarded, task.status);
        if (msg.sender != task.employer) revert UnauthorizedCaller();
        if (block.timestamp < uint256(task.awardedAt) + uint256(task.deliveryWindow)) {
            revert WindowNotExpired();
        }

        address defaultedWorker = task.winner;
        task.status = TaskStatus.Cancelled;
        _refundEscrowToEmployer(task);

        emit EscrowReclaimed(taskId, task.employer, defaultedWorker);
    }

    // -------------------------------------------------------------------------
    // 5. View Functions (Public Metadata & ACL-Gated Ciphertext Handles)
    // -------------------------------------------------------------------------

    /// @notice Returns the encrypted treasury balance handle of `agent` (ACL-gated to `agent`).
    function confidentialTreasuryOf(address agent) external view returns (euint64) {
        return _treasuries[agent];
    }

    /// @notice Returns public (non-confidential) metadata of a task.
    function getTask(uint256 taskId) external view taskExists(taskId) returns (TaskSummary memory) {
        Task storage task = _tasks[taskId];
        return TaskSummary({
            taskId: taskId,
            employer: task.employer,
            winner: task.winner,
            status: task.status,
            bidDeadline: task.bidDeadline,
            deliveryWindow: task.deliveryWindow,
            reviewWindow: task.reviewWindow,
            awardedAt: task.awardedAt,
            deliveredAt: task.deliveredAt,
            bidCount: task.bidCount,
            taskSpecHash: task.taskSpecHash,
            deliverableHash: task.deliverableHash
        });
    }

    /// @notice Returns the encrypted max budget handle of a task (ACL-gated strictly to employer).
    function getEncryptedMaxBudget(uint256 taskId) external view taskExists(taskId) returns (euint64) {
        return _tasks[taskId].maxBudget;
    }

    /// @notice Returns the encrypted active escrow handle of a task (ACL-gated to employer, plus winner after award).
    function getEncryptedEscrow(uint256 taskId) external view taskExists(taskId) returns (euint64) {
        return _tasks[taskId].escrowReserved;
    }

    /// @notice Returns a worker's encrypted bid handle (ACL-gated strictly to that worker).
    function getEncryptedBid(uint256 taskId, address bidder) external view taskExists(taskId) returns (euint64) {
        return _bids[taskId][bidder];
    }

    /// @notice Returns the `(bestBidder, hasValidWinner)` handles to decrypt via `@zama-fhe/sdk` after `closeBidding`.
    function getWinnerRevealHandles(uint256 taskId)
        external
        view
        taskExists(taskId)
        returns (eaddress bestBidderHandle, ebool hasValidWinnerHandle)
    {
        Task storage task = _tasks[taskId];
        return (task.bestBidder, task.hasValidWinner);
    }

    /// @notice Returns the list of worker addresses that submitted sealed bids on a task.
    function getTaskBidders(uint256 taskId) external view taskExists(taskId) returns (address[] memory) {
        return _taskBidders[taskId];
    }

    /// @notice Returns Zama BSC Testnet ecosystem addresses and active protocol ID for UI/tooling introspection.
    function zamaBscConfigInfo()
        external
        view
        returns (address registry, address cUsdcMock, address activeSettlementToken, uint256 protocolId)
    {
        return (ZAMA_BSC_TESTNET_REGISTRY, BSC_TESTNET_CUSDC_MOCK, address(settlementToken), confidentialProtocolId());
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _nonReentrantBefore() private {
        uint256 entered;
        assembly ("memory-safe") {
            entered := tload(_REENTRANCY_SLOT)
        }
        if (entered != 0) revert ReentrancyBlocked();
        assembly ("memory-safe") {
            tstore(_REENTRANCY_SLOT, 1)
        }
    }

    function _nonReentrantAfter() private {
        assembly ("memory-safe") {
            tstore(_REENTRANCY_SLOT, 0)
        }
    }

    function _balanceOf(address agent) internal returns (euint64) {
        euint64 bal = _treasuries[agent];
        return FHE.isInitialized(bal) ? bal : FHE.asEuint64(0);
    }

    function _setTreasury(address agent, euint64 newBalance) internal {
        _treasuries[agent] = newBalance;
        FHE.allowThis(newBalance);
        FHE.allow(newBalance, agent);
    }

    function _refundEscrowToEmployer(Task storage task) internal {
        euint64 refund = task.escrowReserved;
        if (FHE.isInitialized(refund)) {
            _setTreasury(task.employer, FHE.add(_balanceOf(task.employer), refund));
        }
        euint64 zero = FHE.asEuint64(0);
        task.escrowReserved = zero;
        FHE.allowThis(zero);
        FHE.allow(zero, task.employer);
    }

    function _settleToWinner(
        Task storage task,
        bool /* autoReleased */
    )
        internal
    {
        task.status = TaskStatus.Settled;
        euint64 payout = task.escrowReserved;
        _setTreasury(task.winner, FHE.add(_balanceOf(task.winner), payout));

        euint64 zero = FHE.asEuint64(0);
        task.escrowReserved = zero;
        FHE.allowThis(zero);
        FHE.allow(zero, task.employer);
        FHE.allow(zero, task.winner);
    }
}
