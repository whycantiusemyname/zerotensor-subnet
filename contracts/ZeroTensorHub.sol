// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IMetagraph
/// @notice Bittensor Subtensor EVM native read-only Metagraph precompile (`0x0000000000000000000000000000000000000802`).
interface IMetagraph {
    function getUidCount(uint16 netuid) external view returns (uint16);
    function getHotkey(uint16 netuid, uint16 uid) external view returns (bytes32);
    function getColdkey(uint16 netuid, uint16 uid) external view returns (bytes32);
    function getIsActive(uint16 netuid, uint16 uid) external view returns (bool);
    function getValidatorStatus(uint16 netuid, uint16 uid) external view returns (bool);
    function getStake(uint16 netuid, uint16 uid) external view returns (uint64);
    function getIncentive(uint16 netuid, uint16 uid) external view returns (uint16);
}

/// @title IAlpha
/// @notice Bittensor Subtensor EVM native read-only Alpha pool precompile (`0x0000000000000000000000000000000000000808`).
interface IAlpha {
    function getAlphaPrice(uint16 netuid) external view returns (uint256);
    function getTaoInPool(uint16 netuid) external view returns (uint64);
}

/// @title ZeroTensorHub
/// @notice Subtensor EVM on-chain audit anchor, live precompile bridge, and 80/15/5 Alpha-Burn
///         enterprise ZK-ML settlement ledger for ZeroTensor (Bittensor NetUID 699).
contract ZeroTensorHub {
    /// @notice Official Bittensor Subtensor EVM Metagraph precompile address.
    IMetagraph public constant METAGRAPH =
        IMetagraph(0x0000000000000000000000000000000000000802);

    /// @notice Official Bittensor Subtensor EVM Alpha precompile address.
    IAlpha public constant ALPHA =
        IAlpha(0x0000000000000000000000000000000000000808);

    /// @notice Fee distribution ratios in basis points (sum = 10,000 bps = 100%).
    uint16 public constant ALPHA_BURN_BPS = 8000; // 80% Alpha buyback & burn
    uint16 public constant MINER_SLA_BPS = 1500; // 15% Enterprise SLA prover tips
    uint16 public constant PROTOCOL_MAINT_BPS = 500; // 5% Protocol maintenance
    uint16 public constant BPS_DENOMINATOR = 10000;

    /// @notice Default subnet bound at deployment (699 on Finney Testnet).
    uint16 public immutable defaultNetuid;

    /// @notice Contract administrator authorized to anchor epoch audit receipts and bridge settled fees.
    address public owner;

    /// @dev Simple non-reentrancy mutex (1 = unlocked, 2 = locked).
    uint256 private _lockStatus = 1;

    struct EpochAnchor {
        bytes32 receiptSha256;
        bytes32 drandBeacon;
        uint16 verifiedMiners;
        uint16 slashedMiners;
        uint16 uid0BurnBps;
        uint16 liveUidCountAtAnchor;
        uint64 anchoredAtBlock;
        uint64 anchoredAtTimestamp;
        address anchorer;
        string crv3Extrinsic;
    }

    struct ProofJobSettlement {
        address client;
        uint16 netuid;
        bytes32 proofDigest;
        uint256 feeWei;
        uint256 alphaBurnWei;
        uint256 minerSlaWei;
        uint256 protocolMaintWei;
        uint64 settledAtBlock;
        string modelId;
    }

    /// @notice Anchored epoch audit receipts keyed by (netuid => epoch => EpochAnchor).
    mapping(uint16 => mapping(uint64 => EpochAnchor)) public epochAnchors;

    /// @notice Highest anchored epoch number per subnet.
    mapping(uint16 => uint64) public latestAnchoredEpoch;

    /// @notice Prepaid enterprise client credit escrow balances in wei (18-decimal EVM TAO).
    mapping(address => uint256) public clientCreditsWei;

    /// @notice Total unspent client escrow held by the contract.
    uint256 public totalClientCreditsWei;

    /// @notice Accrued (unbridged) 80% Alpha-Burn pool in wei.
    uint256 public alphaBurnAccruedWei;

    /// @notice Accrued (unbridged) 15% Miner SLA tips pool in wei.
    uint256 public minerSlaTipsWei;

    /// @notice Accrued (unbridged) 5% Protocol maintenance pool in wei.
    uint256 public protocolMaintenanceWei;

    /// @notice Cumulative enterprise proof fees settled through this hub.
    uint256 public totalSettledFeesWei;

    /// @notice Cumulative number of enterprise ZK-ML proof jobs settled.
    uint256 public totalProofJobsSettled;

    /// @notice Cumulative Alpha-Burn wei bridged out for on-chain Alpha buyback/burn.
    uint256 public totalAlphaBurnBridgedWei;

    /// @notice Settled proof jobs keyed by deterministic jobId.
    mapping(bytes32 => ProofJobSettlement) public settledJobs;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    event EpochReceiptAnchored(
        uint16 indexed netuid,
        uint64 indexed epoch,
        bytes32 indexed receiptSha256,
        bytes32 drandBeacon,
        uint16 verifiedMiners,
        uint16 slashedMiners,
        uint16 uid0BurnBps,
        uint16 liveUidCountAtAnchor,
        string crv3Extrinsic
    );

    event CreditsDeposited(
        address indexed client,
        uint256 amountWei,
        uint256 newBalanceWei
    );

    event CreditsWithdrawn(
        address indexed client,
        uint256 amountWei,
        uint256 remainingBalanceWei
    );

    event ProofJobSettled(
        bytes32 indexed jobId,
        address indexed client,
        uint16 indexed netuid,
        string modelId,
        bytes32 proofDigest,
        uint256 feeWei,
        uint256 alphaBurnWei,
        uint256 minerSlaWei,
        uint256 protocolMaintWei
    );

    event SettlementBridged(
        address indexed recipient,
        uint256 alphaBurnWei,
        uint256 minerSlaWei,
        uint256 protocolMaintWei
    );

    error NotOwner();
    error ZeroAddress();
    error ZeroAmount();
    error InvalidEpoch();
    error InvalidReceiptHash();
    error InvalidBps();
    error EpochAlreadyAnchored(uint16 netuid, uint64 epoch);
    error InvalidJobId();
    error InvalidProofDigest();
    error JobAlreadySettled(bytes32 jobId);
    error InsufficientCredits(uint256 available, uint256 required);
    error NothingToBridge();
    error ReentrancyBlocked();
    error NativeTransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (_lockStatus == 2) revert ReentrancyBlocked();
        _lockStatus = 2;
        _;
        _lockStatus = 1;
    }

    constructor(uint16 _defaultNetuid) {
        defaultNetuid = _defaultNetuid;
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    /// @notice Transfer contract ownership to a new non-zero address.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        address prev = owner;
        owner = newOwner;
        emit OwnershipTransferred(prev, newOwner);
    }

    // -------------------------------------------------------------------------
    // Bittensor Subtensor EVM Native Precompile Views
    // -------------------------------------------------------------------------

    /// @notice Reads the live registered neuron count for `netuid` directly from Subtensor's IMetagraph precompile.
    function getLiveSubnetUidCount(uint16 netuid) external view returns (uint16) {
        return METAGRAPH.getUidCount(netuid);
    }

    /// @notice Reads the raw 32-byte Substrate hotkey public key for `(netuid, uid)` from Subtensor's IMetagraph precompile.
    function getLiveNeuronHotkey(uint16 netuid, uint16 uid) external view returns (bytes32) {
        return METAGRAPH.getHotkey(netuid, uid);
    }

    /// @notice Reads a live neuron state snapshot from Subtensor's IMetagraph precompile.
    function getLiveNeuronSnapshot(uint16 netuid, uint16 uid)
        external
        view
        returns (
            bytes32 hotkey,
            bool isActive,
            bool isValidator,
            uint64 stakeRao,
            uint16 incentive
        )
    {
        hotkey = METAGRAPH.getHotkey(netuid, uid);
        isActive = METAGRAPH.getIsActive(netuid, uid);
        isValidator = METAGRAPH.getValidatorStatus(netuid, uid);
        stakeRao = METAGRAPH.getStake(netuid, uid);
        incentive = METAGRAPH.getIncentive(netuid, uid);
    }

    /// @notice Reads live subnet Alpha price and TAO pool liquidity from Subtensor's IAlpha precompile.
    function getLiveSubnetAlphaState(uint16 netuid)
        external
        view
        returns (uint256 alphaPrice, uint64 taoInPoolRao)
    {
        alphaPrice = ALPHA.getAlphaPrice(netuid);
        taoInPoolRao = ALPHA.getTaoInPool(netuid);
    }

    // -------------------------------------------------------------------------
    // Immutable On-Chain Epoch Audit Receipt Anchoring
    // -------------------------------------------------------------------------

    /// @notice Permanently anchors a deterministic ZeroTensor EpochAuditReceipt root hash on Subtensor EVM.
    function anchorEpochReceipt(
        uint16 netuid,
        uint64 epoch,
        bytes32 receiptSha256,
        bytes32 drandBeacon,
        uint16 verifiedMiners,
        uint16 slashedMiners,
        uint16 uid0BurnBps,
        string calldata crv3Extrinsic
    ) external onlyOwner {
        if (epoch == 0) revert InvalidEpoch();
        if (receiptSha256 == bytes32(0)) revert InvalidReceiptHash();
        if (uid0BurnBps > BPS_DENOMINATOR) revert InvalidBps();
        if (epochAnchors[netuid][epoch].receiptSha256 != bytes32(0)) {
            revert EpochAlreadyAnchored(netuid, epoch);
        }

        uint16 liveUids = 0;
        try METAGRAPH.getUidCount(netuid) returns (uint16 count) {
            liveUids = count;
        } catch {
            liveUids = 0;
        }

        epochAnchors[netuid][epoch] = EpochAnchor({
            receiptSha256: receiptSha256,
            drandBeacon: drandBeacon,
            verifiedMiners: verifiedMiners,
            slashedMiners: slashedMiners,
            uid0BurnBps: uid0BurnBps,
            liveUidCountAtAnchor: liveUids,
            anchoredAtBlock: uint64(block.number),
            anchoredAtTimestamp: uint64(block.timestamp),
            anchorer: msg.sender,
            crv3Extrinsic: crv3Extrinsic
        });

        if (epoch > latestAnchoredEpoch[netuid]) {
            latestAnchoredEpoch[netuid] = epoch;
        }

        emit EpochReceiptAnchored(
            netuid,
            epoch,
            receiptSha256,
            drandBeacon,
            verifiedMiners,
            slashedMiners,
            uid0BurnBps,
            liveUids,
            crv3Extrinsic
        );
    }

    /// @notice Verifies whether `expectedReceiptSha256` matches the immutable on-chain anchor for `(netuid, epoch)`.
    function verifyReceiptHash(
        uint16 netuid,
        uint64 epoch,
        bytes32 expectedReceiptSha256
    ) external view returns (bool) {
        if (expectedReceiptSha256 == bytes32(0)) return false;
        return epochAnchors[netuid][epoch].receiptSha256 == expectedReceiptSha256;
    }

    // -------------------------------------------------------------------------
    // Enterprise Proof Escrow & 80/15/5 Alpha-Burn Settlement Ledger
    // -------------------------------------------------------------------------

    /// @notice Deposit native TAO (18-decimal EVM wei) into the caller's enterprise proof credit escrow.
    function depositCredits() external payable {
        _deposit(msg.sender, msg.value);
    }

    /// @notice Direct TAO transfers automatically credit the sender's enterprise escrow balance.
    receive() external payable {
        _deposit(msg.sender, msg.value);
    }

    function _deposit(address client, uint256 amountWei) internal {
        if (amountWei == 0) revert ZeroAmount();
        clientCreditsWei[client] += amountWei;
        totalClientCreditsWei += amountWei;
        emit CreditsDeposited(client, amountWei, clientCreditsWei[client]);
    }

    /// @notice Withdraw unused prepaid credits back to the enterprise client.
    function withdrawUnusedCredits(uint256 amountWei) external nonReentrant {
        if (amountWei == 0) revert ZeroAmount();
        uint256 available = clientCreditsWei[msg.sender];
        if (available < amountWei) revert InsufficientCredits(available, amountWei);

        clientCreditsWei[msg.sender] = available - amountWei;
        totalClientCreditsWei -= amountWei;

        (bool ok, ) = payable(msg.sender).call{value: amountWei}("");
        if (!ok) revert NativeTransferFailed();

        emit CreditsWithdrawn(msg.sender, amountWei, clientCreditsWei[msg.sender]);
    }

    /// @notice Settle a verified enterprise ZK-ML proof job from the caller's escrow balance,
    ///         splitting fees deterministically 80% Alpha-Burn / 15% Miner SLA / 5% Protocol Maintenance.
    function settleProofJob(
        bytes32 jobId,
        string calldata modelId,
        bytes32 proofDigest,
        uint16 netuid,
        uint256 feeWei
    ) external {
        _settleProofJob(msg.sender, jobId, modelId, proofDigest, netuid, feeWei);
    }

    /// @notice Gateway/owner settlement variant deducting from an explicit enterprise client's prepaid escrow.
    function settleProofJobFor(
        address client,
        bytes32 jobId,
        string calldata modelId,
        bytes32 proofDigest,
        uint16 netuid,
        uint256 feeWei
    ) external onlyOwner {
        if (client == address(0)) revert ZeroAddress();
        _settleProofJob(client, jobId, modelId, proofDigest, netuid, feeWei);
    }

    function _settleProofJob(
        address client,
        bytes32 jobId,
        string calldata modelId,
        bytes32 proofDigest,
        uint16 netuid,
        uint256 feeWei
    ) internal {
        if (jobId == bytes32(0)) revert InvalidJobId();
        if (proofDigest == bytes32(0)) revert InvalidProofDigest();
        if (feeWei == 0) revert ZeroAmount();
        if (settledJobs[jobId].settledAtBlock != 0) revert JobAlreadySettled(jobId);

        uint256 available = clientCreditsWei[client];
        if (available < feeWei) revert InsufficientCredits(available, feeWei);

        uint256 burnShare = (feeWei * ALPHA_BURN_BPS) / BPS_DENOMINATOR;
        uint256 slaShare = (feeWei * MINER_SLA_BPS) / BPS_DENOMINATOR;
        uint256 maintShare = feeWei - burnShare - slaShare;

        clientCreditsWei[client] = available - feeWei;
        totalClientCreditsWei -= feeWei;

        alphaBurnAccruedWei += burnShare;
        minerSlaTipsWei += slaShare;
        protocolMaintenanceWei += maintShare;
        totalSettledFeesWei += feeWei;
        totalProofJobsSettled += 1;

        settledJobs[jobId] = ProofJobSettlement({
            client: client,
            netuid: netuid,
            proofDigest: proofDigest,
            feeWei: feeWei,
            alphaBurnWei: burnShare,
            minerSlaWei: slaShare,
            protocolMaintWei: maintShare,
            settledAtBlock: uint64(block.number),
            modelId: modelId
        });

        emit ProofJobSettled(
            jobId,
            client,
            netuid,
            modelId,
            proofDigest,
            feeWei,
            burnShare,
            slaShare,
            maintShare
        );
    }

    /// @notice Returns the current unbridged settlement ledger balances (80/15/5 split) and totals.
    function getSettlementSummary()
        external
        view
        returns (
            uint256 alphaBurnWei,
            uint256 minerSlaWei,
            uint256 protocolMaintWei,
            uint256 totalSettledWei,
            uint256 totalJobs,
            uint256 activeEscrowWei
        )
    {
        return (
            alphaBurnAccruedWei,
            minerSlaTipsWei,
            protocolMaintenanceWei,
            totalSettledFeesWei,
            totalProofJobsSettled,
            totalClientCreditsWei
        );
    }

    /// @notice Withdraws accrued (already settled) fees to a settlement/bridge recipient without touching active client escrow.
    function withdrawAccruedSettlement(address payable recipient) external onlyOwner nonReentrant {
        if (recipient == address(0)) revert ZeroAddress();
        uint256 burnAmount = alphaBurnAccruedWei;
        uint256 slaAmount = minerSlaTipsWei;
        uint256 maintAmount = protocolMaintenanceWei;
        uint256 total = burnAmount + slaAmount + maintAmount;
        if (total == 0) revert NothingToBridge();

        alphaBurnAccruedWei = 0;
        minerSlaTipsWei = 0;
        protocolMaintenanceWei = 0;
        totalAlphaBurnBridgedWei += burnAmount;

        (bool ok, ) = recipient.call{value: total}("");
        if (!ok) revert NativeTransferFailed();

        emit SettlementBridged(recipient, burnAmount, slaAmount, maintAmount);
    }
}
