// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title QuotaSponsor — custom willPay policy contract for Pharos sponsored
///        transactions (type 0x53).
/// @notice This contract is the *payer* in a sponsored transaction. The chain
///         calls {willPay} with the sender as `msg.sender`, zero value, at
///         call depth 1, after the SponsorRegistry funding check. Returning
///         `true` authorises the payer's registry vault to fund the gas;
///         the sender still supplies `value` and remains the caller of the
///         transaction body.
/// @dev Policy, all enforced before any state is consumed:
///        - owner-controlled pause switch and two-step ownership transfer;
///        - per-sender quota: max sponsored tx count AND max budget, where
///          each approval reserves the worst case `gasLimit * maxFeePerGas`
///          (the contract never learns the actual `gas_used`, so reserving
///          the ceiling is the only sound accounting — it is conservative
///          by design and the owner can reset usage);
///        - target + selector allowlist (default deny);
///        - per-tx value cap, gas-limit cap, max-fee cap, priority-fee cap;
///        - policy expiry timestamp;
///        - (sender, nonce) replay guard: a nonce that was once approved
///          can never be sponsored again, even after a quota reset.
///      Denials return `false` instead of reverting so that a preflight
///      `eth_call` can distinguish "policy said no" from a broken call;
///      use {previewWillPay} to read the exact reason code off-chain.
///      Note: on-chain, a failed authorisation discards this frame's logs,
///      so {SponsorshipRejected} is only observable via direct calls/tracing.

interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @dev Struct layout and field order are fixed by the sponsored-transaction
///      specification. `willPay` selector is 0x1e0cf379 and, being the only
///      function in the interface, that is also the ERC-165 interface ID.
interface ISponsor {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct PaymentContext {
        uint256 chainId;
        address sender;
        uint64 nonce;
        uint64 gasLimit;
        uint256 maxFeePerGas;
        uint256 maxPriorityFeePerGas;
        Call[] calls;
        bytes payerData;
    }

    function willPay(PaymentContext calldata ctx) external returns (bool willing);
}

/// @dev Minimal SponsorRegistry surface used by the lock helper.
///      `lock()` credits `msg.sender` (this contract) as payer;
///      `lockFor(payer)` credits the named payer. The registry probes a
///      contract payer with ERC-165 (0x01ffc9a7 -> true, 0xffffffff ->
///      false, 0x1e0cf379 -> true) before accepting a deposit/top-up.
interface ISponsorRegistry {
    function lock() external payable;
    function lockFor(address payer) external payable;
}

contract QuotaSponsor is ISponsor, IERC165 {
    // ------------------------------------------------------------------
    // Reason codes returned by previewWillPay / emitted on rejection.
    // ------------------------------------------------------------------
    uint8 public constant REASON_OK = 0;
    uint8 public constant REASON_PAUSED = 1;
    uint8 public constant REASON_EXPIRED = 2;
    uint8 public constant REASON_WRONG_CHAIN = 3;
    uint8 public constant REASON_CALLER_MISMATCH = 4;
    uint8 public constant REASON_CALL_COUNT = 5;
    uint8 public constant REASON_SENDER_BLOCKED = 6;
    uint8 public constant REASON_NONCE_REPLAY = 7;
    uint8 public constant REASON_GAS_LIMIT = 8;
    uint8 public constant REASON_FEE_CAP = 9;
    uint8 public constant REASON_VALUE_CAP = 10;
    uint8 public constant REASON_TARGET_NOT_ALLOWED = 11;
    uint8 public constant REASON_SELECTOR_NOT_ALLOWED = 12;
    uint8 public constant REASON_TX_QUOTA = 13;
    uint8 public constant REASON_BUDGET_QUOTA = 14;
    uint8 public constant REASON_CREATION_NOT_ALLOWED = 15;

    bytes4 internal constant ERC165_ID = 0x01ffc9a7;
    bytes4 internal constant ERC165_INVALID_ID = 0xffffffff;
    bytes4 internal constant SPONSOR_ID = 0x1e0cf379; // ISponsor.willPay selector

    // ------------------------------------------------------------------
    // State
    // ------------------------------------------------------------------
    address public owner;
    address public pendingOwner;
    bool public paused;

    /// @notice SponsorRegistry whose vault funds approved gas.
    address public immutable registry;
    /// @notice Chain this policy is bound to (Atlantic: 688689).
    uint256 public immutable expectedChainId;

    // Global policy (defaults for every sender).
    uint64 public maxTxPerSender;
    uint256 public maxBudgetPerSender; // wei of reserved gas budget
    uint256 public maxValuePerTx; // wei of sender-supplied value
    uint64 public maxGasLimit;
    uint256 public maxFeePerGasCap;
    uint256 public maxPriorityFeePerGasCap;
    uint256 public policyExpiry; // unix seconds; 0 = no expiry
    bool public allowCreation;

    struct SenderQuota {
        bool custom; // use these caps instead of the global defaults
        bool blocked;
        uint64 maxTx;
        uint256 maxBudget;
    }

    struct SenderUsage {
        uint64 usedTx;
        uint256 usedBudget; // sum of gasLimit * maxFeePerGas reserves
    }

    mapping(address => SenderQuota) public senderQuotas;
    mapping(address => SenderUsage) public senderUsage;
    /// @notice Replay guard. Never cleared, including by quota resets.
    mapping(address => mapping(uint64 => bool)) public nonceUsed;

    mapping(address => bool) public targetAllowed;
    mapping(address => bool) public targetAnySelector;
    mapping(address => mapping(bytes4 => bool)) public selectorAllowed;

    // ------------------------------------------------------------------
    // Events / errors
    // ------------------------------------------------------------------
    event OwnershipTransferStarted(address indexed owner, address indexed pendingOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event Paused(address indexed by);
    event Unpaused(address indexed by);
    event PolicyUpdated(
        uint64 maxTxPerSender,
        uint256 maxBudgetPerSender,
        uint256 maxValuePerTx,
        uint64 maxGasLimit,
        uint256 maxFeePerGasCap,
        uint256 maxPriorityFeePerGasCap,
        uint256 policyExpiry,
        bool allowCreation
    );
    event TargetAllowed(address indexed target, bool allowed, bool anySelector);
    event SelectorAllowed(address indexed target, bytes4 indexed selector, bool allowed);
    event SenderQuotaSet(address indexed sender, bool custom, bool blocked, uint64 maxTx, uint256 maxBudget);
    event SenderUsageReset(address indexed sender);
    event SponsorshipApproved(
        address indexed sender,
        uint64 indexed nonce,
        address indexed to,
        bytes4 selector,
        uint256 reserve,
        uint64 usedTx,
        uint256 usedBudget
    );
    event SponsorshipRejected(address indexed sender, uint64 indexed nonce, uint8 reason);
    event Funded(address indexed from, uint256 amount);
    event LockedToRegistry(uint256 amount, bool viaLockFor);
    event Withdrawn(address indexed to, uint256 amount);

    error NotOwner();
    error NotPendingOwner();
    error ZeroAddress();
    error InvalidPolicy();
    error RegistryNotSet();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @param owner_ Policy administrator.
    /// @param registry_ SponsorRegistry address (Atlantic:
    ///        0x6971878d08a820dcd2ac83a879752788ade4f6c5).
    /// @param expectedChainId_ Chain binding; 0 binds to `block.chainid`
    ///        at deployment time.
    constructor(
        address owner_,
        address registry_,
        uint256 expectedChainId_,
        uint64 maxTxPerSender_,
        uint256 maxBudgetPerSender_,
        uint256 maxValuePerTx_,
        uint64 maxGasLimit_,
        uint256 maxFeePerGasCap_,
        uint256 maxPriorityFeePerGasCap_,
        uint256 policyExpiry_,
        bool allowCreation_
    ) {
        if (owner_ == address(0)) revert ZeroAddress();
        owner = owner_;
        registry = registry_;
        expectedChainId = expectedChainId_ == 0 ? block.chainid : expectedChainId_;
        _setPolicy(
            maxTxPerSender_,
            maxBudgetPerSender_,
            maxValuePerTx_,
            maxGasLimit_,
            maxFeePerGasCap_,
            maxPriorityFeePerGasCap_,
            policyExpiry_,
            allowCreation_
        );
        emit OwnershipTransferred(address(0), owner_);
    }

    receive() external payable {
        emit Funded(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------
    // ERC-165 (registry probes: 0x01ffc9a7 true, 0xffffffff false,
    // 0x1e0cf379 true — exactly, nothing else)
    // ------------------------------------------------------------------
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == ERC165_ID || interfaceId == SPONSOR_ID;
    }

    // ------------------------------------------------------------------
    // Authorisation
    // ------------------------------------------------------------------
    /// @notice Chain entry point. Consumes quota + nonce only on approval.
    function willPay(PaymentContext calldata ctx) external override returns (bool willing) {
        (bool ok, uint8 reason, uint256 reserve) = _evaluate(msg.sender, ctx);
        if (!ok) {
            emit SponsorshipRejected(ctx.sender, ctx.nonce, reason);
            return false;
        }
        nonceUsed[ctx.sender][ctx.nonce] = true;
        SenderUsage storage usage = senderUsage[ctx.sender];
        usage.usedTx += 1;
        usage.usedBudget += reserve;
        emit SponsorshipApproved(
            ctx.sender, ctx.nonce, ctx.calls[0].to, _selectorOf(ctx.calls[0].data), reserve, usage.usedTx, usage.usedBudget
        );
        return true;
    }

    /// @notice Off-chain mirror of {willPay}: same checks, no state writes.
    ///         Assumes the chain would call with `msg.sender == ctx.sender`,
    ///         exactly as the specification prescribes.
    function previewWillPay(PaymentContext calldata ctx)
        external
        view
        returns (bool ok, uint8 reason, uint256 reserve)
    {
        return _evaluate(ctx.sender, ctx);
    }

    /// @notice Like {previewWillPay} but with an explicit caller, to surface
    ///         REASON_CALLER_MISMATCH during debugging.
    function previewWillPayFrom(address caller, PaymentContext calldata ctx)
        external
        view
        returns (bool ok, uint8 reason, uint256 reserve)
    {
        return _evaluate(caller, ctx);
    }

    function _evaluate(address caller, PaymentContext calldata ctx)
        internal
        view
        returns (bool ok, uint8 reason, uint256 reserve)
    {
        if (paused) return (false, REASON_PAUSED, 0);
        if (policyExpiry != 0 && block.timestamp > policyExpiry) return (false, REASON_EXPIRED, 0);
        if (ctx.chainId != expectedChainId) return (false, REASON_WRONG_CHAIN, 0);
        // The specification calls willPay with the sender as caller. Binding
        // to that stops a third party from burning someone else's quota or
        // nonce by calling willPay directly.
        if (caller != ctx.sender || ctx.sender == address(0)) return (false, REASON_CALLER_MISMATCH, 0);
        if (ctx.calls.length != 1) return (false, REASON_CALL_COUNT, 0);

        SenderQuota storage quota = senderQuotas[ctx.sender];
        if (quota.blocked) return (false, REASON_SENDER_BLOCKED, 0);
        if (nonceUsed[ctx.sender][ctx.nonce]) return (false, REASON_NONCE_REPLAY, 0);

        if (ctx.gasLimit == 0 || ctx.gasLimit > maxGasLimit) return (false, REASON_GAS_LIMIT, 0);
        if (
            ctx.maxFeePerGas == 0 || ctx.maxFeePerGas > maxFeePerGasCap
                || ctx.maxPriorityFeePerGas > maxPriorityFeePerGasCap
                || ctx.maxPriorityFeePerGas > ctx.maxFeePerGas
        ) return (false, REASON_FEE_CAP, 0);

        Call calldata call = ctx.calls[0];
        if (call.value > maxValuePerTx) return (false, REASON_VALUE_CAP, 0);

        if (call.to == address(0)) {
            // Contract creation: `data` is initcode, not a selector call.
            if (!allowCreation) return (false, REASON_CREATION_NOT_ALLOWED, 0);
        } else {
            if (!targetAllowed[call.to]) return (false, REASON_TARGET_NOT_ALLOWED, 0);
            if (!targetAnySelector[call.to] && !selectorAllowed[call.to][_selectorOf(call.data)]) {
                return (false, REASON_SELECTOR_NOT_ALLOWED, 0);
            }
        }

        uint64 capTx = quota.custom ? quota.maxTx : maxTxPerSender;
        uint256 capBudget = quota.custom ? quota.maxBudget : maxBudgetPerSender;
        SenderUsage storage usage = senderUsage[ctx.sender];
        if (usage.usedTx >= capTx) return (false, REASON_TX_QUOTA, 0);

        reserve = uint256(ctx.gasLimit) * ctx.maxFeePerGas;
        if (usage.usedBudget + reserve > capBudget) return (false, REASON_BUDGET_QUOTA, reserve);

        return (true, REASON_OK, reserve);
    }

    /// @dev First 4 bytes of calldata; empty/short data maps to 0x00000000,
    ///      which must be allowlisted explicitly for plain transfers.
    function _selectorOf(bytes calldata data) internal pure returns (bytes4) {
        if (data.length < 4) return bytes4(0);
        return bytes4(data[:4]);
    }

    /// @notice Effective quota + usage for a sender (for preflight UIs).
    function quotaOf(address sender)
        external
        view
        returns (uint64 capTx, uint256 capBudget, uint64 usedTx, uint256 usedBudget, bool blocked)
    {
        SenderQuota storage quota = senderQuotas[sender];
        capTx = quota.custom ? quota.maxTx : maxTxPerSender;
        capBudget = quota.custom ? quota.maxBudget : maxBudgetPerSender;
        SenderUsage storage usage = senderUsage[sender];
        return (capTx, capBudget, usage.usedTx, usage.usedBudget, quota.blocked);
    }

    // ------------------------------------------------------------------
    // Registry lock helpers
    // ------------------------------------------------------------------
    /// @notice Forward `msg.value` into the registry vault for this
    ///         contract via `lock()` (registry sees this contract as payer
    ///         and runs its ERC-165 probes against it).
    function lockToRegistry() external payable onlyOwner {
        if (registry == address(0)) revert RegistryNotSet();
        ISponsorRegistry(registry).lock{value: msg.value}();
        emit LockedToRegistry(msg.value, false);
    }

    /// @notice Same top-up via `lockFor(address(this))`, for registries /
    ///         flows that name the payer explicitly.
    function lockForThis() external payable onlyOwner {
        if (registry == address(0)) revert RegistryNotSet();
        ISponsorRegistry(registry).lockFor{value: msg.value}(address(this));
        emit LockedToRegistry(msg.value, true);
    }

    /// @notice Move ETH already sitting in this contract (not yet locked)
    ///         into the registry vault. Locked vault funds are governed by
    ///         the registry's own withdrawal rules, not by this function.
    function lockBalance(uint256 amount) external onlyOwner {
        if (registry == address(0)) revert RegistryNotSet();
        ISponsorRegistry(registry).lock{value: amount}();
        emit LockedToRegistry(amount, false);
    }

    /// @notice Withdraw not-yet-locked ETH held by this contract.
    function withdrawUnLocked(address to, uint256 amount) external onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        (bool sent,) = to.call{value: amount}("");
        if (!sent) revert TransferFailed();
        emit Withdrawn(to, amount);
    }

    // ------------------------------------------------------------------
    // Administration
    // ------------------------------------------------------------------
    function setPaused(bool paused_) external onlyOwner {
        paused = paused_;
        if (paused_) emit Paused(msg.sender);
        else emit Unpaused(msg.sender);
    }

    function setPolicy(
        uint64 maxTxPerSender_,
        uint256 maxBudgetPerSender_,
        uint256 maxValuePerTx_,
        uint64 maxGasLimit_,
        uint256 maxFeePerGasCap_,
        uint256 maxPriorityFeePerGasCap_,
        uint256 policyExpiry_,
        bool allowCreation_
    ) external onlyOwner {
        _setPolicy(
            maxTxPerSender_,
            maxBudgetPerSender_,
            maxValuePerTx_,
            maxGasLimit_,
            maxFeePerGasCap_,
            maxPriorityFeePerGasCap_,
            policyExpiry_,
            allowCreation_
        );
    }

    function _setPolicy(
        uint64 maxTxPerSender_,
        uint256 maxBudgetPerSender_,
        uint256 maxValuePerTx_,
        uint64 maxGasLimit_,
        uint256 maxFeePerGasCap_,
        uint256 maxPriorityFeePerGasCap_,
        uint256 policyExpiry_,
        bool allowCreation_
    ) internal {
        // Zero caps would silently deny everything; make the owner say so
        // via pause/blocked instead. maxValuePerTx may legitimately be 0.
        if (
            maxTxPerSender_ == 0 || maxBudgetPerSender_ == 0 || maxGasLimit_ == 0 || maxFeePerGasCap_ == 0
                || maxPriorityFeePerGasCap_ > maxFeePerGasCap_
        ) revert InvalidPolicy();
        if (policyExpiry_ != 0 && policyExpiry_ <= block.timestamp) revert InvalidPolicy();
        maxTxPerSender = maxTxPerSender_;
        maxBudgetPerSender = maxBudgetPerSender_;
        maxValuePerTx = maxValuePerTx_;
        maxGasLimit = maxGasLimit_;
        maxFeePerGasCap = maxFeePerGasCap_;
        maxPriorityFeePerGasCap = maxPriorityFeePerGasCap_;
        policyExpiry = policyExpiry_;
        allowCreation = allowCreation_;
        emit PolicyUpdated(
            maxTxPerSender_,
            maxBudgetPerSender_,
            maxValuePerTx_,
            maxGasLimit_,
            maxFeePerGasCap_,
            maxPriorityFeePerGasCap_,
            policyExpiry_,
            allowCreation_
        );
    }

    /// @notice Allow/deny a target. `anySelector` skips the selector list
    ///         for that target — use only for fully trusted contracts.
    function setTargetAllowed(address target, bool allowed, bool anySelector) external onlyOwner {
        if (target == address(0)) revert ZeroAddress();
        targetAllowed[target] = allowed;
        targetAnySelector[target] = allowed && anySelector;
        emit TargetAllowed(target, allowed, targetAnySelector[target]);
    }

    function setSelectorAllowed(address target, bytes4 selector, bool allowed) external onlyOwner {
        if (target == address(0)) revert ZeroAddress();
        selectorAllowed[target][selector] = allowed;
        emit SelectorAllowed(target, selector, allowed);
    }

    /// @notice Per-sender override. `custom=false` restores global defaults
    ///         (the blocked flag still applies either way).
    function setSenderQuota(address sender, bool custom, bool blocked, uint64 maxTx, uint256 maxBudget)
        external
        onlyOwner
    {
        if (sender == address(0)) revert ZeroAddress();
        senderQuotas[sender] = SenderQuota({custom: custom, blocked: blocked, maxTx: maxTx, maxBudget: maxBudget});
        emit SenderQuotaSet(sender, custom, blocked, maxTx, maxBudget);
    }

    /// @notice Reset consumed tx/budget counters. Deliberately does NOT
    ///         clear the nonce replay guard.
    function resetSenderUsage(address sender) external onlyOwner {
        delete senderUsage[sender];
        emit SenderUsageReset(sender);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, pendingOwner);
        owner = pendingOwner;
        pendingOwner = address(0);
    }
}
