// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC165, ISponsor} from "./QuotaSponsor.sol";

/// @title IdentityProbe — ERC-165 / willPay test double. NOT a production
///        sponsor: it has no quota, allowlist, or budget policy.
/// @notice Purpose: verify, against a live SponsorRegistry, that the three
///         registry probes behave as specified —
///           supportsInterface(0x01ffc9a7) == true
///           supportsInterface(0xffffffff) == false
///           supportsInterface(0x1e0cf379) == true
///         each as a STATICCALL with a 30,000 gas limit returning exactly
///         one canonical 32-byte ABI boolean — and that a deposit is
///         rejected when any probe answer is wrong, malformed, or reverts.
///         The owner can switch the probe into each failure mode to prove
///         the registry actually checks, instead of assuming it does.
contract IdentityProbe is ISponsor, IERC165 {
    enum ProbeMode {
        Honest, // correct ERC-165 answers
        Erc165False, // 0x01ffc9a7 -> false
        InvalidTrue, // 0xffffffff -> true
        SponsorFalse, // 0x1e0cf379 -> false
        Revert, // every probe reverts
        MalformedShort, // returns 16 bytes instead of 32
        NonCanonicalBool // returns uint256(2) instead of 0/1
    }

    address public owner;
    ProbeMode public mode;
    bool public willing;

    uint256 public willPayCalls;
    address public lastSender;
    uint64 public lastNonce;
    address public lastCaller;

    event ModeSet(ProbeMode mode);
    event WillingSet(bool willing);
    event ProbeWillPay(address indexed caller, address indexed sender, uint64 indexed nonce, bool willing);

    error NotOwner();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_) {
        require(owner_ != address(0), "zero owner");
        owner = owner_;
        mode = ProbeMode.Honest;
        willing = true;
    }

    function setMode(ProbeMode mode_) external onlyOwner {
        mode = mode_;
        emit ModeSet(mode_);
    }

    function setWilling(bool willing_) external onlyOwner {
        willing = willing_;
        emit WillingSet(willing_);
    }

    function supportsInterface(bytes4 interfaceId) external view override returns (bool) {
        ProbeMode m = mode;
        if (m == ProbeMode.Revert) revert("probe revert");
        if (m == ProbeMode.MalformedShort) {
            // 16-byte returndata: a strict registry must reject the deposit.
            assembly {
                mstore(0x00, 1)
                return(0x10, 0x10)
            }
        }
        if (m == ProbeMode.NonCanonicalBool) {
            // 32 bytes but value 2: not a canonical ABI boolean.
            assembly {
                mstore(0x00, 2)
                return(0x00, 0x20)
            }
        }
        bool honest = interfaceId == bytes4(0x01ffc9a7) || interfaceId == bytes4(0x1e0cf379);
        if (m == ProbeMode.Erc165False && interfaceId == bytes4(0x01ffc9a7)) return false;
        if (m == ProbeMode.InvalidTrue && interfaceId == bytes4(0xffffffff)) return true;
        if (m == ProbeMode.SponsorFalse && interfaceId == bytes4(0x1e0cf379)) return false;
        return honest;
    }

    /// @notice Records the call so a tester can confirm the chain invoked
    ///         willPay with `msg.sender == ctx.sender`, then answers with
    ///         the configured `willing` flag.
    function willPay(PaymentContext calldata ctx) external override returns (bool) {
        willPayCalls += 1;
        lastSender = ctx.sender;
        lastNonce = ctx.nonce;
        lastCaller = msg.sender;
        emit ProbeWillPay(msg.sender, ctx.sender, ctx.nonce, willing);
        return willing;
    }
}
