// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

/// @notice Candidate Business Network opt-in registry, separate from deployed binder.
/// @dev No PII or predictable-PII hashes. ID is an opaque randomly allocated identifier.
/// Issuer verifies canonical existing Human/Enterprise identity and obtains disclosure consent
/// off-chain before creating a time-bounded offer. Controller accepts in its own transaction,
/// explicitly binding the exact terms it inspected. This is a reference contract, not an ERC
/// or production deployment.
contract BusinessNetworkRegistry is Ownable2Step {
    enum Kind { None, Human, Enterprise }
    struct Offer { address controller; Kind kind; uint64 validUntil; uint64 epoch; }
    // revoked: controller-initiated, final. suspended: issuer-initiated, not final;
    // reinstatement requires a fresh offer plus controller acceptance (opt-in again).
    struct Record { address controller; Kind kind; uint64 validUntil; uint64 epoch; bool revoked; bool suspended; }
    address public issuer;
    uint64 public issuerEpoch = 1;
    mapping(bytes32 => Offer) public offers;
    mapping(bytes32 => Record) public records;

    error Invalid();
    error Denied();
    error AlreadyRegistered();

    event IssuerChanged(address indexed issuer, uint64 epoch);
    event EnrollmentOffered(bytes32 indexed id, address indexed controller, Kind kind, uint64 validUntil, uint64 epoch);
    event Registered(bytes32 indexed id, address indexed controller, Kind kind, uint64 validUntil, uint64 epoch);
    event Revoked(bytes32 indexed id);
    event Suspended(bytes32 indexed id);

    constructor(address initialOwner, address initialIssuer) Ownable(initialOwner) {
        if (initialIssuer == address(0)) revert Invalid();
        issuer = initialIssuer;
    }

    /// @dev Rotation invalidates outstanding (unaccepted) offers only. Accepted records
    /// stay active until expiry, controller revocation, or issuer suspension, so rotating
    /// the issuer does not deactivate the whole network. The incoming issuer can suspend
    /// individual records it does not trust.
    function setIssuer(address next) external onlyOwner {
        if (next == address(0) || next == issuer) revert Invalid();
        issuer = next;
        ++issuerEpoch; // outstanding offers are no longer current
        emit IssuerChanged(next, issuerEpoch);
    }

    function offerEnrollment(bytes32 id, address controller, Kind kind, uint64 validUntil) external {
        if (msg.sender != issuer) revert Denied();
        if (id == bytes32(0) || controller == address(0) || kind == Kind.None ||
            validUntil <= block.timestamp || validUntil > block.timestamp + 365 days) revert Invalid();
        Record memory prior = records[id];
        // IDs cannot change their original controller or type in this minimal reference.
        // Recovery/rotation is a separate audited milestone. Controller revocation is final.
        // Live, unsuspended records can only be offered a strict extension, matching acceptEnrollment.
        if (prior.revoked || (prior.controller != address(0) &&
            (prior.controller != controller || prior.kind != kind ||
             (!prior.suspended && prior.validUntil >= validUntil)))) revert AlreadyRegistered();
        // Issuer may offer renewal or reinstatement after suspension; it never changes an
        // existing record without controller acceptance of the exact offered terms.
        offers[id] = Offer(controller, kind, validUntil, issuerEpoch);
        emit EnrollmentOffered(id, controller, kind, validUntil, issuerEpoch);
    }

    /// @notice Accept an offer, binding the exact terms the controller inspected.
    /// @dev Reverts if the issuer replaced the offer (kind, expiry, or epoch) after the
    /// controller inspected it, so acceptance can never silently bind different terms.
    function acceptEnrollment(bytes32 id, Kind expectedKind, uint64 expectedValidUntil, uint64 expectedEpoch) external {
        Offer memory offer = offers[id];
        if (offer.controller == address(0) || offer.controller != msg.sender) revert Denied();
        if (offer.kind != expectedKind || offer.validUntil != expectedValidUntil || offer.epoch != expectedEpoch)
            revert Invalid();
        if (offer.epoch != issuerEpoch || offer.validUntil <= block.timestamp) revert Invalid();
        Record memory prior = records[id];
        if (prior.revoked || (prior.controller != address(0) &&
            (prior.controller != offer.controller || prior.kind != offer.kind))) revert AlreadyRegistered();
        // A live, unsuspended record can only be extended, never shortened or no-op renewed,
        // regardless of issuer epoch. Expired or suspended records may accept any future terms.
        if (prior.controller != address(0) && !prior.suspended && prior.validUntil >= offer.validUntil)
            revert AlreadyRegistered();
        delete offers[id];
        records[id] = Record(msg.sender, offer.kind, offer.validUntil, offer.epoch, false, false);
        emit Registered(id, msg.sender, offer.kind, offer.validUntil, offer.epoch);
    }

    function isActive(bytes32 id) external view returns (bool) {
        Record memory r = records[id];
        return r.controller != address(0) && !r.revoked && !r.suspended && r.validUntil > block.timestamp;
    }

    /// @notice Controller-initiated, final revocation. The ID can never be re-offered.
    function revoke(bytes32 id) external {
        Record storage r = records[id];
        if (r.controller == address(0) || r.revoked) revert Invalid();
        if (msg.sender != r.controller) revert Denied();
        r.revoked = true;
        r.suspended = false;
        delete offers[id];
        emit Revoked(id);
    }

    /// @notice Issuer-initiated suspension. Not final: the issuer cannot permanently burn
    /// an ID, and reinstatement still requires a fresh offer plus controller acceptance,
    /// so the issuer also cannot unilaterally restore a record.
    function suspend(bytes32 id) external {
        if (msg.sender != issuer) revert Denied();
        Record storage r = records[id];
        if (r.controller == address(0) || r.revoked || r.suspended) revert Invalid();
        r.suspended = true;
        delete offers[id];
        emit Suspended(id);
    }

    function renounceOwnership() public override onlyOwner { revert Denied(); }
}
