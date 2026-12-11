// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

/// @notice Candidate Business Network opt-in registry, separate from deployed binder.
/// @dev No PII or predictable-PII hashes. ID is an opaque randomly allocated identifier.
/// Issuer verifies canonical existing Human/Enterprise identity and obtains disclosure consent
/// off-chain before creating a time-bounded offer. Controller accepts in its own transaction.
/// This is a reference contract, not an ERC or production deployment.
contract BusinessNetworkRegistry is Ownable2Step {
    enum Kind { None, Human, Enterprise }
    struct Offer { address controller; Kind kind; uint64 validUntil; uint64 epoch; }
    struct Record { address controller; Kind kind; uint64 validUntil; uint64 epoch; bool revoked; }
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

    constructor(address initialOwner, address initialIssuer) Ownable(initialOwner) {
        if (initialIssuer == address(0)) revert Invalid();
        issuer = initialIssuer;
    }

    function setIssuer(address next) external onlyOwner {
        if (next == address(0) || next == issuer) revert Invalid();
        issuer = next;
        ++issuerEpoch; // old offers and attestations are no longer current
        emit IssuerChanged(next, issuerEpoch);
    }

    function offerEnrollment(bytes32 id, address controller, Kind kind, uint64 validUntil) external {
        if (msg.sender != issuer) revert Denied();
        if (id == bytes32(0) || controller == address(0) || kind == Kind.None ||
            validUntil <= block.timestamp || validUntil > block.timestamp + 365 days) revert Invalid();
        Record memory prior = records[id];
        // IDs cannot change their original controller or type in this minimal reference.
        // Recovery/rotation is a separate audited milestone. Revocation is final.
        if (prior.revoked || (prior.controller != address(0) &&
            (prior.controller != controller || prior.kind != kind))) revert AlreadyRegistered();
        // Issuer may offer renewal; it never changes an existing active record without acceptance.
        offers[id] = Offer(controller, kind, validUntil, issuerEpoch);
        emit EnrollmentOffered(id, controller, kind, validUntil, issuerEpoch);
    }

    function acceptEnrollment(bytes32 id) external {
        Offer memory offer = offers[id];
        if (offer.controller == address(0) || offer.controller != msg.sender) revert Denied();
        if (offer.epoch != issuerEpoch || offer.validUntil <= block.timestamp) revert Invalid();
        Record memory prior = records[id];
        if (prior.revoked || (prior.controller != address(0) &&
            (prior.controller != offer.controller || prior.kind != offer.kind))) revert AlreadyRegistered();
        if (prior.controller != address(0) && prior.epoch == issuerEpoch && prior.validUntil >= offer.validUntil)
            revert AlreadyRegistered();
        delete offers[id];
        records[id] = Record(msg.sender, offer.kind, offer.validUntil, offer.epoch, false);
        emit Registered(id, msg.sender, offer.kind, offer.validUntil, offer.epoch);
    }

    function isActive(bytes32 id) external view returns (bool) {
        Record memory r = records[id];
        return r.controller != address(0) && !r.revoked && r.epoch == issuerEpoch && r.validUntil > block.timestamp;
    }

    function revoke(bytes32 id) external {
        Record storage r = records[id];
        if (r.controller == address(0) || r.revoked) revert Invalid();
        if (msg.sender != r.controller && msg.sender != issuer) revert Denied();
        r.revoked = true;
        delete offers[id];
        emit Revoked(id);
    }

    function renounceOwnership() public override onlyOwner { revert Denied(); }
}
