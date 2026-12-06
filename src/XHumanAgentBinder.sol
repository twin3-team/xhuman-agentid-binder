// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Ownable2Step, Ownable} from "@openzeppelin/contracts/access/Ownable2Step.sol";

/// @notice Binance Agent ID registry (SPACE ID "AI" collection, BNB Chain).
interface IAgentIdRegistry {
    function balanceOf(address owner) external view returns (uint256);
    function handleOf(address owner) external view returns (string memory);
}

/// @notice Minimal view of the xHuman / Twin3 Human SBT (ERC-721, soulbound).
interface IHumanSbt {
    function ownerOf(uint256 tokenId) external view returns (address);
}

/// @title XHumanAgentBinder
/// @notice Links a Binance Agent ID wallet (name.ai) to one xHuman-verified human (Twin3 Human SBT).
///         Other dApps can gate access with `isVerifiedHuman(agent)`: "this Agent ID is backed by a verified human".
/// @dev Non-upgradeable. The only privileged role is `owner`, which can rotate the attestation `signer`
///      (ownership cannot be renounced). The signer (an xHuman backend key) attests that the SBT holder consented
///      to the link. The agent wallet itself must send the bind transaction, so it proves control of the Agent ID.
///      One agent <-> one SBT tokenId. tokenId 0 is never valid.
///      v1.1: every binding records the `signerEpoch` it was attested under. `setSigner` advances the epoch, so
///      rotating a (possibly compromised) signer retires ALL bindings made under the old signer at once: they read
///      as unbound and their slots can be re-bound. The SBT holder can also end a binding (`unbindByHuman`).
contract XHumanAgentBinder is EIP712, Ownable2Step {
    // ---- immutables ----
    IAgentIdRegistry public immutable AGENT_ID_REGISTRY;
    IHumanSbt public immutable HUMAN_SBT;

    // ---- EIP-712 ----
    bytes32 public constant BIND_TYPEHASH =
        keccak256("Bind(address agent,uint256 tokenId,address sbtOwner,uint256 nonce,uint256 deadline)");

    // ---- state ----
    address public signer;

    /// @notice Incremented by every `setSigner`; bindings from an older epoch are void.
    uint64 public signerEpoch;

    struct Binding {
        uint256 tokenId; // 0 = not bound
        address sbtOwner; // SBT holder at bind time (used to detect burn / re-mint)
        uint64 boundAt;
        uint64 epoch; // signerEpoch the attestation was checked under
    }

    mapping(address agent => Binding) private _bindings;
    mapping(uint256 tokenId => address agent) private _agentOf;
    mapping(address agent => uint256) public nonces;

    // ---- events ----
    event Bound(address indexed agent, uint256 indexed tokenId, address sbtOwner, string handle);
    event Unbound(address indexed agent, uint256 indexed tokenId, address indexed by);
    event NonceInvalidated(address indexed agent, uint256 newNonce);
    event SignerChanged(address indexed oldSigner, address indexed newSigner, uint64 newEpoch);

    // ---- errors ----
    error NoAgentId();
    error InvalidToken();
    error AlreadyBound();
    error TokenAlreadyBound();
    error NotBound();
    error Expired();
    error BadSigner();
    error SbtOwnerMismatch();
    error NotAuthorized();
    error ZeroAddress();
    error RenounceDisabled();
    error SameSigner();

    constructor(address registry, address sbt, address initialSigner, address initialOwner)
        EIP712("XHumanAgentBinder", "1")
        Ownable(initialOwner)
    {
        if (registry == address(0) || sbt == address(0) || initialSigner == address(0)) revert ZeroAddress();
        AGENT_ID_REGISTRY = IAgentIdRegistry(registry);
        HUMAN_SBT = IHumanSbt(sbt);
        signer = initialSigner;
        emit SignerChanged(address(0), initialSigner, 0);
    }

    // ------------------------------------------------------------------
    // Bind / unbind
    // ------------------------------------------------------------------

    /// @notice Bind msg.sender (must hold a Binance Agent ID) to `tokenId`, using a signer attestation.
    function bind(uint256 tokenId, uint256 deadline, bytes calldata signature) external {
        address agent = msg.sender;
        if (block.timestamp > deadline) revert Expired();
        if (AGENT_ID_REGISTRY.balanceOf(agent) == 0) revert NoAgentId();
        if (tokenId == 0) revert InvalidToken();
        if (_isLive(agent)) revert AlreadyBound();
        address prevAgent = _agentOf[tokenId];
        if (prevAgent != address(0) && _isLive(prevAgent)) revert TokenAlreadyBound();

        address sbtOwner = _sbtOwner(tokenId);
        if (sbtOwner == address(0)) revert InvalidToken();

        uint256 nonce = nonces[agent]++;
        bytes32 digest =
            _hashTypedDataV4(keccak256(abi.encode(BIND_TYPEHASH, agent, tokenId, sbtOwner, nonce, deadline)));
        if (ECDSA.recover(digest, signature) != signer) revert BadSigner();

        // Clear stale (old-epoch) leftovers so both reverse links stay one-to-one.
        uint256 staleToken = _bindings[agent].tokenId;
        if (staleToken != 0 && _agentOf[staleToken] == agent) delete _agentOf[staleToken];
        if (prevAgent != address(0) && _bindings[prevAgent].tokenId == tokenId) delete _bindings[prevAgent];

        _bindings[agent] = Binding(tokenId, sbtOwner, uint64(block.timestamp), signerEpoch);
        _agentOf[tokenId] = agent;
        emit Bound(agent, tokenId, sbtOwner, _handle(agent));
    }

    /// @notice The agent removes its own binding.
    function unbind() external {
        _unbind(msg.sender, msg.sender);
    }

    /// @notice The current holder of the bound Human SBT ends the binding (the human withdraws consent).
    ///         Also invalidates any unused attestation for `agent`.
    function unbindByHuman(address agent) external {
        uint256 tokenId = _bindings[agent].tokenId;
        if (tokenId == 0) revert NotBound();
        if (msg.sender != _sbtOwner(tokenId)) revert NotAuthorized();
        uint256 newNonce = ++nonces[agent];
        emit NonceInvalidated(agent, newNonce);
        _unbind(agent, msg.sender);
    }

    /// @notice The attestation signer withdraws consent for `agent`: ends an existing binding AND invalidates any
    ///         outstanding (unused) attestation by advancing the agent's nonce. Safe to call while unbound.
    function revoke(address agent) external {
        if (msg.sender != signer) revert NotAuthorized();
        uint256 newNonce = ++nonces[agent];
        emit NonceInvalidated(agent, newNonce);
        if (_bindings[agent].tokenId != 0) _unbind(agent, msg.sender);
    }

    function _unbind(address agent, address by) private {
        uint256 tokenId = _bindings[agent].tokenId;
        if (tokenId == 0) revert NotBound();
        delete _bindings[agent];
        if (_agentOf[tokenId] == agent) delete _agentOf[tokenId];
        emit Unbound(agent, tokenId, by);
    }

    // ------------------------------------------------------------------
    // Admin (only signer rotation)
    // ------------------------------------------------------------------

    /// @notice Rotate the attestation signer. Advances `signerEpoch`, which voids every existing binding.
    /// @dev Unused, unexpired attestations are bound to the signer key, not the epoch: never rotate back to a
    ///      retired key (attestations live at most 10 minutes in the xHuman backend).
    function setSigner(address newSigner) external onlyOwner {
        if (newSigner == address(0)) revert ZeroAddress();
        if (newSigner == signer) revert SameSigner();
        uint64 newEpoch = ++signerEpoch;
        emit SignerChanged(signer, newSigner, newEpoch);
        signer = newSigner;
    }

    /// @dev Disabled: without an owner the signer could never be rotated again.
    function renounceOwnership() public view override onlyOwner {
        revert RenounceDisabled();
    }

    // ------------------------------------------------------------------
    // Views for other dApps
    // ------------------------------------------------------------------

    /// @return true iff `agent` still holds an Agent ID, is bound, and the bound SBT still belongs to the
    ///         same holder it was bound to. Does not revert when the registry/SBT revert (returns false).
    /// @dev Assumes SBT token ids are never re-issued (true for the Twin3 SBT: ids are monotonic). If a token id
    ///      were burned and re-minted to the same holder, the old binding would read as valid again.
    function isVerifiedHuman(address agent) external view returns (bool) {
        Binding memory b = _bindings[agent];
        if (b.tokenId == 0 || b.epoch != signerEpoch) return false;
        if (_sbtOwner(b.tokenId) != b.sbtOwner) return false;
        try AGENT_ID_REGISTRY.balanceOf(agent) returns (uint256 n) {
            return n > 0;
        } catch {
            return false;
        }
    }

    /// @return tokenId bound Human SBT tokenId, or 0 when unbound (or bound under a retired signer epoch).
    function humanOf(address agent) external view returns (uint256 tokenId) {
        return _isLive(agent) ? _bindings[agent].tokenId : 0;
    }

    /// @return agent bound to `tokenId`, or address(0) when none (or bound under a retired signer epoch).
    function agentOf(uint256 tokenId) external view returns (address agent) {
        agent = _agentOf[tokenId];
        if (agent != address(0) && !_isLive(agent)) return address(0);
    }

    /// @notice The current-epoch binding of `agent`; all zeros when none.
    function bindingOf(address agent) external view returns (uint256 tokenId, address sbtOwner, uint64 boundAt) {
        if (!_isLive(agent)) return (0, address(0), 0);
        Binding memory b = _bindings[agent];
        return (b.tokenId, b.sbtOwner, b.boundAt);
    }

    /// @return the Agent ID handle ("alice" for alice.ai), or "" when none. Convenience passthrough.
    function agentHandle(address agent) external view returns (string memory) {
        return AGENT_ID_REGISTRY.handleOf(agent);
    }

    /// @notice EIP-712 digest the signer must sign for the next bind of `agent`.
    function bindDigest(address agent, uint256 tokenId, address sbtOwner, uint256 deadline)
        external
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(BIND_TYPEHASH, agent, tokenId, sbtOwner, nonces[agent], deadline)));
    }

    function _isLive(address agent) private view returns (bool) {
        Binding storage b = _bindings[agent];
        return b.tokenId != 0 && b.epoch == signerEpoch;
    }

    function _handle(address agent) private view returns (string memory h) {
        try AGENT_ID_REGISTRY.handleOf(agent) returns (string memory v) {
            return v;
        } catch {
            return "";
        }
    }

    function _sbtOwner(uint256 tokenId) private view returns (address o) {
        try HUMAN_SBT.ownerOf(tokenId) returns (address a) {
            return a;
        } catch {
            return address(0);
        }
    }
}
