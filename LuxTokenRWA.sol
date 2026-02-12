// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

// OpenZeppelin v5 via npm CDN (these resolve in Remix)
import {ERC20}    from "https://cdn.jsdelivr.net/npm/@openzeppelin/contracts@5.1.0/token/ERC20/ERC20.sol";
import {Ownable}  from "https://cdn.jsdelivr.net/npm/@openzeppelin/contracts@5.1.0/access/Ownable.sol";
import {Pausable} from "https://cdn.jsdelivr.net/npm/@openzeppelin/contracts@5.1.0/utils/Pausable.sol";

/// @title Lux Token ticket (LUX) — fixed supply, KYC toggle, snapshots, and pre-launch LP guard
contract LuxRWA is ERC20, Ownable, Pausable {
    // ---------------- KYC ----------------
    bool public kycEnabled;
    mapping(address => bool) public isKyc;     // approved wallets
    mapping(address => bool) public isExempt;  // bypass KYC (e.g., pool, owner, sale)

    event KycEnabled(bool enabled);
    event KycUpdated(address indexed user, bool approved);
    event ExemptUpdated(address indexed user, bool exempt);

    // ---------------- Pre-launch guard ----------------
    bool public prelaunchGuard = true; // while true, block approvals to unknown spenders and transfers to unknown contracts
    mapping(address => bool) public allowedSpender;   // who can be approved as spender (e.g., POOL)
    mapping(address => bool) public allowedRecipient; // which contracts can receive transfers (e.g., POOL)
    event PrelaunchGuardSet(bool enabled);
    event AllowedSpenderSet(address indexed spender, bool allowed);
    event AllowedRecipientSet(address indexed recipient, bool allowed);

    // ---------------- Snapshot (minimal, OZ-like) ----------------
    struct Snapshots { uint256[] ids; uint256[] values; }
    mapping(address => Snapshots) private _accountSnapshots;
    Snapshots private _totalSupplySnapshots;
    uint256 private _currentSnapshotId;

    mapping(address => bool) public isSnapshotter; // owner-managed allowlist
    event Snapshot(uint256 id);
    event SnapshotterUpdated(address indexed account, bool allowed);

    // ---------------- Constructor ----------------
    constructor(address initialOwner)
        ERC20("Lux Token RWA", "LUX")
        Ownable(initialOwner)
    {
        require(initialOwner != address(0), "owner=0");
        _mint(initialOwner, 10_000_000 * 10 ** decimals());
        isExempt[initialOwner] = true;
        isSnapshotter[initialOwner] = true; // owner can snapshot by default
        emit SnapshotterUpdated(initialOwner, true);
    }

    // ---------------- Admin: KYC & Pause ----------------
    function setKycEnabled(bool enabled) external onlyOwner {
        kycEnabled = enabled;
        emit KycEnabled(enabled);
    }

    function setKyc(address user, bool approved) external onlyOwner {
        isKyc[user] = approved;
        emit KycUpdated(user, approved);
    }

    function setExempt(address user, bool exempt_) external onlyOwner {
        isExempt[user] = exempt_;
        emit ExemptUpdated(user, exempt_);
    }

    function pause() external onlyOwner { _pause(); }
    function unpause() external onlyOwner { _unpause(); }

    // ---------------- Admin: pre-launch guard ----------------
    function setPrelaunchGuard(bool enabled) external onlyOwner {
        prelaunchGuard = enabled;
        emit PrelaunchGuardSet(enabled);
    }

    function setAllowedSpender(address spender, bool allowed) external onlyOwner {
        allowedSpender[spender] = allowed;
        emit AllowedSpenderSet(spender, allowed);
    }

    function setAllowedRecipient(address recipient, bool allowed) external onlyOwner {
        allowedRecipient[recipient] = allowed;
        emit AllowedRecipientSet(recipient, allowed);
    }

    // ---------------- Admin: Snapshotter allowlist ----------------
    function setSnapshotter(address account, bool allowed) external onlyOwner {
        isSnapshotter[account] = allowed;
        emit SnapshotterUpdated(account, allowed);
    }

    // ---------------- Snapshot API ----------------
    function createSnapshot() external returns (uint256) {
        require(isSnapshotter[msg.sender] || msg.sender == owner(), "not snapshotter");
        _currentSnapshotId += 1;
        emit Snapshot(_currentSnapshotId);
        return _currentSnapshotId;
    }

    function currentSnapshotId() external view returns (uint256) {
        return _currentSnapshotId;
    }

    function balanceOfAt(address account, uint256 snapshotId) external view returns (uint256) {
        (bool snap, uint256 value) = _valueAt(snapshotId, _accountSnapshots[account]);
        return snap ? value : balanceOf(account);
    }

    function totalSupplyAt(uint256 snapshotId) external view returns (uint256) {
        (bool snap, uint256 value) = _valueAt(snapshotId, _totalSupplySnapshots);
        return snap ? value : totalSupply();
    }

    // ---------------- ERC20 hooks & overrides ----------------

    /// @dev Gate approvals while prelaunchGuard=true. Users can only approve whitelisted spenders (e.g., your POOL).
    function approve(address spender, uint256 value) public override returns (bool) {
        if (prelaunchGuard) {
            require(
                allowedSpender[spender] || isExempt[_msgSender()] || _msgSender() == owner(),
                "prelaunch: spender not allowed"
            );
        }
        return super.approve(spender, value);
    }

    /// @dev KYC + prelaunch guard + snapshots + pause.
    function _update(address from, address to, uint256 value) internal override whenNotPaused {
        // KYC gate (transfers only; not mint/burn)
        if (kycEnabled && from != address(0) && to != address(0)) {
            require(isExempt[from] || isKyc[from], "KYC: sender not approved");
            require(isExempt[to]   || isKyc[to],   "KYC: recipient not approved");
        }

        // Pre-launch: block transfers to unknown contracts (EOAs are ok)
        if (prelaunchGuard && from != address(0) && to != address(0)) {
            if (_isContract(to)) {
                require(
                    allowedRecipient[to] || isExempt[from] || isExempt[to] || _msgSender() == owner(),
                    "prelaunch: recipient blocked"
                );
            }
        }

        // Snapshot writes capture balances/supply BEFORE the state changes
        _beforeTokenTransferSnapshot(from, to);

        super._update(from, to, value);
    }

    // ---------------- Snapshot internals (lightweight, OZ-like) ----------------
    function _beforeTokenTransferSnapshot(address from, address to) private {
        if (_currentSnapshotId == 0) return; // no snapshots created yet => no-op

        // mint or burn changes totalSupply
        if (from == address(0) || to == address(0)) {
            _updateTotalSupplySnapshot();
        }

        if (from != address(0)) _updateAccountSnapshot(from);
        if (to   != address(0)) _updateAccountSnapshot(to);
    }

    function _updateAccountSnapshot(address account) private {
        _updateSnapshot(_accountSnapshots[account], super.balanceOf(account));
    }

    function _updateTotalSupplySnapshot() private {
        _updateSnapshot(_totalSupplySnapshots, super.totalSupply());
    }

    function _updateSnapshot(Snapshots storage snapshots, uint256 currentValue) private {
        uint256 currentId = _currentSnapshotId;
        if (_lastSnapshotId(snapshots.ids) < currentId) {
            snapshots.ids.push(currentId);
            snapshots.values.push(currentValue);
        }
    }

    function _lastSnapshotId(uint256[] storage ids) private view returns (uint256) {
        return ids.length == 0 ? 0 : ids[ids.length - 1];
    }

    function _valueAt(uint256 snapshotId, Snapshots storage snapshots) private view returns (bool, uint256) {
        require(snapshotId > 0 && snapshotId <= _currentSnapshotId, "bad snapshotId");
        uint256 index = _findSnapshotIndex(snapshots.ids, snapshotId);
        if (index == type(uint256).max) return (false, 0);
        return (true, snapshots.values[index]);
    }

    // binary search for exact snapshotId; returns max uint if not found
    function _findSnapshotIndex(uint256[] storage ids, uint256 snapshotId) private view returns (uint256) {
        uint256 low = 0;
        uint256 high = ids.length;
        while (low < high) {
            uint256 mid = (low + high) >> 1;
            uint256 midId = ids[mid];
            if (midId == snapshotId) return mid;
            if (midId < snapshotId) low = mid + 1;
            else high = mid;
        }
        return type(uint256).max; // not found
    }

    function _isContract(address a) private view returns (bool) {
        return a.code.length > 0;
    }
}
