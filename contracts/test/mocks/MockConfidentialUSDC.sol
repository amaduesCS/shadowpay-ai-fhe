// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE, ebool, euint64} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaBscConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {IERC7984} from "../../src/interfaces/IERC7984.sol";

/// @title MockConfidentialUSDC
/// @notice Test-only ERC-7984 compliant confidential stablecoin mirroring BSC Testnet cUSDCMock.
/// @dev Enforces operator authorization, `FHE.isSenderAllowed(amount)` handle checks, and
///      ERC-7984 silent-zero transfers when sender balance is insufficient.
contract MockConfidentialUSDC is ZamaBscConfig, IERC7984 {
    string public constant name = "Confidential USDC Mock";
    string public constant symbol = "cUSDC";
    uint8 public constant decimals = 6;

    mapping(address => euint64) private _balances;
    mapping(address => mapping(address => uint48)) private _operators;

    error UnauthorizedOperator(address holder, address spender);
    error SenderNotAllowedForHandle();

    /// @notice Mints confidential tokens in tests.
    function mint(address to, uint64 clearAmount) external {
        euint64 current = _balanceOf(to);
        euint64 updated = FHE.add(current, clearAmount);
        _setBalance(to, updated);
    }

    function confidentialBalanceOf(address account) external view override returns (euint64) {
        return _balances[account];
    }

    function setOperator(address operator, uint48 until) external override {
        _operators[msg.sender][operator] = until;
    }

    function isOperator(address holder, address spender) public view override returns (bool) {
        return holder == spender || _operators[holder][spender] >= block.timestamp;
    }

    function confidentialTransfer(address to, euint64 amount) external override returns (euint64 transferred) {
        if (!FHE.isSenderAllowed(amount)) revert SenderNotAllowedForHandle();
        return _transfer(msg.sender, to, amount);
    }

    function confidentialTransferFrom(address from, address to, euint64 amount)
        external
        override
        returns (euint64 transferred)
    {
        if (!isOperator(from, msg.sender)) revert UnauthorizedOperator(from, msg.sender);
        if (!FHE.isSenderAllowed(amount)) revert SenderNotAllowedForHandle();
        return _transfer(from, to, amount);
    }

    function _transfer(address from, address to, euint64 amount) internal returns (euint64 transferred) {
        euint64 fromBal = _balanceOf(from);
        ebool hasEnough = FHE.le(amount, fromBal);
        transferred = FHE.select(hasEnough, amount, FHE.asEuint64(0));

        _setBalance(from, FHE.sub(fromBal, transferred));
        _setBalance(to, FHE.add(_balanceOf(to), transferred));

        // Grant transient access to caller (the escrow operator) so it can credit `transferred`
        FHE.allowThis(transferred);
        FHE.allow(transferred, from);
        FHE.allow(transferred, to);
        FHE.allowTransient(transferred, msg.sender);
    }

    function _balanceOf(address account) internal returns (euint64) {
        euint64 bal = _balances[account];
        return FHE.isInitialized(bal) ? bal : FHE.asEuint64(0);
    }

    function _setBalance(address account, euint64 updated) internal {
        _balances[account] = updated;
        FHE.allowThis(updated);
        FHE.allow(updated, account);
    }
}
