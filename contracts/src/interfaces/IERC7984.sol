// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {euint64} from "@fhevm/solidity/lib/FHE.sol";

/// @title IERC7984
/// @notice Minimal ERC-7984 Confidential Fungible Token interface compatible with
///         Zama FHEVM & OpenZeppelin Confidential Contracts (e.g., BSC Testnet cUSDCMock / cUSDT).
interface IERC7984 {
    /// @notice Returns the encrypted token balance handle of `account`.
    function confidentialBalanceOf(address account) external view returns (euint64);

    /// @notice Grants `operator` permission to transfer caller's confidential tokens until `until` (Unix timestamp).
    function setOperator(address operator, uint48 until) external;

    /// @notice Returns whether `spender` is currently an active operator for `holder`.
    function isOperator(address holder, address spender) external view returns (bool);

    /// @notice Transfers an encrypted `amount` handle from `msg.sender` to `to`.
    /// @dev Returns the actually transferred encrypted amount (encrypted 0 on insufficient balance).
    function confidentialTransfer(address to, euint64 amount) external returns (euint64 transferred);

    /// @notice Transfers an encrypted `amount` handle from `from` to `to` (caller must be `from` or operator).
    /// @dev Returns the actually transferred encrypted amount (encrypted 0 on insufficient balance).
    function confidentialTransferFrom(address from, address to, euint64 amount) external returns (euint64 transferred);
}
