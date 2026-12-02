// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IWETH {
    function deposit() external payable;
}

/// Local experiment recorder. The test audits ordering from receipts and state.
contract Commitment {
    address public immutable owner = msg.sender;
    IWETH public constant weth = IWETH(0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2);
    bytes32[2] private selected;
    uint256 public committedAt;
    uint256 public executionCount;
    bytes32 public rollingHash;

    event Committed(bytes32 first, bytes32 second);
    event Executed(uint256 marker, address sender, uint256 value);

    function commit(bytes32 first, bytes32 second) external {
        require(msg.sender == owner, "owner required");
        require(committedAt == 0 && first != second, "invalid commitment");
        selected = [first, second];
        committedAt = block.number;
        emit Committed(first, second);
    }

    function orderedCommitment() external view returns (bytes32, bytes32) {
        return (selected[0], selected[1]);
    }

    function execute(uint256 marker) external payable {
        require(committedAt != 0 && block.number > committedAt, "commit first");
        weth.deposit{value: msg.value}();
        rollingHash = keccak256(abi.encodePacked(rollingHash, msg.sender, marker));
        executionCount++;
        emit Executed(marker, msg.sender, msg.value);
    }
}
