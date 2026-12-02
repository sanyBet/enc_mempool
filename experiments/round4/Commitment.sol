// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IWETH4 { function deposit() external payable; }

contract Commitment4 {
    address public immutable owner = msg.sender;
    IWETH4 public constant weth = IWETH4(0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2);
    bytes32[] private selected;
    uint256 public committedAt;
    uint256 public executionCount;
    bytes32 public rollingHash;
    event Committed(bytes32[] ordered);
    event Executed(uint256 marker, address sender, uint256 value);

    function commit(bytes32[] calldata ordered) external {
        require(msg.sender == owner && committedAt == 0 && ordered.length > 0, "invalid commit");
        selected = ordered;
        committedAt = block.number;
        emit Committed(ordered);
    }
    function orderedCommitment() external view returns (bytes32[] memory) { return selected; }
    function execute(uint256 marker) external payable {
        require(committedAt != 0 && block.number > committedAt, "commit first");
        weth.deposit{value: msg.value}();
        rollingHash = keccak256(abi.encodePacked(rollingHash, msg.sender, marker));
        executionCount++;
        emit Executed(marker, msg.sender, msg.value);
    }
}
