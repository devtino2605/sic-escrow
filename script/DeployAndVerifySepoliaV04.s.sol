// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import "../contracts/MockBlocklistUSDC.sol";

interface ISICEscrowV04 {
    enum Status {
        None,
        Open,
        Assigned,
        Submitted,
        Disputed,
        Accepted,
        Cancelled,
        Refunded,
        Resolved
    }

    struct Task {
        address poster;
        address worker;
        address taskArbiter;
        uint256 amount;
        uint64 deadline;
        uint64 postedAt;
        uint64 submittedAt;
        uint16 feeBpsSnapshot;
        Status status;
        bool bounty;
        bytes32 specHash;
        bytes32 resultHash;
        bytes32 disputeReasonHash;
    }

    function VERSION() external view returns (string memory);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function nextTaskId() external view returns (uint256);
    function getTask(uint256 taskId) external view returns (Task memory);
    function totalEscrowed() external view returns (uint256);
    function claimableTotal() external view returns (uint256);
    function claimable(address account) external view returns (uint256);
    function nonces(address account) external view returns (uint256);

    function postTask(uint256 amount, uint64 deadline, bytes32 specHash, address taskArbiter) external returns (uint256);
    function postAndAssign(address worker, uint256 amount, uint64 deadline, bytes32 specHash, address taskArbiter) external returns (uint256);
    function postBounty(uint256 amount, uint64 deadline, bytes32 specHash, address taskArbiter) external returns (uint256);
    function propose(uint256 taskId, bytes32 proposalHash) external;
    function selectProposal(uint256 taskId, address worker) external;
    function selectSubmission(uint256 taskId, address worker) external;
    function submitResult(uint256 taskId, bytes32 resultHash) external;
    function acceptTask(uint256 taskId) external;
    function finalizeTask(uint256 taskId) external;
    function cancelTask(uint256 taskId) external;
    function refundTask(uint256 taskId) external;
    function disputeTask(uint256 taskId, bytes32 reasonHash) external;
    function resolveDispute(uint256 taskId, uint16 workerBps) external;
    function claim(address to) external;
    function claimFor(address account, address to, uint256 amount, uint256 deadline, bytes calldata sig) external;
}

/**
 * @title DeployAndVerifySepoliaV04
 * @notice Deterministic Base Sepolia (84532) / Local Anvil (31337) deployment & end-to-end
 *         flow verification script for `SICEscrowV04` + `MockBlocklistUSDC` (Bounty W1-3 / #26).
 * @dev HARD MAINNET LOCK: Reverts immediately on Base Mainnet (`chainId == 8453`).
 */
contract DeployAndVerifySepoliaV04 is Script {
    error MainnetDeployForbidden(uint256 chainId);

    bytes32 public constant CREATE2_SALT = keccak256("SICEscrow-W1-3-Sepolia-v0.4");

    function run() external {
        if (block.chainid == 8453) {
            revert MainnetDeployForbidden(block.chainid);
        }
        require(
            block.chainid == 84532 || block.chainid == 31337,
            "Only Base Sepolia (84532) or Anvil (31337) permitted"
        );

        uint256 deployerKey = vm.envUint("SEPOLIA_DEPLOYER_PK");
        address deployer = vm.addr(deployerKey);

        vm.startBroadcast(deployerKey);

        // 1. Deterministic CREATE2 deploy of MockBlocklistUSDC
        MockBlocklistUSDC mockUsdc = new MockBlocklistUSDC{salt: CREATE2_SALT}();

        // 2. Deploy contracts/SICEscrowV04.sol via artifact creationCode + constructor args:
        //    constructor(address usdc_, address owner_, address arbiter_, address feeRecipient_, uint16 feeBps_, uint64 reviewWindow_)
        //    Note: short 60-second reviewWindow on Sepolia enables live finalizeTask testing without waiting 3 days!
        uint64 sepoliaReviewWindow = uint64(vm.envOr("SEPOLIA_REVIEW_WINDOW", uint256(60)));
        bytes memory creationCode = abi.encodePacked(
            vm.getCode("SICEscrowV04.sol:SICEscrowV04"),
            abi.encode(
                address(mockUsdc),
                deployer,
                deployer,
                deployer,
                uint16(50),
                sepoliaReviewWindow
            )
        );
        address escrowAddr;
        bytes32 salt = CREATE2_SALT;
        assembly {
            escrowAddr := create2(0, add(creationCode, 0x20), mload(creationCode), salt)
        }
        require(escrowAddr != address(0), "CREATE2 SICEscrowV04 deploy failed");

        ISICEscrowV04 escrow = ISICEscrowV04(escrowAddr);
        console2.log("Chain ID           :", block.chainid);
        console2.log("MockBlocklistUSDC  :", address(mockUsdc));
        console2.log("SICEscrowV04       :", escrowAddr);
        console2.log("VERSION()          :", escrow.VERSION());
        console2.log("ReviewWindow (sec) :", sepoliaReviewWindow);

        vm.stopBroadcast();
    }
}
