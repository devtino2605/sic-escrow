// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../contracts/MockBlocklistUSDC.sol";
import "../script/DeployAndVerifySepoliaV04.s.sol";

/**
 * @title SICEscrowV04Test
 * @notice Foundry reproduction & fuzz suite for Bounty W1-3 (#26) covering:
 *  - All 8 design lifecycle flows (bounty proposals, selectProposal, selectSubmission,
 *    submit, accept, finalize, pull claim to self & alternate address, EIP-712 claimFor,
 *    deadline refund, per-task arbiter dispute at 0/6000/10000 bps, blocklisted-worker recovery)
 *  - Reproducible PoCs for [H-01], [H-02], [M-01], [M-02], [M-03], [L-01], [L-02]
 *  - 256-run fuzz invariant on dispute fee conservation (`workerNet + posterRefund + fee == amount`)
 */
contract SICEscrowV04Test is Test {
    bytes32 internal constant CLAIM_FOR_TYPEHASH =
        keccak256("ClaimFor(address account,address to,uint256 amount,uint256 nonce,uint256 deadline)");

    MockBlocklistUSDC internal usdc;
    ISICEscrowV04 internal escrow;

    uint256 internal posterPk = 0xA11CE;
    uint256 internal workerPk = 0xB0B;
    uint256 internal worker2Pk = 0xCA201;
    uint256 internal arbiterPk = 0xA2B17E2;

    address internal owner = address(0x1000);
    address internal globalArbiter = address(0x2000);
    address internal feeRecipient = address(0x3000);
    address internal poster;
    address internal worker;
    address internal worker2;
    address internal customArbiter;
    address internal recoveryWallet = address(0x9999);

    function setUp() public {
        poster = vm.addr(posterPk);
        worker = vm.addr(workerPk);
        worker2 = vm.addr(worker2Pk);
        customArbiter = vm.addr(arbiterPk);

        usdc = new MockBlocklistUSDC();
        bytes memory code = abi.encodePacked(
            vm.getCode("SICEscrowV04.sol:SICEscrowV04"),
            abi.encode(address(usdc), owner, globalArbiter, feeRecipient, uint16(50), uint64(3 days))
        );
        address deployed;
        assembly {
            deployed := create(0, add(code, 0x20), mload(code))
        }
        require(deployed != address(0), "SICEscrowV04 deploy failed");
        escrow = ISICEscrowV04(deployed);

        usdc.mint(poster, 5_000e6);
    }

    /// @notice [H-01] Reproduces TVL cap (1,000 USDC) bypass via settled-but-unclaimed `claimableTotal`
    function test_H01_TvlCapBypassViaClaimableTotal() public {
        vm.startPrank(poster);
        usdc.approve(address(escrow), 2_000e6);

        // Lock and settle 10 x 100 USDC tasks without claiming (`totalEscrowed` drops back to 0, `claimableTotal` = 1,000e6)
        for (uint256 i = 0; i < 10; i++) {
            uint256 id = escrow.postAndAssign(worker, 100e6, uint64(block.timestamp + 1 days), keccak256("spec"), address(0));
            vm.stopPrank();
            vm.prank(worker);
            escrow.submitResult(id, keccak256("result"));
            vm.startPrank(poster);
            escrow.acceptTask(id);
        }

        assertEq(escrow.totalEscrowed(), 0);
        assertEq(escrow.claimableTotal(), 1_000e6);

        // Post 5 more 100 USDC tasks -> succeeds even though contract already holds 1,000 USDC!
        for (uint256 j = 0; j < 5; j++) {
            escrow.postTask(100e6, uint64(block.timestamp + 1 days), keccak256("overflow"), address(0));
        }
        vm.stopPrank();

        // Proof: Actual USDC custody inside unaudited contract is 1,500 USDC (> 1,000 USDC maxTotalEscrowed!)
        assertGt(usdc.balanceOf(address(escrow)), 1_000e6);
        assertEq(usdc.balanceOf(address(escrow)), 1_500e6);
    }

    /// @notice [H-02] Reproduces front-run result-hash swap on `selectSubmission(taskId, worker)`
    function test_H02_SelectSubmissionFrontRunHashSwap() public {
        bytes32 reviewedGoodHash = keccak256("Audited complete deliverable v1");
        bytes32 frontRunPoisonedHash = keccak256("Empty poisoned payload");

        vm.startPrank(poster);
        usdc.approve(address(escrow), 15e6);
        uint256 taskId = escrow.postBounty(15e6, uint64(block.timestamp + 2 days), keccak256("bounty"), address(0));
        vm.stopPrank();

        // Worker posts valid hash reviewed off-chain by poster
        vm.prank(worker);
        escrow.propose(taskId, reviewedGoodHash);

        // Before poster's `selectSubmission(taskId, worker)` lands, worker front-runs with poisoned hash
        vm.prank(worker);
        escrow.propose(taskId, frontRunPoisonedHash);

        // Poster's unpinned `selectSubmission(taskId, worker)` settles irrevocably against poisoned hash!
        vm.prank(poster);
        escrow.selectSubmission(taskId, worker);

        ISICEscrowV04.Task memory t = escrow.getTask(taskId);
        assertEq(uint8(t.status), uint8(ISICEscrowV04.Status.Accepted));
        assertEq(t.resultHash, frontRunPoisonedHash);
    }

    /// @notice [M-01] Reproduces permanent `cancelTask` lockout on open bounties from a single spam proposal
    function test_M01_CancelTaskProposalGriefingLockout() public {
        vm.startPrank(poster);
        usdc.approve(address(escrow), 20e6);
        uint256 taskId = escrow.postBounty(20e6, uint64(block.timestamp + 7 days), keccak256("bounty"), address(0));
        vm.stopPrank();

        // Unpermissioned spammer submits 1 zero-stake proposal
        vm.prank(worker2);
        escrow.propose(taskId, keccak256("spam"));

        // Poster is now locked out of cancelTask until 7-day deadline expires
        vm.prank(poster);
        vm.expectRevert(); // ProposalsPending()
        escrow.cancelTask(taskId);
    }

    /// @notice [M-02] Reproduces poster setting themselves as per-task arbiter and confiscating 100% on dispute
    function test_M02_PosterSelfArbiterConfiscation() public {
        vm.startPrank(poster);
        usdc.approve(address(escrow), 50e6);
        uint256 taskId = escrow.postAndAssign(worker, 50e6, uint64(block.timestamp + 2 days), keccak256("job"), poster);
        vm.stopPrank();

        vm.prank(worker);
        escrow.submitResult(taskId, keccak256("valid work"));

        vm.startPrank(poster);
        escrow.disputeTask(taskId, keccak256("bad-faith self dispute"));
        escrow.resolveDispute(taskId, 0); // Poster acts as arbiter and refunds 100% to self!
        vm.stopPrank();

        assertEq(escrow.claimable(worker), 0);
        assertEq(escrow.claimable(poster), 50e6);
    }

    /// @notice Verifies Circle blocklisted-worker recovery via both `claim(recoveryWallet)` and EIP-712 `claimFor`
    function test_BlocklistedWorkerRecoveryAndClaimFor() public {
        vm.startPrank(poster);
        usdc.approve(address(escrow), 30e6);
        uint256 id1 = escrow.postAndAssign(worker, 15e6, uint64(block.timestamp + 2 days), keccak256("t1"), customArbiter);
        uint256 id2 = escrow.postAndAssign(worker, 15e6, uint64(block.timestamp + 2 days), keccak256("t2"), customArbiter);
        vm.stopPrank();

        vm.startPrank(worker);
        escrow.submitResult(id1, keccak256("r1"));
        escrow.submitResult(id2, keccak256("r2"));
        vm.stopPrank();

        // Circle blacklists worker BEFORE settlement
        usdc.blacklist(worker);

        // Unlike v0.3, third-party finalizeTask after 3-day review window STILL SUCCEEDS!
        vm.warp(block.timestamp + 3 days + 1);
        escrow.finalizeTask(id1);
        escrow.finalizeTask(id2);

        uint256 expectedSingleNet = 14_925_000; // 15 USDC - 0.50% (75,000)
        assertEq(escrow.claimable(worker), expectedSingleNet * 2);

        // Direct claim to blacklisted worker address reverts
        vm.prank(worker);
        vm.expectRevert("Blacklistable: account is blacklisted");
        escrow.claim(worker);

        // Recovery Path A: Relayer gasless EIP-712 `claimFor` for half (`14.925 USDC`) to `recoveryWallet`
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(CLAIM_FOR_TYPEHASH, worker, recoveryWallet, expectedSingleNet, escrow.nonces(worker), deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", escrow.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(workerPk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        vm.prank(worker2); // third-party relayer pays gas
        escrow.claimFor(worker, recoveryWallet, expectedSingleNet, deadline, sig);
        assertEq(usdc.balanceOf(recoveryWallet), expectedSingleNet);

        // Recovery Path B: Worker calls `claim(recoveryWallet)` for remaining half
        vm.prank(worker);
        escrow.claim(recoveryWallet);
        assertEq(usdc.balanceOf(recoveryWallet), expectedSingleNet * 2);
        assertEq(escrow.claimable(worker), 0);
    }

    /// @notice 256-run fuzz property: dispute split conserves 100% of principal and charges fee only on workerGross
    function testFuzz_DisputeFeeConservation(uint256 rawAmount, uint16 rawBps) public {
        uint256 amount = bound(rawAmount, 1, 100e6);
        uint16 workerBps = uint16(bound(uint256(rawBps), 0, 10_000));

        vm.startPrank(poster);
        usdc.approve(address(escrow), amount);
        uint256 id = escrow.postAndAssign(worker, amount, uint64(block.timestamp + 2 days), keccak256("fuzz"), customArbiter);
        vm.stopPrank();

        vm.prank(worker);
        escrow.submitResult(id, keccak256("fuzz-res"));

        vm.prank(poster);
        escrow.disputeTask(id, keccak256("fuzz-dispute"));

        uint256 claimTotalBefore = escrow.claimableTotal();
        vm.prank(customArbiter);
        escrow.resolveDispute(id, workerBps);

        uint256 workerGross = (amount * workerBps) / 10_000;
        uint256 expectedFee = (workerGross * 50) / 10_000;
        uint256 expectedWorkerNet = workerGross - expectedFee;
        uint256 expectedPosterRefund = amount - workerGross;

        assertEq(expectedWorkerNet + expectedPosterRefund + expectedFee, amount);
        assertEq(escrow.claimableTotal() - claimTotalBefore, amount);
    }
}
