// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title MockBlocklistUSDC
 * @notice 6-decimal test ERC-20 mirroring Circle FiatToken's `blacklist` / `unblacklist` / `isBlacklisted`
 *         semantics so `SICEscrowV04` pull-based `claim(to)` and EIP-712 `claimFor(...)` recovery paths
 *         can be verified end-to-end on Base Sepolia (84532) and Anvil (31337).
 * @dev TESTNET / LOCAL ONLY. Upstream `src/MockUSDC.sol` has no blocklist state.
 */
contract MockBlocklistUSDC {
    string public constant name = "Mock Blocklist USDC (Sepolia Test)";
    string public constant symbol = "mUSDC";
    uint8 public constant decimals = 6;

    address public immutable blacklister;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public isBlacklisted;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Blacklisted(address indexed account);
    event UnBlacklisted(address indexed account);

    error OnlyBlacklister();

    constructor() {
        if (block.chainid == 8453) {
            revert("MockBlocklistUSDC: Base Mainnet deployment forbidden");
        }
        blacklister = msg.sender;
    }

    modifier notBlacklisted(address account) {
        require(!isBlacklisted[account], "Blacklistable: account is blacklisted");
        _;
    }

    function blacklist(address account) external {
        if (msg.sender != blacklister) revert OnlyBlacklister();
        isBlacklisted[account] = true;
        emit Blacklisted(account);
    }

    function unblacklist(address account) external {
        if (msg.sender != blacklister) revert OnlyBlacklister();
        isBlacklisted[account] = false;
        emit UnBlacklisted(account);
    }

    function mint(address to, uint256 amount) external notBlacklisted(to) {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount)
        external
        notBlacklisted(msg.sender)
        notBlacklisted(spender)
        returns (bool)
    {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount)
        external
        notBlacklisted(msg.sender)
        notBlacklisted(to)
        returns (bool)
    {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount)
        external
        notBlacklisted(msg.sender)
        notBlacklisted(from)
        notBlacklisted(to)
        returns (bool)
    {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            require(allowed >= amount, "ERC20: insufficient allowance");
            unchecked {
                allowance[from][msg.sender] = allowed - amount;
            }
        }
        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(to != address(0), "ERC20: transfer to zero address");
        uint256 bal = balanceOf[from];
        require(bal >= amount, "ERC20: transfer amount exceeds balance");
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
    }
}
