# TokenVault Ledger — Zero-Overdraft AI Credit Wallet, Margin Circuit Breaker & ASC 606 Double-Entry Ledger

**Zero-dependency, client-side & Node ESM reference engine solving the 3 biggest operational headaches in AI SaaS usage-based billing:**

1. **Zero Overdraft Under Concurrent Agent Loops**: Replaces fragile read-then-write credit tables with two-phase `holdCredits()` → `settleRun()` + Optimistic CAS version guards (`available = balance - reserved`, `version = version + 1`). Includes a live **25-concurrent-request race stress test** proving `0` overdraft vs. `-$15` negative overdraft on naive SQL.
2. **Real-Time AI Gross Margin & Circuit Breaker**: Calculates exact micro-dollar (`1 USD = 1,000,000 micro-dollars`) LLM COGS across input, prompt-cached input, and output tokens, and automatically degrades flagship calls to balanced/SLM tiers when tenant utilization exceeds 80% or gross margin drops below target.
3. **Automatic ASC 606 Double-Entry Revenue Recognition + SHA-256 Audit Chain**: Posts balanced `DR 1000 Cash / CR 2200 Deferred Credit Liability` on top-up and `DR 2200 Deferred / CR 4000 Recognized AI Revenue` + `DR 5100 LLM COGS / CR 2100 Provider Payable` on every settled agent run, sealed in a tamper-evident `GENESIS -> entry_hash` SHA-256 chain.

## Quick Start
- **Interactive Browser Demo**: Open `index.html` directly (or visit GitHub Pages) — zero signup, zero data leaves browser.
- **Run Automated Tests (Node 18+)**:
  ```bash
  npm test
  ```
- **Self-Host with Docker**:
  ```bash
  docker build -t tokenvault-ledger .
  docker run -p 8080:80 tokenvault-ledger
  ```

## License
MIT
