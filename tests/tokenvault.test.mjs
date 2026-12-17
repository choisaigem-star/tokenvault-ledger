import test from 'node:test';
import assert from 'node:assert/strict';
import {
  dollarsToMicro,
  microToDollarsString,
  calculateTokenEconomics,
  TokenVaultLedger,
} from '../src/tokenvault-engine.mjs';

test('Integer micro-dollar token economics eliminate float drift and apply prompt caching discount', () => {
  // 100k input (80k cached) + 10k output on flagship-pro ($3/$0.30/$15 per 1M)
  // COGS = (20k*3 + 80k*0.30 + 10k*15) / 1M = $0.06 + $0.024 + $0.15 = $0.2340
  const econ = calculateTokenEconomics({
    modelId: 'flagship-pro',
    inputTokens: 100_000,
    cachedInputTokens: 80_000,
    outputTokens: 10_000,
  });
  assert.equal(econ.cogsMicro, 234_000);
  assert.equal(microToDollarsString(econ.cogsMicro, 4), '0.2340');
  assert.equal(econ.retailChargeMicro, 585_000); // 2.5x markup = $0.5850
  assert.equal(econ.grossMarginBps, 6000); // 60.00%
});

test('Two-phase Hold -> Settle -> Refund updates ASC 606 Deferred Revenue & keeps Trial Balance strictly balanced', async () => {
  const vault = new TokenVaultLedger({ tenantId: 'saas-alpha', targetMarginBps: 5500 });
  await vault.topUpWallet({ customerId: 'cust-1', amountDollars: 50 });

  const holdRes = await vault.holdCredits({
    customerId: 'cust-1',
    runId: 'run-001',
    estimatedHoldDollars: 5,
    requestedModel: 'flagship-pro',
  });
  assert.equal(holdRes.ok, true);
  assert.equal(holdRes.wallet.reservedMicro, dollarsToMicro(5));

  const settleRes = await vault.settleRun({
    runId: 'run-001',
    inputTokens: 200_000,
    cachedInputTokens: 100_000,
    outputTokens: 20_000,
  });
  assert.ok(settleRes.refundedHoldMicro > 0);
  assert.equal(settleRes.wallet.reservedMicro, 0);
  assert.equal(settleRes.wallet.balanceMicro, dollarsToMicro(50) - settleRes.actualChargeMicro);

  const tb = vault.getTrialBalance();
  assert.equal(tb.balanced, true);
  assert.ok(tb.sumDebitsMicro > dollarsToMicro(50));

  const chain = await vault.verifyAuditChain();
  assert.equal(chain.valid, true);
  assert.equal(chain.checkedCount, 3);
});

test('25-concurrent-request stress test proves 0 overdraft under CAS vs -$15 overdraft on Naive SQL', async () => {
  const vault = new TokenVaultLedger({ tenantId: 'stress-tenant' });
  const result = await vault.runConcurrencyStressTest({
    initialBalanceDollars: 10,
    concurrentRequests: 25,
    costPerRequestDollars: 1,
  });

  assert.equal(result.naive.approved, 25);
  assert.equal(result.naive.overdraftMicro, dollarsToMicro(15));
  assert.equal(result.casGuarded.approved, 10);
  assert.equal(result.casGuarded.blocked, 15);
  assert.equal(result.casGuarded.overdraftMicro, 0);
  assert.equal(result.casGuarded.availableMicro, 0);
});

test('Circuit breaker automatically degrades flagship model to balanced-flash when wallet utilization >= 80%', async () => {
  const vault = new TokenVaultLedger({ tenantId: 'cb-tenant', degradeThresholdPct: 80 });
  await vault.topUpWallet({ customerId: 'power-user', amountDollars: 10 });

  const h1 = await vault.holdCredits({
    customerId: 'power-user',
    runId: 'heavy-1',
    estimatedHoldDollars: 8.5,
    requestedModel: 'flagship-pro',
  });
  assert.equal(h1.ok, true);
  assert.equal(h1.degraded, true);
  assert.equal(h1.routedModel, 'balanced-flash');
});

test('SHA-256 audit chain catches settlement tampering immediately', async () => {
  const vault = new TokenVaultLedger({ tenantId: 'audit-tenant' });
  await vault.topUpWallet({ customerId: 'c1', amountDollars: 20 });
  assert.equal((await vault.verifyAuditChain()).valid, true);

  vault.auditEntries[0].after_json = '{"amountMicro":999999999}';
  const check = await vault.verifyAuditChain();
  assert.equal(check.valid, false);
  assert.equal(check.brokenAtId, 'tv-aud-0001');
});
