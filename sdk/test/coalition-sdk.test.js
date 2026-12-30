import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  TapestryExaIntelligence,
  checkIssuanceWindowCap,
  computeBilateralNetObligation,
  quoteCrossMerchantRedemption,
  redactCredentials,
  validatePublicStorefrontUrl,
} from '../src/index.js';

describe('@tapestry/coalition-sdk — Settlement Math & Issuance Caps', () => {
  it('computes floor(amount * num / den) matching the Soroban settlement contract (Cafe A -> Bookshop B = 4:5)', () => {
    const quote = quoteCrossMerchantRedemption(500n, 4n, 5n);
    assert.equal(quote.lockedFromAmount, 500n);
    assert.equal(quote.mintedToAmount, 400n);

    const rounded = quoteCrossMerchantRedemption(503n, 4n, 5n);
    assert.equal(rounded.mintedToAmount, 402n); // floor(2012 / 5)
  });

  it('enforces rolling 24h per-merchant/customer issuance caps', () => {
    const within = checkIssuanceWindowCap({
      issuedInWindow: 600n,
      requestedIssue: 400n,
      maxCapPerWindow: 1000n,
    });
    assert.equal(within.allowed, true);
    assert.equal(within.remainingAfter, 0n);

    const over = checkIssuanceWindowCap({
      issuedInWindow: 750n,
      requestedIssue: 300n,
      maxCapPerWindow: 1000n,
    });
    assert.equal(over.allowed, false);
    assert.equal(over.remainingAfter, 250n);
  });

  it('nets bilateral cross-merchant obligations cleanly', () => {
    const obligations = computeBilateralNetObligation([
      { fromMerchant: 'CafeA', toMerchant: 'BookshopB', lockedAmount: 500n },
      { fromMerchant: 'BookshopB', toMerchant: 'CafeA', lockedAmount: 180n },
    ]);
    assert.deepEqual(obligations, { 'CafeA->BookshopB': 320n });
  });
});

describe('@tapestry/coalition-sdk — Exa Merchant Discovery & Permissionless Onboarding KYB', () => {
  it('blocks SSRF metadata, loopback, and private-network storefront URLs', () => {
    assert.equal(validatePublicStorefrontUrl('https://roastery.example.com').valid, true);
    assert.equal(validatePublicStorefrontUrl('http://169.254.169.254/latest/meta-data').valid, false);
    assert.equal(validatePublicStorefrontUrl('http://127.0.0.1:8080').valid, false);
    assert.equal(validatePublicStorefrontUrl('http://192.168.0.12/shop').valid, false);
    assert.equal(validatePublicStorefrontUrl('javascript:alert(1)').valid, false);
  });

  it('redacts EXA_API_KEY, x-api-key headers, and Bearer tokens', () => {
    const leaked = 'EXA_API_KEY=exa_live_abc x-api-key: exa_hdr_xyz Authorization: Bearer secret_jwt';
    const safe = redactCredentials(leaked);
    assert.ok(!safe.includes('exa_live_abc'));
    assert.ok(!safe.includes('exa_hdr_xyz'));
    assert.ok(!safe.includes('secret_jwt'));
    assert.ok(safe.includes('[REDACTED_API_KEY]'));
    assert.ok(safe.includes('[REDACTED_TOKEN]'));
  });

  it('discovers coalition partner merchants via Exa Search and filters SSRF links', async () => {
    let capturedHeaders;
    let capturedBody;

    const mockFetch = async (_url, init) => {
      capturedHeaders = init.headers;
      capturedBody = JSON.parse(init.body);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          requestId: 'exa-tapestry-01',
          results: [
            {
              title: 'Solstice Specialty Roasters',
              url: 'https://solsticeroasters.example.com/loyalty',
              score: 0.93,
              highlights: ['Independent specialty coffee roaster offering coalition reward redemptions.'],
            },
            {
              title: 'Internal Metadata Trap',
              url: 'http://169.254.169.254/latest',
              highlights: ['Dropped by SSRF guard'],
            },
          ],
        }),
      };
    };

    const intel = new TapestryExaIntelligence({
      apiKey: 'exa_test_tapestry',
      fetchImpl: mockFetch,
    });

    const out = await intel.discoverCoalitionMerchants({
      query: 'independent specialty coffee roasters and bookshops',
      category: 'food-and-retail',
    });

    assert.equal(capturedHeaders['x-api-key'], 'exa_test_tapestry');
    assert.equal(capturedBody.type, 'auto');
    assert.equal(out.filteredUnsafeUrls, 1);
    assert.equal(out.merchants.length, 1);
    assert.equal(out.merchants[0].domain, 'solsticeroasters.example.com');
  });

  it('recommends governance approval for verified HTTPS storefronts and rejects scam-flagged merchants', async () => {
    const trustedFetch = async (url) => {
      if (String(url).endsWith('/contents')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            results: [{ url: 'https://chapterhousebooks.example.org', text: 'Independent bookshop est. 2019' }],
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          results: [
            {
              url: 'https://cityguide.example.net/best-indie-bookshops',
              title: 'Best Indie Bookshops',
              highlights: ['Chapterhouse Books is a beloved neighborhood bookstore with 1,200+ reviews.'],
            },
          ],
        }),
      };
    };

    const trustedIntel = new TapestryExaIntelligence({
      apiKey: 'exa_test_tapestry',
      fetchImpl: trustedFetch,
    });

    const approved = await trustedIntel.verifyMerchantOnboarding({
      merchantName: 'Chapterhouse Books',
      storefrontUrl: 'https://chapterhousebooks.example.org',
      proposedWindowCap: 1000,
    });

    assert.equal(approved.governanceVerdict, 'RECOMMEND_APPROVE');
    assert.equal(approved.riskScore, 0);

    const scamFetch = async (url) => {
      if (String(url).endsWith('/contents')) {
        return { ok: true, status: 200, json: async () => ({ results: [] }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          results: [
            {
              url: 'https://consumer-watch.example.org/alerts/fake-cafe',
              title: 'Phishing & Fake Store Alert',
              highlights: ['Warning: sybil-points-shop.biz is a phishing scam impersonating retail merchants.'],
            },
          ],
        }),
      };
    };

    const scamIntel = new TapestryExaIntelligence({
      apiKey: 'exa_test_tapestry',
      fetchImpl: scamFetch,
    });

    const rejected = await scamIntel.verifyMerchantOnboarding({
      merchantName: 'Sybil Points Shop',
      storefrontUrl: 'http://sybil-points-shop.biz',
      proposedWindowCap: 5000,
    });

    assert.equal(rejected.governanceVerdict, 'REJECT_HIGH_RISK');
    assert.ok(rejected.riskFlags.includes('INSECURE_STOREFRONT_HTTP'));
    assert.ok(rejected.riskFlags.includes('ADVERSE_REPUTATION_ALERT'));
  });

  it('retries transient HTTP 503 responses with exponential backoff', async () => {
    let calls = 0;
    const intel = new TapestryExaIntelligence({
      apiKey: 'exa_test_tapestry',
      maxRetries: 2,
      fetchImpl: async () => {
        calls += 1;
        if (calls === 1) {
          return {
            ok: false,
            status: 503,
            statusText: 'Service Unavailable',
            text: async () => 'Overloaded',
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({ requestId: 'exa-retry-pass', results: [] }),
        };
      },
    });

    const res = await intel.discoverCoalitionMerchants({ query: 'indie cafes' });
    assert.equal(calls, 2);
    assert.equal(res.requestId, 'exa-retry-pass');
  });
});
