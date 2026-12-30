export const DEFAULT_EXA_BASE_URL = 'https://api.exa.ai';
const DEFAULT_TIMEOUT_MS = 12_000;
const DEFAULT_MAX_RETRIES = 2;
const MAX_EXCERPT_CHARS = 1_400;

/**
 * Redacts Exa API keys and Bearer tokens so credentials never leak into logs,
 * governance proposals, or error messages.
 */
export function redactCredentials(input) {
  if (!input) return '';
  return String(input)
    .replace(/\b(EXA_API_KEY\s*=\s*)([^\s"'`,;]+)/gi, '$1[REDACTED_API_KEY]')
    .replace(/\b(x-api-key\s*:\s*)([^\s"'`,;]+)/gi, '$1[REDACTED_API_KEY]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED_TOKEN]');
}

/**
 * Validates that a merchant storefront or crawled URL uses public HTTP/HTTPS
 * and blocks SSRF cloud metadata, loopback, and private network addresses.
 */
export function validatePublicStorefrontUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl ?? ''));
  } catch {
    return { valid: false, reason: 'Invalid URL syntax' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, reason: `Disallowed URL protocol: ${parsed.protocol}` };
  }

  const host = parsed.hostname.toLowerCase();
  const blockedHosts = new Set([
    'localhost',
    '127.0.0.1',
    '0.0.0.0',
    '::1',
    '[::1]',
    '169.254.169.254',
    '100.100.100.200',
    'metadata.google.internal',
    'metadata',
  ]);

  if (
    blockedHosts.has(host) ||
    host.startsWith('169.254.') ||
    host.startsWith('127.') ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
  ) {
    return { valid: false, reason: `Blocked private or metadata host: ${host}` };
  }

  return { valid: true, parsed };
}

function cleanExcerpt(text, maxChars = MAX_EXCERPT_CHARS) {
  const sanitized = redactCredentials(String(text ?? '').trim());
  if (sanitized.length <= maxChars) return sanitized;
  return `${sanitized.slice(0, maxChars)}... [TRUNCATED]`;
}

/**
 * TapestryExaIntelligence
 *
 * Default open-web search and merchant KYB intelligence client for the
 * Tapestry Coalition Loyalty Protocol, powered by Exa Search & Contents APIs:
 *   1. Semantic discovery of coalition partner merchants, retail brands, and
 *      cross-brand loyalty redemption opportunities.
 *   2. Permissionless merchant onboarding verification (`register_merchant`
 *      governance screening): crawls candidate storefronts and cross-checks
 *      open-web reputation to prevent sybil/fake merchants from joining the
 *      coalition and abusing cross-merchant conversion vaults.
 */
export class TapestryExaIntelligence {
  constructor({
    apiKey,
    baseUrl = process.env.EXA_API_BASE_URL || DEFAULT_EXA_BASE_URL,
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
  } = {}) {
    this.apiKey = apiKey;
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.fetchImpl = fetchImpl;
    this.timeoutMs = Number(timeoutMs) || DEFAULT_TIMEOUT_MS;
    this.maxRetries = Number(maxRetries ?? DEFAULT_MAX_RETRIES);
  }

  _resolveApiKey() {
    const key = String(this.apiKey ?? process.env.EXA_API_KEY ?? '').trim();
    if (!key) {
      const err = new Error(
        'EXA_API_KEY is required. Obtain an API key at https://dashboard.exa.ai/api-keys.',
      );
      err.code = 'EXA_API_KEY_MISSING';
      throw err;
    }
    return key;
  }

  async _postExa(endpointPath, payload) {
    const apiKey = this._resolveApiKey();
    if (typeof this.fetchImpl !== 'function') {
      throw new Error('Global fetch implementation is unavailable');
    }

    let lastError;
    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await this.fetchImpl(`${this.baseUrl}${endpointPath}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-api-key': apiKey,
            'User-Agent': 'tapestry-coalition-sdk/0.1.0',
          },
          body: JSON.stringify(payload),
          signal: controller.signal,
        });

        if (!res.ok) {
          const bodyText = redactCredentials(await res.text().catch(() => ''));
          const statusErr = new Error(
            `Exa API ${endpointPath} failed with HTTP ${res.status}: ${bodyText.slice(0, 200) || res.statusText}`,
          );
          statusErr.statusCode = res.status;

          if ((res.status === 429 || res.status >= 500) && attempt < this.maxRetries) {
            lastError = statusErr;
            await new Promise((r) => setTimeout(r, 120 * Math.pow(2, attempt)));
            continue;
          }
          throw statusErr;
        }

        return await res.json();
      } catch (err) {
        lastError = err;
        const isTransient =
          err.name === 'AbortError' ||
          /(429|502|503|504|ETIMEDOUT|ECONNRESET)/i.test(err.message || '');
        if (isTransient && attempt < this.maxRetries) {
          await new Promise((r) => setTimeout(r, 120 * Math.pow(2, attempt)));
          continue;
        }
        throw err;
      } finally {
        clearTimeout(timer);
      }
    }

    throw lastError || new Error('Exa API request failed');
  }

  /**
   * Semantic discovery of prospective or participating coalition merchants
   * (e.g., independent specialty cafes, bookstores, digital commerce brands).
   */
  async discoverCoalitionMerchants({
    query,
    category = '',
    region = '',
    numResults = 5,
    includeDomains,
    excludeDomains,
  } = {}) {
    const trimmed = String(query ?? '').trim();
    if (!trimmed) {
      throw new Error('query is required for merchant discovery');
    }

    const effectiveQuery = [
      trimmed,
      category ? `category: ${category}` : '',
      region ? `region: ${region}` : '',
    ]
      .filter(Boolean)
      .join(' · ');

    const body = {
      query: effectiveQuery,
      type: 'auto',
      numResults: Math.min(15, Math.max(1, Math.trunc(Number(numResults) || 5))),
      contents: {
        highlights: true,
        text: true,
      },
    };
    if (Array.isArray(includeDomains) && includeDomains.length > 0) {
      body.includeDomains = includeDomains;
    }
    if (Array.isArray(excludeDomains) && excludeDomains.length > 0) {
      body.excludeDomains = excludeDomains;
    }

    const response = await this._postExa('/search', body);
    const rawItems = Array.isArray(response.results) ? response.results : [];

    const merchants = [];
    let filteredUnsafeUrls = 0;

    for (const item of rawItems) {
      const urlCheck = validatePublicStorefrontUrl(item.url);
      if (!urlCheck.valid) {
        filteredUnsafeUrls += 1;
        continue;
      }

      const highlights = Array.isArray(item.highlights)
        ? item.highlights.map((h) => cleanExcerpt(h, 400)).filter(Boolean)
        : [];

      merchants.push({
        name: redactCredentials(item.title || urlCheck.parsed.hostname),
        storefrontUrl: urlCheck.parsed.toString(),
        domain: urlCheck.parsed.hostname.toLowerCase(),
        relevanceScore: typeof item.score === 'number' ? item.score : null,
        highlights,
        summaryExcerpt: cleanExcerpt(item.text || highlights.join(' '), MAX_EXCERPT_CHARS),
      });
    }

    return {
      provider: 'exa',
      query: trimmed,
      effectiveQuery,
      requestId: response.requestId ?? null,
      filteredUnsafeUrls,
      merchants,
    };
  }

  /**
   * Permissionless merchant onboarding KYB & anti-sybil verification before
   * governance approves `register_merchant` on `points-issuance`.
   */
  async verifyMerchantOnboarding({
    merchantName,
    storefrontUrl,
    proposedWindowCap = 1000,
  } = {}) {
    const cleanName = String(merchantName ?? '').trim();
    if (!cleanName) {
      throw new Error('merchantName is required');
    }

    const urlCheck = validatePublicStorefrontUrl(storefrontUrl);
    if (!urlCheck.valid) {
      throw new Error(`Rejected storefrontUrl: ${urlCheck.reason}`);
    }

    const normalizedUrl = urlCheck.parsed.toString();
    const domain = urlCheck.parsed.hostname.toLowerCase();

    const [contentsData, searchData] = await Promise.all([
      this._postExa('/contents', {
        urls: [normalizedUrl],
        text: true,
        highlights: true,
      }).catch(() => ({ results: [] })),
      this._postExa('/search', {
        query: `"${domain}" OR "${cleanName}" (reviews OR storefront OR scam OR phishing OR fake store OR fraud)`,
        type: 'auto',
        numResults: 5,
        contents: { highlights: true },
      }),
    ]);

    const storefrontPages = Array.isArray(contentsData.results) ? contentsData.results : [];
    const webMentions = Array.isArray(searchData.results) ? searchData.results : [];

    const riskFlags = [];
    let riskScore = 0;

    if (urlCheck.parsed.protocol !== 'https:') {
      riskFlags.push('INSECURE_STOREFRONT_HTTP');
      riskScore += 30;
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || domain.includes(':')) {
      riskFlags.push('RAW_IP_STOREFRONT');
      riskScore += 35;
    }

    if (storefrontPages.length === 0) {
      riskFlags.push('UNREACHABLE_OR_UNINDEXED_STOREFRONT');
      riskScore += 25;
    }

    if (Number(proposedWindowCap) > 10_000) {
      riskFlags.push('ELEVATED_ISSUANCE_CAP_REQUEST');
      riskScore += 15;
    }

    let independentMentions = 0;
    const adverseSignals = [];

    for (const hit of webMentions) {
      const hitCheck = validatePublicStorefrontUrl(hit.url);
      if (!hitCheck.valid) continue;

      const hitDomain = hitCheck.parsed.hostname.toLowerCase();
      if (hitDomain === domain || hitDomain.endsWith(`.${domain}`)) {
        continue;
      }

      independentMentions += 1;
      const text = [hit.title ?? '', ...(hit.highlights ?? []), hit.text ?? ''].join(' ');
      if (/\b(scam|phishing|fraud|fake\s+store|chargeback\s+fraud|wallet\s+drainer|impersonat)\b/i.test(text)) {
        adverseSignals.push({
          sourceUrl: hitCheck.parsed.toString(),
          title: redactCredentials(hit.title || hitDomain),
          excerpt: cleanExcerpt(text, 400),
        });
      }
    }

    if (adverseSignals.length > 0) {
      riskFlags.push('ADVERSE_REPUTATION_ALERT');
      riskScore += 60;
    } else if (independentMentions === 0) {
      riskFlags.push('NO_INDEPENDENT_WEB_FOOTPRINT');
      riskScore += 20;
    }

    const boundedScore = Math.min(100, riskScore);
    const governanceVerdict =
      boundedScore >= 60
        ? 'REJECT_HIGH_RISK'
        : boundedScore >= 25
          ? 'MANUAL_GOVERNANCE_REVIEW'
          : 'RECOMMEND_APPROVE';

    return {
      provider: 'exa',
      merchantName: cleanName,
      storefrontUrl: normalizedUrl,
      domain,
      proposedWindowCap: Number(proposedWindowCap),
      riskScore: boundedScore,
      riskFlags,
      independentMentions,
      governanceVerdict,
      adverseSignals,
    };
  }
}
