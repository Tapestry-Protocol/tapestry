/**
 * Exact integer math mirrors for Tapestry's `points-issuance` and `settlement`
 * Soroban contracts (`floor(amount * num / den)`, rolling window caps, and
 * bilateral net obligation tracking).
 */

export function quoteCrossMerchantRedemption(amountIn, rateNum, rateDen) {
  const amt = BigInt(amountIn);
  const num = BigInt(rateNum);
  const den = BigInt(rateDen);

  if (amt < 0n) throw new RangeError('amountIn must be non-negative');
  if (num <= 0n || den <= 0n) throw new RangeError('conversion rate rational must be positive');

  const mintedOut = (amt * num) / den;
  return {
    lockedFromAmount: amt,
    mintedToAmount: mintedOut,
    effectiveRatio: Number(num) / Number(den),
  };
}

export function checkIssuanceWindowCap({ issuedInWindow, requestedIssue, maxCapPerWindow }) {
  const issued = BigInt(issuedInWindow);
  const req = BigInt(requestedIssue);
  const cap = BigInt(maxCapPerWindow);

  if (req <= 0n) throw new RangeError('requestedIssue must be positive');
  const nextTotal = issued + req;
  const allowed = nextTotal <= cap;

  return {
    allowed,
    remainingAfter: allowed ? cap - nextTotal : cap > issued ? cap - issued : 0n,
    projectedWindowTotal: nextTotal,
  };
}

export function computeBilateralNetObligation(redemptions = []) {
  const obligations = new Map();

  for (const r of redemptions) {
    const from = String(r.fromMerchant);
    const to = String(r.toMerchant);
    const amt = BigInt(r.lockedAmount);
    if (from === to || amt <= 0n) continue;

    const forwardKey = `${from}->${to}`;
    const reverseKey = `${to}->${from}`;
    const reverseAmt = obligations.get(reverseKey) ?? 0n;

    if (reverseAmt >= amt) {
      const residual = reverseAmt - amt;
      if (residual === 0n) obligations.delete(reverseKey);
      else obligations.set(reverseKey, residual);
    } else {
      if (reverseAmt > 0n) obligations.delete(reverseKey);
      const currentForward = obligations.get(forwardKey) ?? 0n;
      obligations.set(forwardKey, currentForward + (amt - reverseAmt));
    }
  }

  return Object.fromEntries(obligations);
}
