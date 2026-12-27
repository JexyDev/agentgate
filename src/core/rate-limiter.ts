interface Bucket {
  tokens: number;
  lastRefillMs: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export class TokenBucketRateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  check(key: string, limitPerMinute: number, nowMs = Date.now()): RateLimitDecision {
    const safeLimit = Math.max(1, limitPerMinute);
    const refillRatePerMs = safeLimit / 60_000;
    const existing = this.buckets.get(key);

    if (!existing) {
      this.buckets.set(key, {
        tokens: safeLimit - 1,
        lastRefillMs: nowMs,
      });
      return {
        allowed: true,
        remaining: Math.max(0, Math.floor(safeLimit - 1)),
        retryAfterSeconds: 0,
      };
    }

    const elapsed = Math.max(0, nowMs - existing.lastRefillMs);
    const refilled = Math.min(safeLimit, existing.tokens + elapsed * refillRatePerMs);
    existing.lastRefillMs = nowMs;

    if (refilled < 1) {
      existing.tokens = refilled;
      const missing = 1 - refilled;
      const retryMs = missing / refillRatePerMs;
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil(retryMs / 1000)),
      };
    }

    existing.tokens = refilled - 1;
    return {
      allowed: true,
      remaining: Math.max(0, Math.floor(existing.tokens)),
      retryAfterSeconds: 0,
    };
  }

  reset(): void {
    this.buckets.clear();
  }
}
