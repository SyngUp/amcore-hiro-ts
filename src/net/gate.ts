// Priority-aware RequestGate with concurrency semaphore, token-bucket rate limiter,
// and global 429 Retry-After cooldown (aligned with amcore-hiro-go/ampapi/gate.go).

export type RequestPriority = "playback" | "manifest" | "data";

const PRIORITY_RANK: Record<RequestPriority, number> = {
  playback: 0,
  manifest: 1,
  data: 2,
};

export interface RequestGateOptions {
  maxConcurrent?: number;
  requestsPerSecond?: number;
  burst?: number;
}

interface Waiter {
  rank: number;
  seq: number;
  resolve: () => void;
  reject: (err: unknown) => void;
  cleanup?: () => void;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("RequestGate aborted"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error("RequestGate aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class RequestGate {
  private readonly maxConcurrent: number;
  private readonly ratePerSec: number;
  private readonly burst: number;

  private active = 0;
  private tokens: number;
  private lastRefillMs = Date.now();
  private cooldownUntilMs = 0;
  private seq = 0;
  private readonly queue: Waiter[] = [];

  constructor(opts?: RequestGateOptions) {
    this.maxConcurrent = Math.max(1, opts?.maxConcurrent ?? 4);
    this.ratePerSec = Math.max(0, opts?.requestsPerSecond ?? 8);
    this.burst = Math.max(1, opts?.burst ?? Math.max(4, Math.ceil(this.ratePerSec)));
    this.tokens = this.burst;
  }

  /** Trigger a shared cooldown window after receiving HTTP 429. */
  noteRateLimit(retryAfterMs: number): void {
    const clamped = Math.max(500, Math.min(120_000, retryAfterMs));
    this.cooldownUntilMs = Math.max(this.cooldownUntilMs, Date.now() + clamped);
  }

  /** Parse HTTP Retry-After header (seconds or HTTP-date) into milliseconds. */
  static parseRetryAfterMs(value: string | undefined, fallbackMs = 5_000): number {
    if (!value) return fallbackMs;
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) return Number(trimmed) * 1000;
    const ts = Date.parse(trimmed);
    if (!Number.isNaN(ts)) return Math.max(500, ts - Date.now());
    return fallbackMs;
  }

  private enqueue(priority: RequestPriority, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      return Promise.reject(signal.reason ?? new Error("RequestGate aborted"));
    }
    if (this.active < this.maxConcurrent) {
      this.active += 1;
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const waiter: Waiter = {
        rank: PRIORITY_RANK[priority],
        seq: this.seq++,
        resolve,
        reject,
      };
      if (signal) {
        const onAbort = () => {
          const idx = this.queue.indexOf(waiter);
          if (idx >= 0) this.queue.splice(idx, 1);
          reject(signal.reason ?? new Error("RequestGate aborted"));
        };
        signal.addEventListener("abort", onAbort, { once: true });
        waiter.cleanup = () => signal.removeEventListener("abort", onAbort);
      }
      // Insert ordered by (rank asc, seq asc).
      let idx = this.queue.length;
      for (let i = 0; i < this.queue.length; i++) {
        const cur = this.queue[i]!;
        if (waiter.rank < cur.rank || (waiter.rank === cur.rank && waiter.seq < cur.seq)) {
          idx = i;
          break;
        }
      }
      this.queue.splice(idx, 0, waiter);
    });
  }

  private release(): void {
    const next = this.queue.shift();
    if (next) {
      next.cleanup?.();
      next.resolve();
    } else {
      this.active = Math.max(0, this.active - 1);
    }
  }

  private async waitTokenAndCooldown(signal?: AbortSignal): Promise<void> {
    for (;;) {
      const now = Date.now();
      if (now < this.cooldownUntilMs) {
        await sleep(this.cooldownUntilMs - now, signal);
        continue;
      }
      if (this.ratePerSec <= 0) return;

      const elapsed = Math.max(0, (now - this.lastRefillMs) / 1000);
      if (elapsed > 0) {
        this.tokens = Math.min(this.burst, this.tokens + elapsed * this.ratePerSec);
        this.lastRefillMs = now;
      }
      if (this.tokens >= 1) {
        this.tokens -= 1;
        return;
      }
      const needMs = Math.ceil(((1 - this.tokens) / this.ratePerSec) * 1000);
      await sleep(Math.max(10, needMs), signal);
    }
  }

  async run<T>(
    fn: () => Promise<T>,
    opts?: { priority?: RequestPriority; signal?: AbortSignal },
  ): Promise<T> {
    await this.enqueue(opts?.priority ?? "data", opts?.signal);
    try {
      await this.waitTokenAndCooldown(opts?.signal);
      return await fn();
    } finally {
      this.release();
    }
  }
}
