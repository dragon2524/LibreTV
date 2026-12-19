/**
 * 轻量固定窗口限流（Node / Workers 通用，无外部依赖）
 *
 * 状态保存在当前实例内存中：Serverless / Edge 多实例下为「每实例」近似限流，
 * 用于抬高代理滥用成本，不能替代网关级限流。
 */

export function createRateLimiter({
  limit = 600,
  windowMs = 60_000,
  maxKeys = 10_000,
  now = () => Date.now(),
} = {}) {
  const buckets = new Map();

  /**
   * @returns {{allowed: boolean, remaining: number, retryAfter: number}}
   */
  function check(key, timestamp = now()) {
    const bucket = buckets.get(key);

    if (!bucket || bucket.resetAt <= timestamp) {
      if (buckets.size >= maxKeys) buckets.clear();
      buckets.set(key, { count: 1, resetAt: timestamp + windowMs });
      return { allowed: true, remaining: Math.max(0, limit - 1), retryAfter: 0 };
    }

    if (bucket.count >= limit) {
      return {
        allowed: false,
        remaining: 0,
        retryAfter: Math.max(1, Math.ceil((bucket.resetAt - timestamp) / 1000)),
      };
    }

    bucket.count += 1;
    return { allowed: true, remaining: limit - bucket.count, retryAfter: 0 };
  }

  return {
    check,
    reset(key) {
      buckets.delete(key);
    },
    clear() {
      buckets.clear();
    },
    get size() {
      return buckets.size;
    },
  };
}

/**
 * 从请求头解析客户端地址（x-forwarded-for 可伪造，仅作为限流维度）。
 */
export function getClientIp(headers) {
  const get = (name) => {
    if (!headers) return null;
    if (typeof headers.get === 'function') return headers.get(name);
    return headers[name] ?? headers[name.toLowerCase()] ?? null;
  };

  const forwarded = get('x-forwarded-for') || '';
  const first = String(forwarded).split(',')[0].trim();
  if (first) return first;
  return String(get('x-real-ip') || '').trim() || 'unknown';
}
