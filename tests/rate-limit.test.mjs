import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { createRateLimiter, getClientIp } from '../shared/rate-limit.mjs';

describe('createRateLimiter', () => {
    it('窗口内放行，超出后拒绝并给出 Retry-After', () => {
        const limiter = createRateLimiter({ limit: 3, windowMs: 60_000 });
        assert.deepEqual(limiter.check('ip', 1000), {
            allowed: true,
            remaining: 2,
            retryAfter: 0,
        });
        assert.equal(limiter.check('ip', 1100).remaining, 1);
        assert.equal(limiter.check('ip', 1200).remaining, 0);

        const blocked = limiter.check('ip', 1300);
        assert.equal(blocked.allowed, false);
        assert.equal(blocked.remaining, 0);
        assert.equal(blocked.retryAfter, 60);
    });

    it('窗口到期后自动重置', () => {
        const limiter = createRateLimiter({ limit: 1, windowMs: 1000 });
        assert.equal(limiter.check('ip', 0).allowed, true);
        assert.equal(limiter.check('ip', 999).allowed, false);
        assert.equal(limiter.check('ip', 1000).allowed, true);
    });

    it('不同来源互不影响，可单独 reset / clear', () => {
        const limiter = createRateLimiter({ limit: 1, windowMs: 1000 });
        limiter.check('a', 0);
        assert.equal(limiter.check('a', 1).allowed, false);
        assert.equal(limiter.check('b', 1).allowed, true);

        limiter.reset('a');
        assert.equal(limiter.check('a', 2).allowed, true);

        limiter.clear();
        assert.equal(limiter.size, 0);
    });

    it('键数量达到上限时清理，避免内存无限增长', () => {
        const limiter = createRateLimiter({ limit: 1, windowMs: 1000, maxKeys: 2 });
        limiter.check('a', 0);
        limiter.check('b', 0);
        assert.equal(limiter.size, 2);
        limiter.check('c', 0);
        assert.equal(limiter.size, 1);
    });

    it('使用可注入的时钟', () => {
        let now = 0;
        const limiter = createRateLimiter({ limit: 1, windowMs: 1000, now: () => now });
        assert.equal(limiter.check('ip').allowed, true);
        assert.equal(limiter.check('ip').allowed, false);
        now = 1001;
        assert.equal(limiter.check('ip').allowed, true);
    });
});

describe('getClientIp', () => {
    it('优先 x-forwarded-for 的第一项', () => {
        assert.equal(
            getClientIp({ 'x-forwarded-for': '203.0.113.9, 10.0.0.1', 'x-real-ip': '1.1.1.1' }),
            '203.0.113.9'
        );
    });

    it('支持 Headers 对象并回退', () => {
        assert.equal(getClientIp(new Headers({ 'x-real-ip': '198.51.100.7' })), '198.51.100.7');
        assert.equal(getClientIp({}), 'unknown');
        assert.equal(getClientIp(undefined), 'unknown');
    });
});
