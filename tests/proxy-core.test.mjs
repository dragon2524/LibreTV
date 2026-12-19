import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';

import {
    buildSignedQuery,
    createProxyCore,
    getBaseUrl,
    getKvTtl,
    getPlaylistCacheControl,
    getTargetUrlFromPath,
    hmacSha256Hex,
    isBlockedHostname,
    isM3u8Bytes,
    isM3u8Content,
    isSafeProxyUrl,
    parseProxyEnv,
    resolveUrl,
    safeCompare,
    sha256Hex,
    validateAuthQuery,
} from '../shared/proxy-core.mjs';

const DEBUG_SILENT = { warn: () => {}, error: () => {} };

function nodeSha256(value) {
    return crypto.createHash('sha256').update(value).digest('hex');
}

function nodeHmac(secret, message) {
    return crypto.createHmac('sha256', secret).update(message).digest('hex');
}

describe('哈希与定长比较', () => {
    it('sha256Hex 与 Node crypto 结果一致', async () => {
        assert.equal(await sha256Hex('abc'), nodeSha256('abc'));
        assert.equal(
            await sha256Hex('abc'),
            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        );
    });

    it('hmacSha256Hex 与 Node crypto 结果一致', async () => {
        const message = 'The quick brown fox jumps over the lazy dog';
        assert.equal(await hmacSha256Hex('key', message), nodeHmac('key', message));
        assert.equal(
            await hmacSha256Hex('key', message),
            'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8'
        );
    });

    it('safeCompare 只对完全相同的字符串返回 true', () => {
        assert.equal(safeCompare('abcd', 'abcd'), true);
        assert.equal(safeCompare('abcd', 'abce'), false);
        assert.equal(safeCompare('abcd', 'abc'), false);
        assert.equal(safeCompare(undefined, 'abcd'), false);
    });
});

describe('代理签名鉴权（PROXY_TOKEN）', () => {
    const config = { proxyToken: 'secret-token', proxyTokenTtl: 600, password: '' };

    function paramsOf(entries) {
        return new URLSearchParams(entries);
    }

    it('有效签名通过', async () => {
        const t = Date.now();
        const token = await hmacSha256Hex('secret-token', `v1:${t}`);
        assert.equal(
            await validateAuthQuery(paramsOf({ token, t: String(t) }), config, DEBUG_SILENT),
            true
        );
    });

    it('签名不匹配 / 缺少参数 / 过期时间戳均拒绝', async () => {
        const t = Date.now();
        const forged = await hmacSha256Hex('other-token', `v1:${t}`);
        assert.equal(
            await validateAuthQuery(paramsOf({ token: forged, t: String(t) }), config, DEBUG_SILENT),
            false
        );
        assert.equal(await validateAuthQuery(paramsOf({}), config, DEBUG_SILENT), false);
        assert.equal(
            await validateAuthQuery(paramsOf({ token: 'abc' }), config, DEBUG_SILENT),
            false
        );

        const expired = t - 601 * 1000;
        const expiredToken = await hmacSha256Hex('secret-token', `v1:${expired}`);
        assert.equal(
            await validateAuthQuery(
                paramsOf({ token: expiredToken, t: String(expired) }),
                config,
                DEBUG_SILENT
            ),
            false
        );

        // 未来时间戳同样超出窗口
        const future = t + 601 * 1000;
        const futureToken = await hmacSha256Hex('secret-token', `v1:${future}`);
        assert.equal(
            await validateAuthQuery(
                paramsOf({ token: futureToken, t: String(future) }),
                config,
                DEBUG_SILENT
            ),
            false
        );
    });

    it('buildSignedQuery 生成的参数可直接通过校验', async () => {
        const query = await buildSignedQuery('secret-token');
        assert.match(query, /^\?token=[0-9a-f]{64}&t=\d+$/);
        const params = new URLSearchParams(query);
        assert.equal(await validateAuthQuery(params, config, DEBUG_SILENT), true);
    });
});

describe('旧版鉴权回退（PASSWORD 哈希）', () => {
    const config = { proxyToken: '', proxyTokenTtl: 600, password: 'p@ss' };

    it('正确密码哈希 + 新鲜时间戳通过', async () => {
        const auth = await sha256Hex('p@ss');
        const params = new URLSearchParams({ auth, t: String(Date.now()) });
        assert.equal(await validateAuthQuery(params, config, DEBUG_SILENT), true);
    });

    it('不带时间戳也允许（保持旧行为）', async () => {
        const auth = await sha256Hex('p@ss');
        assert.equal(
            await validateAuthQuery(new URLSearchParams({ auth }), config, DEBUG_SILENT),
            true
        );
    });

    it('错误哈希 / 过期时间戳 / 未配置密码均拒绝', async () => {
        const params = new URLSearchParams({
            auth: await sha256Hex('wrong'),
            t: String(Date.now()),
        });
        assert.equal(await validateAuthQuery(params, config, DEBUG_SILENT), false);

        const stale = new URLSearchParams({
            auth: await sha256Hex('p@ss'),
            t: String(Date.now() - 11 * 60 * 1000),
        });
        assert.equal(await validateAuthQuery(stale, config, DEBUG_SILENT), false);

        const noPassword = { proxyToken: '', proxyTokenTtl: 600, password: '' };
        const valid = new URLSearchParams({
            auth: await sha256Hex(''),
            t: String(Date.now()),
        });
        assert.equal(await validateAuthQuery(valid, noPassword, DEBUG_SILENT), false);
    });
});

describe('SSRF 防护', () => {
    it('拦截内网 / 元数据 / IPv6 字面量', () => {
        const blocked = [
            'localhost',
            'foo.localhost',
            'metadata.google.internal',
            '127.0.0.1',
            '10.1.2.3',
            '172.16.0.1',
            '172.31.255.255',
            '192.168.1.1',
            '169.254.169.254',
            '100.64.0.1',
            '224.0.0.1',
            '0.0.0.0',
            '::1',
            'fc00::1',
            '',
        ];
        for (const host of blocked) {
            assert.equal(isBlockedHostname(host), true, `${host} 应被拦截`);
        }
    });

    it('放行公网地址', () => {
        for (const host of ['example.com', 'cdn.example.com', '8.8.8.8', '172.32.0.1']) {
            assert.equal(isBlockedHostname(host), false, `${host} 应被放行`);
        }
    });

    it('isSafeProxyUrl 只接受 http/https 且非内网', () => {
        assert.equal(isSafeProxyUrl('https://example.com/a.m3u8'), true);
        assert.equal(isSafeProxyUrl('http://8.8.8.8/x.ts'), true);
        assert.equal(isSafeProxyUrl('file:///etc/passwd'), false);
        assert.equal(isSafeProxyUrl('ftp://example.com/a'), false);
        assert.equal(isSafeProxyUrl('http://127.0.0.1:8080/'), false);
        assert.equal(isSafeProxyUrl('not a url'), false);
    });
});

describe('URL 提取与重写', () => {
    it('从编码路径还原目标 URL', () => {
        const target = 'https://example.com/a/b.m3u8?x=1';
        assert.equal(getTargetUrlFromPath(encodeURIComponent(target)), target);
        // 未编码但看起来像 URL
        assert.equal(getTargetUrlFromPath(target), target);
        assert.equal(getTargetUrlFromPath(''), null);
        assert.equal(getTargetUrlFromPath('not-a-url'), null);
    });

    it('getBaseUrl / resolveUrl 处理相对路径', () => {
        assert.equal(getBaseUrl('https://example.com/a/b.m3u8'), 'https://example.com/a/');
        assert.equal(getBaseUrl('https://example.com/b.m3u8'), 'https://example.com/');
        assert.equal(
            resolveUrl('https://example.com/a/', 'seg1.ts'),
            'https://example.com/a/seg1.ts'
        );
        assert.equal(
            resolveUrl('https://example.com/a/', '/root.ts'),
            'https://example.com/root.ts'
        );
    });

    it('createProxyCore 重写媒体列表时带上鉴权参数', async () => {
        const core = createProxyCore({
            env: { PROXY_TOKEN: 'tk', PASSWORD: '' },
            log: () => {},
        });
        const ok = await core.authorize(new URLSearchParams(await buildSignedQuery('tk')));
        assert.equal(ok, true);
        assert.match(core.authQuery, /^\?token=[0-9a-f]{64}&t=\d+$/);

        const playlist = [
            '#EXTM3U',
            '#EXT-X-KEY:METHOD=AES-128,URI="key.bin"',
            '#EXTINF:10,',
            'seg1.ts',
            '#EXT-X-ENDLIST',
        ].join('\n');
        const rewritten = core.processMediaPlaylist('https://example.com/a/list.m3u8', playlist);

        // 密钥与分片都被改写为代理地址并带上签名
        assert.match(rewritten, /URI="\/proxy\/https%3A%2F%2Fexample\.com%2Fa%2Fkey\.bin\?token=[0-9a-f]{64}&t=\d+"/);
        assert.match(rewritten, /\/proxy\/https%3A%2F%2Fexample\.com%2Fa%2Fseg1\.ts\?token=[0-9a-f]{64}&t=\d+/);
        assert.ok(rewritten.startsWith('#EXTM3U'));
        assert.ok(rewritten.endsWith('#EXT-X-ENDLIST'));
    });
});

describe('m3u8 判定与缓存策略', () => {
    it('isM3u8Content / isM3u8Bytes', () => {
        assert.equal(isM3u8Content('#EXTM3U\n#EXTINF:10,', ''), true);
        assert.equal(isM3u8Content('not a playlist', ''), false);
        assert.equal(isM3u8Content('', 'application/vnd.apple.mpegurl'), true);
        assert.equal(isM3u8Bytes(new TextEncoder().encode('#EXTM3U\n'), ''), true);
        assert.equal(isM3u8Bytes(new Uint8Array([0, 1, 2, 3]), 'video/mp2t'), false);
        assert.equal(isM3u8Bytes(new Uint8Array([]), ''), false);
    });

    it('按列表类型选择缓存时长', () => {
        const cacheTtl = 86400;
        assert.equal(
            getPlaylistCacheControl('#EXTM3U\n#EXT-X-ENDLIST', cacheTtl),
            `public, max-age=${cacheTtl}`
        );
        assert.equal(getPlaylistCacheControl('#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1', cacheTtl), 'public, max-age=300');
        assert.equal(getPlaylistCacheControl('#EXTM3U\n#EXTINF:10,', cacheTtl), 'public, max-age=30');
    });

    it('KV TTL 不低于 60 秒', () => {
        assert.equal(getKvTtl('#EXT-X-ENDLIST', 86400), 86400);
        assert.equal(getKvTtl('#EXT-X-STREAM-INF', 86400), 300);
        assert.equal(getKvTtl('#EXTINF:10,', 86400), 60);
        assert.equal(getKvTtl('#EXT-X-ENDLIST', 30), 30);
        assert.equal(getKvTtl('#EXTINF:10,', 30), 60);
    });

    it('parseProxyEnv 归一化默认值', () => {
        const config = parseProxyEnv({}, { log: () => {}, warn: () => {} });
        assert.equal(config.cacheTtl, 86400);
        assert.equal(config.maxRecursion, 5);
        assert.equal(config.fetchTimeout, 15000);
        assert.equal(config.proxyToken, '');
        assert.equal(config.proxyTokenTtl, 21600);
        assert.ok(config.userAgents.length > 0);

        const custom = parseProxyEnv(
            {
                CACHE_TTL: '60',
                MAX_RECURSION: '2',
                PROXY_TOKEN: 'tk',
                USER_AGENTS_JSON: '["UA-A"]',
            },
            { log: () => {}, warn: () => {} }
        );
        assert.equal(custom.cacheTtl, 60);
        assert.equal(custom.maxRecursion, 2);
        assert.equal(custom.proxyToken, 'tk');
        assert.deepEqual(custom.userAgents, ['UA-A']);
    });
});

describe('fetchContent 二进制安全与 Range', () => {
    function makeCore(responseFactory) {
        const calls = [];
        const core = createProxyCore({
            env: { PROXY_TOKEN: 'tk', FETCH_TIMEOUT: '5000' },
            log: () => {},
            requestHeaders: { accept: 'video/*', acceptLanguage: 'zh-CN', referer: 'https://ref.example/' },
            fetchImpl: async (url, init) => {
                calls.push({ url, init });
                return responseFactory(url, init);
            },
        });
        return { core, calls };
    }

    it('透传 Range 并保留 206 状态与原始字节', async () => {
        const binary = new Uint8Array([0xff, 0x00, 0xfe, 0x80, 0x01]);
        const { core, calls } = makeCore(
            () =>
                new Response(binary, {
                    status: 206,
                    headers: { 'content-type': 'video/mp2t', 'content-range': 'bytes 0-4/10' },
                })
        );
        const result = await core.fetchContent('https://example.com/a.ts', { range: 'bytes=0-4' });

        assert.equal(result.status, 206);
        assert.equal(result.contentType, 'video/mp2t');
        assert.deepEqual(Array.from(result.bytes), Array.from(binary));
        assert.equal(calls[0].init.headers.Range, 'bytes=0-4');
        assert.equal(calls[0].init.headers.Accept, 'video/*');
        assert.equal(calls[0].init.headers.Referer, 'https://ref.example/');
        assert.equal(calls[0].init.redirect, 'follow');
    });

    it('上游 4xx/5xx 抛错并带出状态码', async () => {
        const { core } = makeCore(() => new Response('nope', { status: 403 }));
        await assert.rejects(
            () => core.fetchContent('https://example.com/x'),
            (err) => {
                assert.equal(err.status, 403);
                assert.match(err.message, /403/);
                return true;
            }
        );
    });

    it('主列表选择最高带宽子列表并重写分片地址', async () => {
        const master = [
            '#EXTM3U',
            '#EXT-X-STREAM-INF:BANDWIDTH=800000',
            'low/index.m3u8',
            '#EXT-X-STREAM-INF:BANDWIDTH=2000000',
            'high/index.m3u8',
        ].join('\n');
        const media = ['#EXTM3U', '#EXTINF:10,', 'seg1.ts'].join('\n');

        const { core, calls } = makeCore((url) => {
            if (url === 'https://example.com/master.m3u8') {
                return new Response(master, {
                    status: 200,
                    headers: { 'content-type': 'application/vnd.apple.mpegurl' },
                });
            }
            return new Response(media, {
                status: 200,
                headers: { 'content-type': 'application/vnd.apple.mpegurl' },
            });
        });

        const processed = await core.processM3u8Content(
            'https://example.com/master.m3u8',
            master
        );

        // 选中高带宽子列表，且子列表请求不携带客户端头部（旧行为）
        assert.equal(calls.length, 1);
        assert.equal(calls[0].url, 'https://example.com/high/index.m3u8');
        assert.match(processed, /\/proxy\/https%3A%2F%2Fexample\.com%2Fhigh%2Fseg1\.ts/);
    });

    it('平台扩展点可缓存处理后的子列表', async () => {
        const master = ['#EXTM3U', '#EXT-X-STREAM-INF:BANDWIDTH=1', 'v.m3u8'].join('\n');
        const stored = new Map();
        const core = createProxyCore({
            env: { PROXY_TOKEN: 'tk' },
            log: () => {},
            fetchImpl: async () =>
                new Response('#EXTM3U\n#EXTINF:10,\nseg.ts', {
                    status: 200,
                    headers: { 'content-type': 'application/vnd.apple.mpegurl' },
                }),
            hooks: {
                getCachedVariant: async (url) => stored.get(url) ?? null,
                setCachedVariant: (url, content) => {
                    stored.set(url, content);
                },
            },
        });

        const first = await core.processM3u8Content('https://example.com/master.m3u8', master);
        assert.ok(stored.has('https://example.com/v.m3u8'));

        const second = await core.processM3u8Content('https://example.com/master.m3u8', master);
        assert.equal(second, first);
    });
});
