// /netlify/functions/proxy.mjs - Netlify Function (ES Module)
//
// 公共逻辑（鉴权、SSRF 校验、m3u8 重写、缓存策略）已抽到 shared/proxy-core.mjs，
// 本文件只保留 Netlify 平台相关的 event/response 处理。

import fetch from 'node-fetch';
import { webcrypto } from 'crypto'; // Node 18 下补齐 WebCrypto 供共享模块使用

import {
    checkProxyRateLimit,
    createProxyCore,
    getTargetUrlFromPath,
    isM3u8Bytes,
    isSafeProxyUrl,
} from '../../shared/proxy-core.mjs';
import { getClientIp } from '../../shared/rate-limit.mjs';

// Node 端专有兜底：共享模块只依赖 WebCrypto
if (!globalThis.crypto?.subtle) {
    Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

const PROXY_PREFIX = '/proxy/';

// --- Netlify Handler ---
export const handler = async (event) => {
    console.log('--- Netlify Proxy Request ---');
    console.log('Time:', new Date().toISOString());
    console.log('Method:', event.httpMethod);
    console.log('Path:', event.path);

    // CORS 头对所有响应生效
    const corsHeaders = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
        'Access-Control-Allow-Headers': '*',
    };

    if (event.httpMethod === 'OPTIONS') {
        return {
            statusCode: 204,
            headers: { ...corsHeaders, 'Access-Control-Max-Age': '86400' },
            body: '',
        };
    }

    const queryParams = new URLSearchParams(event.queryStringParameters || {});
    const headers = event.headers || {};

    // 限流先于鉴权（每实例内存计数）
    const rateLimit = checkProxyRateLimit(getClientIp(headers), {
        limit: parseInt(process.env.PROXY_RATE_LIMIT || '600', 10),
        windowMs: parseInt(process.env.PROXY_RATE_WINDOW_MS || '60000', 10),
    });
    if (!rateLimit.allowed) {
        return {
            statusCode: 429,
            headers: { ...corsHeaders, 'Retry-After': String(rateLimit.retryAfter) },
            body: JSON.stringify({ success: false, error: '请求过于频繁，请稍后再试' }),
        };
    }

    const core = createProxyCore({
        env: process.env,
        fetchImpl: fetch,
        log: (message) => {
            if (process.env.DEBUG === 'true') console.log(`[Proxy Log Netlify] ${message}`);
        },
        requestHeaders: {
            accept: headers.accept,
            acceptLanguage: headers['accept-language'],
            referer: headers.referer,
        },
    });

    // --- 验证鉴权 ---
    if (!(await core.authorize(queryParams))) {
        console.warn('Netlify 代理请求鉴权失败');
        return {
            statusCode: 401,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({
                success: false,
                error: '代理访问未授权：请检查密码配置或鉴权参数',
            }),
        };
    }

    // --- 提取目标 URL（netlify.toml: /proxy/* -> /.netlify/functions/proxy/:splat） ---
    const encodedUrlPath =
        event.path && event.path.startsWith(PROXY_PREFIX)
            ? event.path.substring(PROXY_PREFIX.length)
            : '';
    const targetUrl = getTargetUrlFromPath(encodedUrlPath);

    if (!targetUrl) {
        return {
            statusCode: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({
                success: false,
                error: 'Invalid proxy request path. Could not extract target URL.',
            }),
        };
    }

    // 阻止代理访问内网 / 云元数据地址（SSRF）
    if (!isSafeProxyUrl(targetUrl)) {
        return {
            statusCode: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({ success: false, error: 'Target URL not allowed.' }),
        };
    }

    try {
        // 透传 Range，支持播放器拖拽与分段请求
        const { bytes, contentType, status, headers: responseHeaders } = await core.fetchContent(
            targetUrl,
            { range: headers.range || headers.Range }
        );

        // --- 如果是 M3U8，处理并返回 ---
        if (status === 200 && isM3u8Bytes(bytes, contentType)) {
            const content = new TextDecoder('utf-8').decode(bytes);
            const processedM3u8 = await core.processM3u8Content(targetUrl, content);
            return {
                statusCode: 200,
                headers: {
                    ...corsHeaders,
                    'Content-Type': 'application/vnd.apple.mpegurl;charset=utf-8',
                    'Cache-Control': core.getPlaylistCacheControl(processedM3u8),
                },
                body: processedM3u8,
            };
        }

        // --- 非 M3U8：二进制安全透传 ---
        const netlifyHeaders = { ...corsHeaders };
        responseHeaders.forEach((value, key) => {
            const lowerKey = key.toLowerCase();
            if (
                !lowerKey.startsWith('access-control-') &&
                lowerKey !== 'content-encoding' && // node-fetch 已解压
                lowerKey !== 'content-length' // 以实际字节数为准
            ) {
                netlifyHeaders[key] = value;
            }
        });
        const buffer = Buffer.from(bytes);
        netlifyHeaders['Cache-Control'] = `public, max-age=${core.config.cacheTtl}`;
        netlifyHeaders['Accept-Ranges'] = 'bytes';
        netlifyHeaders['Content-Length'] = String(buffer.length);
        if (!netlifyHeaders['Content-Type'] && !netlifyHeaders['content-type']) {
            netlifyHeaders['Content-Type'] = contentType || 'application/octet-stream';
        }

        return {
            statusCode: status || 200,
            headers: netlifyHeaders,
            body: buffer.toString('base64'),
            isBase64Encoded: true, // 二进制内容必须 base64 编码返回
        };
    } catch (error) {
        console.error(`[Proxy Error Stack Netlify] ${error.stack}`);
        return {
            statusCode: error.status || 500,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({
                success: false,
                error: `Proxy processing error: ${error.message}`,
                targetUrl,
            }),
        };
    }
};
