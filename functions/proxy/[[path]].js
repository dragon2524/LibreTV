// functions/proxy/[[path]].js - Cloudflare Pages Function
//
// 公共逻辑（鉴权、SSRF 校验、m3u8 重写、缓存策略）已抽到 shared/proxy-core.mjs，
// 本文件只保留 Cloudflare 平台相关的请求/响应与 KV 缓存处理。
//
// 环境变量（Pages 设置 -> 函数 -> 环境变量绑定）:
//   CACHE_TTL / MAX_RECURSION / FETCH_TIMEOUT / DEBUG / USER_AGENTS_JSON
//   PASSWORD（旧版鉴权）/ PROXY_TOKEN + PROXY_TOKEN_TTL（推荐）
//   LIBRETV_PROXY_KV（可选 KV 绑定）

import {
    checkProxyRateLimit,
    createProxyCore,
    getKvTtl,
    getTargetUrlFromPath,
    isM3u8Bytes,
    isSafeProxyUrl,
} from '../../shared/proxy-core.mjs';
import { getClientIp } from '../../shared/rate-limit.mjs';

const CORS_HEADERS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
    'Access-Control-Allow-Headers': '*',
};

function withCors(headers = {}) {
    return { ...CORS_HEADERS, ...headers };
}

function jsonResponse(status, payload, extraHeaders = {}) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: withCors({ 'Content-Type': 'application/json', ...extraHeaders }),
    });
}

/**
 * 主要的 Pages Function 处理函数：拦截发往 /proxy/* 的请求
 */
export async function onRequest(context) {
    const { request, env, waitUntil } = context;
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
        return onOptions();
    }

    const parsedCacheTtl = parseInt(env.CACHE_TTL || '86400', 10);
    const cacheTtl = Number.isFinite(parsedCacheTtl) ? parsedCacheTtl : 86400;

    // 限流先于鉴权（每实例内存计数）
    const rateLimit = checkProxyRateLimit(getClientIp(request.headers), {
        limit: parseInt(env.PROXY_RATE_LIMIT || '600', 10),
        windowMs: parseInt(env.PROXY_RATE_WINDOW_MS || '60000', 10),
    });
    if (!rateLimit.allowed) {
        return jsonResponse(
            429,
            { success: false, error: '请求过于频繁，请稍后再试' },
            { 'Retry-After': String(rateLimit.retryAfter) }
        );
    }

    const core = createProxyCore({
        env,
        log: (message) => {
            if (env.DEBUG === 'true') console.log(`[Proxy Func] ${message}`);
        },
        requestHeaders: {
            accept: request.headers.get('Accept'),
            acceptLanguage: request.headers.get('Accept-Language'),
            referer: request.headers.get('Referer'),
        },
        hooks: buildKvHooks(env, waitUntil, (content) => getKvTtl(content, cacheTtl)),
    });

    // --- 验证鉴权 ---
    if (!(await core.authorize(url.searchParams))) {
        return jsonResponse(401, {
            success: false,
            error: '代理访问未授权：请检查密码配置或鉴权参数',
        });
    }

    try {
        const targetUrl = getTargetUrlFromPath(url.pathname.replace(/^\/proxy\//, ''));

        if (!targetUrl) {
            return new Response('无效的代理请求。路径应为 /proxy/<经过编码的URL>', {
                status: 400,
                headers: withCors({ 'Content-Type': 'text/plain;charset=utf-8' }),
            });
        }

        // 阻止代理访问内网 / 云元数据地址（SSRF）
        if (!isSafeProxyUrl(targetUrl)) {
            return new Response('目标地址不允许代理', {
                status: 400,
                headers: withCors({ 'Content-Type': 'text/plain;charset=utf-8' }),
            });
        }

        const rangeHeader = request.headers.get('Range');
        const kv = getKvNamespace(env);

        // --- 缓存检查 (KV)：只缓存无 Range 的 m3u8 原始文本 ---
        if (kv && !rangeHeader) {
            const cachedContent = await kv.get(`proxy_raw:${targetUrl}`).catch(() => null);
            if (cachedContent) {
                const processedM3u8 = await core.processM3u8Content(targetUrl, cachedContent);
                return new Response(processedM3u8, {
                    status: 200,
                    headers: withCors({
                        'Content-Type': 'application/vnd.apple.mpegurl',
                        'Cache-Control': core.getPlaylistCacheControl(processedM3u8),
                    }),
                });
            }
        }

        // --- 实际请求（二进制安全读取，支持 Range） ---
        const { bytes, contentType, status, headers: responseHeaders } = await core.fetchContent(
            targetUrl,
            { range: rangeHeader }
        );
        const isM3u8 = status === 200 && isM3u8Bytes(bytes, contentType);
        const content = isM3u8 ? new TextDecoder('utf-8').decode(bytes) : '';

        // --- 写入缓存 (KV)：只缓存 m3u8 文本，二进制不进 KV ---
        if (kv && isM3u8 && !rangeHeader) {
            try {
                waitUntil(
                    kv.put(`proxy_raw:${targetUrl}`, content, {
                        expirationTtl: getKvTtl(content, cacheTtl),
                    })
                );
            } catch (kvError) {
                console.warn(`向 KV 写入缓存失败: ${kvError.message}`);
            }
        }

        if (isM3u8) {
            const processedM3u8 = await core.processM3u8Content(targetUrl, content);
            return new Response(processedM3u8, {
                status: 200,
                headers: withCors({
                    'Content-Type': 'application/vnd.apple.mpegurl',
                    'Cache-Control': core.getPlaylistCacheControl(processedM3u8),
                }),
            });
        }

        // --- 非 M3U8：按字节透传（含 206 Partial Content） ---
        const finalHeaders = new Headers(withCors());
        responseHeaders.forEach((value, key) => {
            const lowerKey = key.toLowerCase();
            if (
                !lowerKey.startsWith('access-control-') &&
                lowerKey !== 'content-encoding' &&
                lowerKey !== 'content-length'
            ) {
                finalHeaders.set(key, value);
            }
        });
        finalHeaders.set('Content-Type', contentType || 'application/octet-stream');
        finalHeaders.set('Content-Length', String(bytes.byteLength));
        finalHeaders.set('Accept-Ranges', 'bytes');
        finalHeaders.set('Cache-Control', `public, max-age=${core.config.cacheTtl}`);

        return new Response(bytes, { status: status || 200, headers: finalHeaders });
    } catch (error) {
        console.error(`代理处理错误: ${error.message}`);
        return new Response(`代理处理错误: ${error.message}`, {
            status: 500,
            headers: withCors({ 'Content-Type': 'text/plain;charset=utf-8' }),
        });
    }
}

function getKvNamespace(env) {
    try {
        return env?.LIBRETV_PROXY_KV || null;
    } catch {
        return null;
    }
}

/**
 * KV 扩展点：主列表子列表的读写缓存（与旧实现行为一致）。
 */
function buildKvHooks(env, waitUntil, getTtl) {
    const kv = getKvNamespace(env);
    if (!kv) return {};

    return {
        getCachedVariant: async (variantUrl) => {
            try {
                return await kv.get(`m3u8_processed:${variantUrl}`);
            } catch {
                return null;
            }
        },
        setCachedVariant: (variantUrl, processed) => {
            try {
                // 异步写入，不阻塞响应返回
                waitUntil(
                    kv.put(`m3u8_processed:${variantUrl}`, processed, {
                        expirationTtl: getTtl(processed),
                    })
                );
            } catch (kvError) {
                console.warn(`向 KV 写入子列表缓存失败: ${kvError.message}`);
            }
        },
    };
}

// 处理 OPTIONS 预检请求
export async function onOptions() {
    return new Response(null, {
        status: 204,
        headers: {
            ...CORS_HEADERS,
            'Access-Control-Max-Age': '86400',
        },
    });
}
