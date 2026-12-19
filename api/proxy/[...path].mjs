// /api/proxy/[...path].mjs - Vercel Serverless Function (ES Module)
//
// 公共逻辑（鉴权、SSRF 校验、m3u8 重写、缓存策略）已抽到 shared/proxy-core.mjs，
// 本文件只保留 Vercel 平台相关的请求/响应处理。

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

// --- Vercel Handler 函数 ---
export default async function handler(req, res) {
    console.info('--- Vercel 代理请求开始 ---');
    console.info('时间:', new Date().toISOString());
    console.info('方法:', req.method);
    // 只记录路径：查询串里带有 token 签名，不能落日志
    console.info('路径:', (req.url || '').split('?')[0]);

    // --- 提前设置 CORS 头 ---
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');

    if (req.method === 'OPTIONS') {
        res.status(204).setHeader('Access-Control-Max-Age', '86400').end();
        return;
    }

    let targetUrl = null;

    // Vercel 的 req.query 是普通对象，包装成 URLSearchParams 兼容接口
    const queryParams = {
        get(name) {
            const value = req.query?.[name];
            if (Array.isArray(value)) return value.length > 0 ? String(value[0]) : null;
            return value === undefined || value === null ? null : String(value);
        },
    };

    try {
        // 限流先于鉴权，挡住明显的滥用流量（每实例内存计数）
        const rateLimit = checkProxyRateLimit(getClientIp(req.headers), {
            limit: parseInt(process.env.PROXY_RATE_LIMIT || '600', 10),
            windowMs: parseInt(process.env.PROXY_RATE_WINDOW_MS || '60000', 10),
        });
        if (!rateLimit.allowed) {
            res.setHeader('Retry-After', String(rateLimit.retryAfter));
            res.status(429).json({ success: false, error: '请求过于频繁，请稍后再试' });
            return;
        }

        const core = createProxyCore({
            env: process.env,
            fetchImpl: fetch,
            log: (message) => {
                if (process.env.DEBUG === 'true') console.log(`[代理日志] ${message}`);
            },
            requestHeaders: {
                accept: req.headers.accept,
                acceptLanguage: req.headers['accept-language'],
                referer: req.headers.referer,
            },
        });

        // --- 验证鉴权 ---
        if (!(await core.authorize(queryParams))) {
            console.warn('代理请求鉴权失败');
            res.status(401).json({
                success: false,
                error: '代理访问未授权：请检查密码配置或鉴权参数',
            });
            return;
        }

        // --- 提取目标 URL (主要依赖 req.query["...path"]) ---
        const pathData = req.query['...path'];
        let encodedUrlPath = '';

        if (pathData) {
            encodedUrlPath = Array.isArray(pathData) ? pathData.join('/') : String(pathData);
        } else if (req.url && req.url.startsWith('/proxy/')) {
            encodedUrlPath = req.url.substring('/proxy/'.length);
        }

        if (!encodedUrlPath) {
            throw new Error('无法从请求中确定编码后的目标路径。');
        }

        targetUrl = getTargetUrlFromPath(encodedUrlPath);
        if (!targetUrl) {
            throw new Error(`无效的代理请求路径。无法从组合路径 "${encodedUrlPath}" 中提取有效的目标 URL。`);
        }

        // 阻止代理访问内网 / 云元数据地址（SSRF）
        if (!isSafeProxyUrl(targetUrl)) {
            res.status(400).json({ success: false, error: '目标地址不允许代理' });
            return;
        }

        // --- 获取并处理目标内容（透传 Range，二进制安全读取） ---
        const { bytes, contentType, status, headers } = await core.fetchContent(targetUrl, {
            range: req.headers.range,
        });

        // --- 如果是 M3U8，处理并返回 ---
        if (status === 200 && isM3u8Bytes(bytes, contentType)) {
            const content = new TextDecoder('utf-8').decode(bytes);
            const processedM3u8 = await core.processM3u8Content(targetUrl, content);

            res.status(200)
                .setHeader('Content-Type', 'application/vnd.apple.mpegurl;charset=utf-8')
                .setHeader('Cache-Control', core.getPlaylistCacheControl(processedM3u8))
                .removeHeader('content-encoding') // node-fetch 已解压
                .removeHeader('content-length') // 长度已改变
                .send(processedM3u8);
            return;
        }

        // --- 非 M3U8：按字节原样透传（含 206 Partial Content） ---
        headers.forEach((value, key) => {
            const lowerKey = key.toLowerCase();
            if (
                !lowerKey.startsWith('access-control-') &&
                lowerKey !== 'content-encoding' && // node-fetch 已解压
                lowerKey !== 'content-length' // 以实际字节数为准
            ) {
                res.setHeader(key, value);
            }
        });
        const buffer = Buffer.from(bytes);
        res.setHeader('Cache-Control', `public, max-age=${core.config.cacheTtl}`);
        res.setHeader('Accept-Ranges', 'bytes');
        res.setHeader('Content-Length', String(buffer.length));
        if (!res.getHeader('Content-Type')) {
            res.setHeader('Content-Type', contentType || 'application/octet-stream');
        }
        res.status(status).end(buffer);
    } catch (error) {
        console.error(`[代理错误] 目标: ${targetUrl || '解析失败'} | ${error.message}`);
        const statusCode = error.status || 500;

        if (!res.headersSent) {
            res.setHeader('Content-Type', 'application/json');
            res.status(statusCode).json({
                success: false,
                error: `代理处理错误: ${error.message}`,
                targetUrl,
            });
        } else if (!res.writableEnded) {
            res.end();
        }
    } finally {
        console.info('--- Vercel 代理请求结束 ---');
    }
}
