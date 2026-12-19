/**
 * LibreTV 代理公共逻辑（Vercel / Netlify / Cloudflare 三端共享）
 *
 * 设计约束：
 * - 只依赖 Web 标准 API（fetch / WebCrypto / TextDecoder），因此可直接被
 *   Cloudflare Workers 打包，不需要 Node 专有的 Buffer / node:crypto。
 * - 平台差异（请求/响应对象、node-fetch、KV 缓存）保留在各入口文件内，
 *   本模块只负责鉴权、SSRF 校验、m3u8 解析与重写、缓存策略等公共逻辑。
 */

import { createRateLimiter } from './rate-limit.mjs';

export const DEFAULT_USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
];

// 代理限流器按「配额-窗口」组合缓存，模块级复用才能跨请求累计计数
const limiterCache = new Map();

/**
 * 平台入口的轻量限流（每实例内存计数）。
 * @returns {{allowed: boolean, remaining: number, retryAfter: number}}
 */
export function checkProxyRateLimit(clientIp, { limit = 600, windowMs = 60_000 } = {}) {
  const key = `${limit}:${windowMs}`;
  let limiter = limiterCache.get(key);
  if (!limiter) {
    limiter = createRateLimiter({ limit, windowMs });
    limiterCache.set(key, limiter);
  }
  return limiter.check(clientIp || 'unknown');
}

const M3U8_CONTENT_TYPES = [
  'application/vnd.apple.mpegurl',
  'application/x-mpegurl',
  'audio/mpegurl',
];

// 旧版 auth=sha256(PASSWORD) 的时间戳窗口（10 分钟）
const LEGACY_AUTH_MAX_AGE = 10 * 60 * 1000;

// ---------- 编码 / 哈希 ----------

export function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export async function sha256Hex(message) {
  const data = new TextEncoder().encode(message);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return toHex(new Uint8Array(digest));
}

export async function hmacSha256Hex(secret, message) {
  const encoder = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(message)
  );
  return toHex(new Uint8Array(signature));
}

/**
 * 定长比较，避免逐字符提前返回。
 */
export function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// ---------- 配置 ----------

/**
 * 把平台环境变量（process.env 或 Cloudflare env）归一化为代理配置。
 */
export function parseProxyEnv(env = {}, { log = () => {}, warn = () => {} } = {}) {
  const parse = (value, fallback) => {
    const parsed = parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  };

  let userAgents = DEFAULT_USER_AGENTS;
  const agentsJson = env.USER_AGENTS_JSON;
  if (agentsJson) {
    try {
      const parsed = JSON.parse(agentsJson);
      if (Array.isArray(parsed) && parsed.length > 0) {
        userAgents = parsed;
        log(`已从环境变量加载 ${userAgents.length} 个 User Agent`);
      } else {
        warn('环境变量 USER_AGENTS_JSON 不是有效的非空数组，使用默认值');
      }
    } catch (e) {
      warn(`解析环境变量 USER_AGENTS_JSON 出错: ${e.message}，使用默认值`);
    }
  }

  return {
    debug: env.DEBUG === 'true',
    cacheTtl: parse(env.CACHE_TTL, 86400),
    maxRecursion: parse(env.MAX_RECURSION, 5),
    fetchTimeout: parse(env.FETCH_TIMEOUT, 15000),
    // 代理凭据：优先 PROXY_TOKEN 签名；未配置时回退旧版 PASSWORD 哈希
    proxyToken: env.PROXY_TOKEN || '',
    proxyTokenTtl: parse(env.PROXY_TOKEN_TTL, 21600),
    password: env.PASSWORD || '',
    userAgents,
  };
}

// ---------- 鉴权 ----------

/**
 * 用 PROXY_TOKEN 为当前时间戳现签一个查询串。
 * 重写 m3u8 内的分片 / 密钥地址时使用，保证二次请求不会被 401 拦截。
 */
export async function buildSignedQuery(proxyToken, now = Date.now()) {
  const signature = await hmacSha256Hex(proxyToken, `v1:${now}`);
  return `?token=${encodeURIComponent(signature)}&t=${now}`;
}

/**
 * 校验代理请求的鉴权参数。
 * @param {URLSearchParams} params 请求查询参数
 * @param {object} config parseProxyEnv 的结果
 */
export async function validateAuthQuery(
  params,
  config,
  { warn = () => {}, error = () => {} } = {}
) {
  if (config.proxyToken) {
    const token = params.get('token');
    const rawTimestamp = params.get('t');
    const timestamp = Number(rawTimestamp);
    if (!token || rawTimestamp === null || rawTimestamp === '' || !Number.isFinite(timestamp)) {
      warn('代理请求鉴权失败：缺少 token 或时间戳');
      return false;
    }
    if (Math.abs(Date.now() - timestamp) > config.proxyTokenTtl * 1000) {
      warn('代理请求鉴权失败：签名时间戳过期');
      return false;
    }
    const expected = await hmacSha256Hex(config.proxyToken, `v1:${timestamp}`);
    if (!safeCompare(String(token), expected)) {
      warn('代理请求鉴权失败：签名不匹配');
      return false;
    }
    return true;
  }

  const authHash = params.get('auth');
  const timestamp = params.get('t');

  if (!config.password) {
    error('服务器未设置 PASSWORD/PROXY_TOKEN 环境变量，代理访问被拒绝');
    return false;
  }

  const expected = await sha256Hex(config.password);
  if (!authHash || !safeCompare(String(authHash), expected)) {
    warn('代理请求鉴权失败：密码哈希不匹配');
    return false;
  }

  if (timestamp) {
    const age = Date.now() - parseInt(timestamp, 10);
    if (!Number.isFinite(age) || age > LEGACY_AUTH_MAX_AGE) {
      warn('代理请求鉴权失败：时间戳过期');
      return false;
    }
  }

  return true;
}

/**
 * 兼容旧版：把请求里的 auth 参数原样带到重写后的地址上。
 */
export function getLegacyAuthQuery(params) {
  const authHash = params.get('auth');
  return authHash ? `?auth=${encodeURIComponent(authHash)}` : '';
}

// ---------- SSRF 防护 ----------

/**
 * 判断目标主机是否为内网 / 云元数据地址（字面量校验）。
 * 域名解析到内网的情况仍需平台出口策略兜底。
 */
export function isBlockedHostname(hostname) {
  const host = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal'
  ) {
    return true;
  }
  // IPv6 字面量一律拒绝（::1、fc00::/7、fe80::/10 等）
  if (host.includes(':')) return true;

  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4) return false;

  const a = Number(ipv4[1]);
  const b = Number(ipv4[2]);
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

export function isSafeProxyUrl(urlStr) {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    return !isBlockedHostname(parsed.hostname);
  } catch {
    return false;
  }
}

// ---------- URL 处理 ----------

export function getTargetUrlFromPath(encodedPath) {
  if (!encodedPath) return null;
  try {
    const decodedUrl = decodeURIComponent(encodedPath);
    if (/^https?:\/\/.+/i.test(decodedUrl)) return decodedUrl;
    // 兼容未编码但看起来像 URL 的路径
    if (/^https?:\/\/.+/i.test(encodedPath)) return encodedPath;
    return null;
  } catch {
    return null;
  }
}

export function getBaseUrl(urlStr) {
  if (!urlStr) return '';
  try {
    const parsedUrl = new URL(urlStr);
    const pathSegments = parsedUrl.pathname.split('/').filter(Boolean);
    if (pathSegments.length <= 1) return `${parsedUrl.origin}/`;
    pathSegments.pop();
    return `${parsedUrl.origin}/${pathSegments.join('/')}/`;
  } catch {
    const lastSlashIndex = urlStr.lastIndexOf('/');
    if (lastSlashIndex > urlStr.indexOf('://') + 2) {
      return urlStr.substring(0, lastSlashIndex + 1);
    }
    return `${urlStr}/`;
  }
}

export function resolveUrl(baseUrl, relativeUrl) {
  if (!relativeUrl) return '';
  if (/^https?:\/\/.+/i.test(relativeUrl)) return relativeUrl;
  if (!baseUrl) return relativeUrl;
  try {
    return new URL(relativeUrl, baseUrl).toString();
  } catch {
    if (relativeUrl.startsWith('/')) {
      try {
        return `${new URL(baseUrl).origin}${relativeUrl}`;
      } catch {
        return relativeUrl;
      }
    }
    return `${baseUrl.substring(0, baseUrl.lastIndexOf('/') + 1)}${relativeUrl}`;
  }
}

// ---------- m3u8 判定与缓存策略 ----------

export function isM3u8Content(content, contentType) {
  if (contentType && M3U8_CONTENT_TYPES.some((type) => contentType.includes(type))) {
    return true;
  }
  return Boolean(content) && typeof content === 'string' && content.trim().startsWith('#EXTM3U');
}

/**
 * 从原始字节判断是否 m3u8（只看前 1KB，避免整段解码）。
 */
export function isM3u8Bytes(bytes, contentType) {
  if (contentType && M3U8_CONTENT_TYPES.some((type) => contentType.includes(type))) {
    return true;
  }
  if (!bytes || bytes.length === 0) return false;
  try {
    const head = new TextDecoder('utf-8').decode(bytes.subarray(0, 1024));
    return head.trimStart().startsWith('#EXTM3U');
  } catch {
    return false;
  }
}

/**
 * 已结束的列表可长缓存，主列表中等，直播 / 未结束的媒体列表需短缓存。
 */
export function getPlaylistCacheControl(content, cacheTtl) {
  if (content && content.includes('#EXT-X-ENDLIST')) {
    return `public, max-age=${cacheTtl}`;
  }
  if (content && (content.includes('#EXT-X-STREAM-INF') || content.includes('#EXT-X-MEDIA:'))) {
    return 'public, max-age=300';
  }
  return 'public, max-age=30';
}

/**
 * Cloudflare KV 的最小 TTL 为 60 秒，需要按列表类型收敛。
 */
export function getKvTtl(content, cacheTtl) {
  if (content && content.includes('#EXT-X-ENDLIST')) return cacheTtl;
  if (content && (content.includes('#EXT-X-STREAM-INF') || content.includes('#EXT-X-MEDIA:'))) {
    return Math.max(60, Math.min(cacheTtl, 300));
  }
  return Math.max(60, Math.min(cacheTtl, 60));
}

// ---------- 核心工厂 ----------

/**
 * 创建绑定到单次请求的代理核心。
 *
 * @param {object} options
 * @param {object} options.env 平台环境变量
 * @param {Function} options.fetchImpl 平台 fetch 实现（Node 端传 node-fetch）
 * @param {Function} options.log 调试日志
 * @param {{accept?: string, acceptLanguage?: string, referer?: string}} options.requestHeaders
 *        原始请求中需要透传给上游的头部
 * @param {object} options.hooks 平台扩展点：
 *        - getCachedVariant(url) => string|null
 *        - setCachedVariant(url, content) => void|Promise
 */
export function createProxyCore({
  env = {},
  fetchImpl = (...args) => fetch(...args),
  log = () => {},
  warn = (...args) => console.warn(...args),
  error = (...args) => console.error(...args),
  requestHeaders = {},
  hooks = {},
} = {}) {
  const config = parseProxyEnv(env, { log, warn });

  // 当前请求的鉴权查询串，用于重写 m3u8 内地址
  const state = { authQuery: '' };

  function pickUserAgent() {
    const agents = config.userAgents;
    return agents[Math.floor(Math.random() * agents.length)];
  }

  function rewriteUrlToProxy(targetUrl) {
    if (!targetUrl || typeof targetUrl !== 'string') return '';
    return `/proxy/${encodeURIComponent(targetUrl)}${state.authQuery}`;
  }

  /**
   * 校验鉴权，成功时记录本次请求的鉴权参数供地址重写复用。
   */
  async function authorize(params) {
    const ok = await validateAuthQuery(params, config, { warn, error });
    if (!ok) return false;
    state.authQuery = config.proxyToken
      ? await buildSignedQuery(config.proxyToken)
      : getLegacyAuthQuery(params);
    return true;
  }

  /**
   * 二进制安全地抓取上游内容（透传 Range，保留 206）。
   * @returns {Promise<{bytes: Uint8Array, contentType: string, status: number, headers: Headers}>}
   */
  async function fetchContent(targetUrl, { range } = {}) {
    let referer = requestHeaders.referer;
    if (!referer) {
      try {
        referer = new URL(targetUrl).origin;
      } catch {
        referer = '';
      }
    }
    const headers = {
      'User-Agent': pickUserAgent(),
      Accept: requestHeaders.accept || '*/*',
      'Accept-Language': requestHeaders.acceptLanguage || 'zh-CN,zh;q=0.9,en;q=0.8',
      Referer: referer,
    };
    if (range) headers.Range = range;
    Object.keys(headers).forEach((key) => {
      if (!headers[key]) delete headers[key];
    });

    // 上游超时需覆盖响应体读取，避免目标站只返回响应头时函数悬挂
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), config.fetchTimeout);

    try {
      const response = await fetchImpl(targetUrl, {
        headers,
        redirect: 'follow',
        signal: controller.signal,
      });
      const status = response.status;

      if (!response.ok && status !== 206) {
        const errorBody = await response.text().catch(() => '');
        const err = new Error(
          `HTTP ${status}: ${response.statusText}. URL: ${targetUrl}. Body: ${errorBody.substring(0, 200)}`
        );
        err.status = status;
        throw err;
      }

      const bytes = new Uint8Array(await response.arrayBuffer());
      const contentType = response.headers.get('content-type') || '';
      log(`请求成功: ${targetUrl}, Content-Type: ${contentType}, 字节数: ${bytes.length}`);
      return { bytes, contentType, status, headers: response.headers };
    } catch (err) {
      log(`请求异常 ${targetUrl}: ${err.message}`);
      const wrapped = new Error(`请求目标 URL 失败 ${targetUrl}: ${err.message}`);
      if (err.status) wrapped.status = err.status;
      throw wrapped;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  function processKeyLine(line, baseUrl) {
    return line.replace(/URI="([^"]+)"/, (match, uri) => {
      const absoluteUri = resolveUrl(baseUrl, uri);
      log(`处理 KEY URI: 原始='${uri}', 绝对='${absoluteUri}'`);
      return `URI="${rewriteUrlToProxy(absoluteUri)}"`;
    });
  }

  function processMapLine(line, baseUrl) {
    return line.replace(/URI="([^"]+)"/, (match, uri) => {
      const absoluteUri = resolveUrl(baseUrl, uri);
      log(`处理 MAP URI: 原始='${uri}', 绝对='${absoluteUri}'`);
      return `URI="${rewriteUrlToProxy(absoluteUri)}"`;
    });
  }

  function processMediaPlaylist(url, content) {
    const baseUrl = getBaseUrl(url);
    const lines = content.split('\n');
    const output = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      // 保留最后一个空行
      if (!line && i === lines.length - 1) {
        output.push(line);
        continue;
      }
      if (!line) continue;
      if (line.startsWith('#EXT-X-KEY')) {
        output.push(processKeyLine(line, baseUrl));
        continue;
      }
      if (line.startsWith('#EXT-X-MAP')) {
        output.push(processMapLine(line, baseUrl));
        continue;
      }
      if (line.startsWith('#EXTINF')) {
        output.push(line);
        continue;
      }
      if (!line.startsWith('#')) {
        const absoluteUrl = resolveUrl(baseUrl, line);
        log(`重写媒体片段: 原始='${line}', 解析后='${absoluteUrl}'`);
        output.push(rewriteUrlToProxy(absoluteUrl));
        continue;
      }
      output.push(line);
    }

    return output.join('\n');
  }

  async function processMasterPlaylist(url, content, recursionDepth) {
    if (recursionDepth > config.maxRecursion) {
      throw new Error(
        `处理主播放列表时，递归深度超过最大限制 (${config.maxRecursion}): ${url}`
      );
    }

    const baseUrl = getBaseUrl(url);
    const lines = content.split('\n');
    let highestBandwidth = -1;
    let bestVariantUrl = '';

    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].startsWith('#EXT-X-STREAM-INF')) continue;
      const bandwidthMatch = lines[i].match(/BANDWIDTH=(\d+)/);
      const currentBandwidth = bandwidthMatch ? parseInt(bandwidthMatch[1], 10) : 0;
      let variantUriLine = '';
      for (let j = i + 1; j < lines.length; j++) {
        const line = lines[j].trim();
        if (line && !line.startsWith('#')) {
          variantUriLine = line;
          i = j;
          break;
        }
      }
      if (variantUriLine && currentBandwidth >= highestBandwidth) {
        highestBandwidth = currentBandwidth;
        bestVariantUrl = resolveUrl(baseUrl, variantUriLine);
      }
    }

    // 没有带宽信息时退化为「第一个 .m3u8 子列表」
    if (!bestVariantUrl) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (line && !line.startsWith('#') && /\.m3u8($|\?.*)/i.test(line)) {
          bestVariantUrl = resolveUrl(baseUrl, line);
          break;
        }
      }
    }

    if (!bestVariantUrl) {
      log(`主播放列表 ${url} 未找到子列表 URI，按媒体列表处理`);
      return processMediaPlaylist(url, content);
    }

    // 平台扩展点：KV 缓存命中可直接返回（判断链路与旧实现一致）
    const cachedVariant = hooks.getCachedVariant
      ? await hooks.getCachedVariant(bestVariantUrl)
      : null;
    if (cachedVariant) {
      log(`[缓存命中] 子列表: ${bestVariantUrl}`);
      return cachedVariant;
    }

    log(`选择子列表 (带宽: ${highestBandwidth}): ${bestVariantUrl}`);
    const { bytes, contentType } = await fetchContent(bestVariantUrl);
    const variantContent = new TextDecoder('utf-8').decode(bytes);

    if (!isM3u8Content(variantContent, contentType)) {
      log(`子列表 ${bestVariantUrl} 不是 M3U8 (类型: ${contentType})，按媒体列表处理`);
      return processMediaPlaylist(bestVariantUrl, variantContent);
    }

    const processed = await processM3u8Content(bestVariantUrl, variantContent, recursionDepth + 1);

    if (hooks.setCachedVariant) {
      try {
        await hooks.setCachedVariant(bestVariantUrl, processed);
      } catch (err) {
        log(`写缓存失败: ${err.message}`);
      }
    }

    return processed;
  }

  async function processM3u8Content(targetUrl, content, recursionDepth = 0) {
    if (content.includes('#EXT-X-STREAM-INF') || content.includes('#EXT-X-MEDIA:')) {
      log(`检测到主播放列表: ${targetUrl} (深度: ${recursionDepth})`);
      return processMasterPlaylist(targetUrl, content, recursionDepth);
    }
    log(`检测到媒体播放列表: ${targetUrl} (深度: ${recursionDepth})`);
    return processMediaPlaylist(targetUrl, content);
  }

  return {
    config,
    authorize,
    fetchContent,
    processM3u8Content,
    processMediaPlaylist,
    rewriteUrlToProxy,
    getPlaylistCacheControl: (content) => getPlaylistCacheControl(content, config.cacheTtl),
    getKvTtl: (content) => getKvTtl(content, config.cacheTtl),
    get authQuery() {
      return state.authQuery;
    },
  };
}
