import path from 'path';
import express from 'express';
import axios from 'axios';
import cors from 'cors';
import { fileURLToPath } from 'url';
import fs from 'fs';
import crypto from 'crypto';
import dotenv from 'dotenv';

import { validateAuthQuery } from './shared/proxy-core.mjs';
import { createRateLimiter, getClientIp } from './shared/rate-limit.mjs';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const config = {
  port: process.env.PORT || 8080,
  password: process.env.PASSWORD || '',
  // 独立代理凭据：配置后代理只接受 HMAC 签名，不再接受密码哈希
  proxyToken: process.env.PROXY_TOKEN || '',
  proxyTokenTtl: parseInt(process.env.PROXY_TOKEN_TTL || '21600'),
  corsOrigin: process.env.CORS_ORIGIN || '*',
  timeout: parseInt(process.env.REQUEST_TIMEOUT || '5000'),
  maxRetries: parseInt(process.env.MAX_RETRIES || '2'),
  cacheMaxAge: process.env.CACHE_MAX_AGE || '1d',
  userAgent: process.env.USER_AGENT || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
  debug: process.env.DEBUG === 'true'
};

const log = (...args) => {
  if (config.debug) {
    console.log('[DEBUG]', ...args);
  }
};

// 代理限流：同一来源每分钟最多 PROXY_RATE_LIMIT 次（默认 600）
const proxyRateLimiter = createRateLimiter({
  limit: parseInt(process.env.PROXY_RATE_LIMIT || '600', 10),
  windowMs: parseInt(process.env.PROXY_RATE_WINDOW_MS || '60000', 10)
});

const app = express();

app.use(cors({
  origin: config.corsOrigin,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  next();
});

function sha256Hash(input) {
  return new Promise((resolve) => {
    const hash = crypto.createHash('sha256');
    hash.update(input);
    resolve(hash.digest('hex'));
  });
}

async function renderPage(filePath, password) {
  let content = fs.readFileSync(filePath, 'utf8');
  if (password !== '') {
    const sha256 = await sha256Hash(password);
    content = content.replace('{{PASSWORD}}', sha256);
  } else {
    content = content.replace('{{PASSWORD}}', '');
  }
  // 注入独立代理凭据（为空时前端回退旧版密码哈希鉴权）
  content = content.replace('"{{PROXY_TOKEN}}"', JSON.stringify(config.proxyToken || ''));
  return content;
}

app.get(['/', '/index.html', '/player.html'], async (req, res) => {
  try {
    let filePath;
    switch (req.path) {
      case '/player.html':
        filePath = path.join(__dirname, 'player.html');
        break;
      default: // '/' 和 '/index.html'
        filePath = path.join(__dirname, 'index.html');
        break;
    }
    
    const content = await renderPage(filePath, config.password);
    res.send(content);
  } catch (error) {
    console.error('页面渲染错误:', error);
    res.status(500).send('读取静态页面失败');
  }
});

app.get('/s=:keyword', async (req, res) => {
  try {
    const filePath = path.join(__dirname, 'index.html');
    const content = await renderPage(filePath, config.password);
    res.send(content);
  } catch (error) {
    console.error('搜索页面渲染错误:', error);
    res.status(500).send('读取静态页面失败');
  }
});

function isValidUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    const allowedProtocols = ['http:', 'https:'];
    
    // 从环境变量获取阻止的主机名列表
    const blockedHostnames = (process.env.BLOCKED_HOSTS || 'localhost,127.0.0.1,0.0.0.0,::1').split(',');
    
    // 从环境变量获取阻止的 IP 前缀
    const blockedPrefixes = (process.env.BLOCKED_IP_PREFIXES || '192.168.,10.,172.').split(',');
    
    if (!allowedProtocols.includes(parsed.protocol)) return false;
    if (blockedHostnames.includes(parsed.hostname)) return false;
    
    for (const prefix of blockedPrefixes) {
      if (parsed.hostname.startsWith(prefix)) return false;
    }
    
    return true;
  } catch {
    return false;
  }
}

// 验证代理请求的鉴权（与三套平台入口共用 shared/proxy-core.mjs 的规则）
// - 配置了 PROXY_TOKEN：要求 token=HMAC(PROXY_TOKEN, `v1:${t}`)，且 t 在有效期内
// - 未配置：回退旧版 auth=sha256(PASSWORD)，保持向后兼容
function validateProxyAuth(req) {
  // req.query 是普通对象，包装成 URLSearchParams 兼容接口
  const params = {
    get(name) {
      const value = req.query[name];
      if (Array.isArray(value)) return value.length > 0 ? String(value[0]) : null;
      return value === undefined || value === null ? null : String(value);
    },
  };

  return validateAuthQuery(params, {
    proxyToken: config.proxyToken,
    proxyTokenTtl: config.proxyTokenTtl,
    password: config.password,
  });
}

app.get('/proxy/:encodedUrl', async (req, res) => {
  try {
    // 限流放在鉴权之前，先挡住明显的滥用流量
    const headerIp = getClientIp(req.headers);
    const clientIp = headerIp !== 'unknown' ? headerIp : req.ip;
    const rateLimit = proxyRateLimiter.check(clientIp);
    if (!rateLimit.allowed) {
      res.setHeader('Retry-After', String(rateLimit.retryAfter));
      return res.status(429).json({
        success: false,
        error: '请求过于频繁，请稍后再试'
      });
    }

    // 验证鉴权
    if (!(await validateProxyAuth(req))) {
      return res.status(401).json({
        success: false,
        error: '代理访问未授权：请检查密码配置或鉴权参数'
      });
    }

    // Express 已对路由参数解码一次，这里不再二次解码，
    // 否则目标 URL 里自带的 %3A / %2F 等转义会被破坏
    const targetUrl = req.params.encodedUrl;

    // 安全验证
    if (!isValidUrl(targetUrl)) {
      return res.status(400).send('无效的 URL');
    }

    log(`代理请求: ${targetUrl}`);

    // 添加请求超时和重试逻辑
    const maxRetries = config.maxRetries;
    let retries = 0;
    
    const makeRequest = async () => {
      try {
        // 透传 Range / Accept，支持播放器拖拽与分段请求
        const upstreamHeaders = { 'User-Agent': config.userAgent };
        if (req.headers.range) upstreamHeaders.Range = req.headers.range;
        if (req.headers.accept) upstreamHeaders.Accept = req.headers.accept;

        return await axios({
          method: 'get',
          url: targetUrl,
          responseType: 'stream',
          timeout: config.timeout,
          headers: upstreamHeaders
        });
      } catch (error) {
        const status = error.response?.status;
        // 仅对网络错误与 5xx 重试，4xx 属于确定性失败
        const retryable = !status || status >= 500;
        if (retryable && retries < maxRetries) {
          retries++;
          log(`重试请求 (${retries}/${maxRetries}): ${targetUrl}`);
          return makeRequest();
        }
        throw error;
      }
    };

    const response = await makeRequest();

    // 转发响应头（过滤敏感头）
    const headers = { ...response.headers };
    const sensitiveHeaders = (
      process.env.FILTERED_HEADERS || 
      'content-security-policy,cookie,set-cookie,x-frame-options,access-control-allow-origin'
    ).split(',');
    
    sensitiveHeaders.forEach(header => delete headers[header]);
    // axios 默认会解压 gzip/br，content-length 仍是压缩前的长度，必须去掉改用 chunked
    delete headers['content-length'];
    res.set(headers);
    // 保留上游状态码（例如 206 Partial Content）
    res.status(response.status);

    // 管道传输响应流
    response.data.pipe(res);
  } catch (error) {
    console.error('代理请求错误:', error.message);
    if (error.response) {
      res.status(error.response.status || 500);
      error.response.data.pipe(res);
    } else {
      res.status(500).send(`请求失败: ${error.message}`);
    }
  }
});

app.use(express.static(path.join(__dirname), {
  maxAge: config.cacheMaxAge
}));

app.use((err, req, res, next) => {
  console.error('服务器错误:', err);
  res.status(500).send('服务器内部错误');
});

app.use((req, res) => {
  res.status(404).send('页面未找到');
});

// 启动服务器
app.listen(config.port, () => {
  console.log(`服务器运行在 http://localhost:${config.port}`);
  if (config.password !== '') {
    console.log('用户登录密码已设置');
  } else {
    console.log('警告: 未设置 PASSWORD 环境变量，用户将被要求设置密码');
  }
  if (config.debug) {
    console.log('调试模式已启用');
    console.log('配置:', { ...config, password: config.password ? '******' : '' });
  }
});
