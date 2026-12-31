'use strict';

/**
 * skyeditor-pdrive —— 指向云盘（Cloudreve v4）本机网关
 * ---------------------------------------------------------------------------
 * 渲染层（SKYEditor 页面）只拿得到一个不可推断的 sessionId，永远拿不到云盘的
 * access_token / refresh_token：令牌只保存在网关（Node 进程）内存里，由网关
 * 负责注入 Authorization、到期续期与失效清理。
 *
 * 之所以必须有这一层：
 *   1. https://cloud.ctspace.xyz/api/v4/* 的任何响应都不带 Access-Control-Allow-Origin
 *      （连 OPTIONS 都是 Go 默认的 404），浏览器从 http://localhost:8601 直连必然被拦；
 *   2. 令牌不下发到页面，页面里哪怕跑了第三方脚本也偷不到云盘凭证。
 *
 * 对上游（https://cloud.ctspace.xyz/api/v4）用到的接口：
 *   GET    /site/captcha              取图形验证码 {image, ticket}
 *   POST   /session/token             账号 + 密码 + 验证码 登录 → {user, token}
 *   POST   /session/token/2fa         二次验证 {otp, session_id} → {user, token}
 *   POST   /session/token/refresh     刷新令牌 {refresh_token} → {access_token, ...}
 *   DELETE /session/token             注销 {refresh_token}
 *   GET    /user/me                   当前用户资料
 *   其余 /api/v4/* 原样透传（由调用方的 sessionId 决定身份）
 *
 * 文件上传分片是唯一的二进制通道：
 *   POST   /api/file/upload/{sessionId}/{index}
 *   正文为 application/octet-stream 原始字节，必须带精确的 Content-Length
 *   （上游按 Content-Length 校验分片长度）。网关只对「POST + 该路径形态」
 *   放行二进制，其余写请求仍然只接受 JSON。
 *
 * 本文件不依赖任何第三方库，dev（webpack devServer 中间件）与桌面端主进程共用。
 */

const crypto = require('crypto');
const https = require('https');

const UPSTREAM_ORIGIN = 'https://cloud.ctspace.xyz';
const UPSTREAM_API_PREFIX = '/api/v4';

/** 允许透传的 HTTP 方法（与 Cloudreve v4 前端实际用到的集合一致） */
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

/** 网关自己定义的 JSON 接口路径（不透传给上游） */
const GATEWAY_MOUNT = '/pdrive';

const SESSION_HEADER = 'x-sky-session';

const DEFAULT_TIMEOUT_MS = 20000;
const DEFAULT_IDLE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_PENDING_TTL_MS = 5 * 60 * 1000;
const DEFAULT_BODY_LIMIT_BYTES = 2 * 1024 * 1024;
/** 上传分片上限：覆盖上游默认 25MB 分片并留出余量 */
const DEFAULT_UPLOAD_BODY_LIMIT_BYTES = 64 * 1024 * 1024;
/** 单个分片从编辑器经网关转发到上游的最长等待（整片缓冲后一次发出，不是空闲超时） */
const DEFAULT_UPLOAD_TIMEOUT_MS = 120000;
const MAX_UPSTREAM_BYTES = 40 * 1024 * 1024;
/** 唯一允许二进制正文的接口：POST /file/upload/{sessionId}/{index} */
const UPLOAD_CHUNK_PATH_RE = /^\/file\/upload\/[A-Za-z0-9_-]{1,128}\/\d{1,6}$/;
/** access_token 到期前多久主动续期 */
const ACCESS_REFRESH_SKEW_MS = 45 * 1000;

/** Cloudreve v4 错误码（取自前端 bundle 的 ro 枚举）里需要翻成中文提示的几个 */
const ERROR_MESSAGE_BY_CODE = {
    203: '需要输入二次验证码',
    40020: '账号或密码不正确',
    40026: '图形验证码不正确，请重试',
    40069: '密码不正确',
    40073: '该资源正被锁定，请稍后再试',
    403: '没有权限执行此操作',
    404: '资源不存在或已被删除',
    401: '登录已过期，请重新登录'
};

class PdriveError extends Error {
    /**
     * @param {string} message 面向用户的中文提示
     * @param {string} code 机器可读错误码
     * @param {number} status 对应到网关响应的 HTTP 状态码（0 表示网络不可达）
     * @param {object} [payload] 上游原始响应（仅用于诊断，不含令牌）
     */
    constructor(message, code, status, payload) {
        super(message);
        this.name = 'PdriveError';
        this.code = code || 'PDRIVE_ERROR';
        this.status = Number(status) || 500;
        this.payload = payload || null;
    }
}

/* ---------------- 小工具 ---------------- */

function parseJsonSafe(text) {
    if (typeof text !== 'string' || !text) return null;
    try {
        return JSON.parse(text);
    } catch (e) {
        return null;
    }
}

function newId(bytes) {
    return crypto.randomBytes(bytes || 32).toString('hex');
}

/** 解析 RFC3339 / ISO 时间；解析不了返回 0 */
function parseTimeMs(value) {
    if (!value) return 0;
    const ms = Date.parse(String(value));
    return Number.isFinite(ms) ? ms : 0;
}

/** 上游返回的 user 对象 → 给渲染层看的公开资料（绝对不含任何令牌） */
function mapProfile(user) {
    const source = (user && (user.user || user)) || {};
    const nickname = String(source.nickname || source.username || source.name || '').trim();
    const email = String(source.email || '').trim();
    return {
        id: source.id !== undefined && source.id !== null ? source.id : '',
        nickname: nickname || email || '指向云盘用户',
        username: nickname || email,
        email,
        avatar: typeof source.avatar === 'string' ? source.avatar : ''
    };
}

/* ---------------- 上游请求 ---------------- */

/**
 * 向 https://cloud.ctspace.xyz 发一个请求。
 * 固定 origin、不跟随重定向、强制校验证书（rejectUnauthorized 默认 true）。
 * @param {object} options
 * @param {string} options.method
 * @param {string} options.path 以 /api/v4 开头的上游路径
 * @param {string} [options.query] 原样拼到 URL 上的查询串（不含 ?）
 * @param {object} [options.headers]
 * @param {object} [options.body] JSON 请求体
 * @param {Buffer} [options.rawBody] 原始二进制请求体（上传分片用，优先于 body）
 * @param {string} [options.contentType] rawBody 的 Content-Type
 * @param {number} [options.timeoutMs]
 * @returns {Promise<{status:number, headers:object, text:string}>}
 */
function upstreamRequest(options) {
    const {method, path, query, headers, body, timeoutMs} = options;
    let url;
    try {
        url = new URL(path, UPSTREAM_ORIGIN);
    } catch (e) {
        return Promise.reject(new PdriveError('无效的接口地址', 'INVALID_PATH', 400));
    }
    if (url.origin !== UPSTREAM_ORIGIN || !url.pathname.startsWith(`${UPSTREAM_API_PREFIX}/`)) {
        return Promise.reject(new PdriveError('不允许访问该地址', 'FORBIDDEN_PATH', 403));
    }
    if (query) url.search = query;

    let payload = null;
    const finalHeaders = Object.assign({
        'Accept': 'application/json',
        'User-Agent': 'SKYEditor-PDrive-Gateway/1.0'
    }, headers || {});
    if (Buffer.isBuffer(options.rawBody)) {
        payload = options.rawBody;
        finalHeaders['Content-Type'] = options.contentType || 'application/octet-stream';
        finalHeaders['Content-Length'] = String(payload.length);
    } else if (body !== undefined) {
        payload = Buffer.from(JSON.stringify(body), 'utf8');
        finalHeaders['Content-Type'] = 'application/json';
        finalHeaders['Content-Length'] = String(payload.length);
    }

    return new Promise((resolve, reject) => {
        let settled = false;
        const finish = (fn, value) => {
            if (settled) return;
            settled = true;
            fn(value);
        };
        const req = https.request(url, {
            method,
            headers: finalHeaders,
            timeout: timeoutMs || DEFAULT_TIMEOUT_MS
        }, res => {
            const chunks = [];
            let size = 0;
            res.on('data', chunk => {
                size += chunk.length;
                if (size > MAX_UPSTREAM_BYTES) {
                    req.destroy();
                    finish(reject, new PdriveError('云盘响应过大', 'UPSTREAM_TOO_LARGE', 502));
                    return;
                }
                chunks.push(chunk);
            });
            res.on('end', () => {
                finish(resolve, {
                    status: res.statusCode || 0,
                    headers: res.headers || {},
                    text: Buffer.concat(chunks).toString('utf8')
                });
            });
            res.on('error', () => {
                finish(reject, new PdriveError('无法连接指向云盘，请检查网络', 'UPSTREAM_UNREACHABLE', 0));
            });
        });
        req.on('timeout', () => {
            req.destroy();
            finish(reject, new PdriveError('指向云盘响应超时，请稍后重试', 'UPSTREAM_TIMEOUT', 0));
        });
        req.on('error', () => {
            finish(reject, new PdriveError('无法连接指向云盘，请检查网络', 'UPSTREAM_UNREACHABLE', 0));
        });
        if (payload) req.write(payload);
        req.end();
    });
}

/**
 * 校验并规范化从渲染层传进来的 /api/v4 子路径。
 * 防止路径穿越、编码绕过、SSRF；管理接口与会话接口不允许经通用代理访问。
 * @param {string} raw
 * @returns {string} 以 / 开头的安全路径
 */
function normalizeApiPath(raw) {
    if (typeof raw !== 'string' || !raw) {
        throw new PdriveError('无效的接口路径', 'INVALID_PATH', 400);
    }
    if (raw.length > 512) throw new PdriveError('接口路径过长', 'INVALID_PATH', 400);
    // 控制字符、空白、反斜杠一律拒绝
    if (/[\u0000-\u0020\u007f\\]/.test(raw)) {
        throw new PdriveError('接口路径包含非法字符', 'INVALID_PATH', 400);
    }
    if (raw.charAt(0) !== '/' || raw.startsWith('//')) {
        throw new PdriveError('接口路径必须以单个 / 开头', 'INVALID_PATH', 400);
    }
    // 编码过的斜杠 / 反斜杠 / 点 可能绕过下面的分段检查，一律拒绝
    if (/%(?:2f|5c|2e)/i.test(raw)) {
        throw new PdriveError('接口路径包含不允许的编码', 'INVALID_PATH', 400);
    }
    if (raw.indexOf('..') !== -1) {
        throw new PdriveError('接口路径不允许包含 ..', 'INVALID_PATH', 400);
    }
    if (raw.indexOf('//') !== -1) {
        throw new PdriveError('接口路径不合法', 'INVALID_PATH', 400);
    }
    const segments = raw.split('/').filter(Boolean);
    if (!segments.length) throw new PdriveError('无效的接口路径', 'INVALID_PATH', 400);
    const first = segments[0].toLowerCase();
    if (first === 'admin') {
        throw new PdriveError('网关不允许访问管理接口', 'FORBIDDEN_PATH', 403);
    }
    if (first === 'session') {
        throw new PdriveError('会话接口请走网关专用入口', 'FORBIDDEN_PATH', 403);
    }
    return `/${segments.join('/')}`;
}

/* ---------------- 网关 ---------------- */

class PdriveGateway {
    constructor(options = {}) {
        /** @type {Map<string, object>} sessionId → 会话（含令牌，绝不下发到渲染层） */
        this._sessions = new Map();
        /** @type {Map<string, object>} pendingId → 等待二次验证的上游 session_id */
        this._pending = new Map();
        this._now = typeof options.now === 'function' ? options.now : () => Date.now();
        this._timeoutMs = Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS;
        this._idleTtlMs = Number(options.idleTtlMs) || DEFAULT_IDLE_TTL_MS;
        this._pendingTtlMs = Number(options.pendingTtlMs) || DEFAULT_PENDING_TTL_MS;
        this._uploadTimeoutMs = Number(options.uploadTimeoutMs) || DEFAULT_UPLOAD_TIMEOUT_MS;
        this._pruneTimer = setInterval(() => this._prune(), 10 * 60 * 1000);
        if (typeof this._pruneTimer.unref === 'function') this._pruneTimer.unref();
    }

    /** 停止清理定时器（测试用） */
    dispose() {
        clearInterval(this._pruneTimer);
        this._sessions.clear();
        this._pending.clear();
    }

    _prune() {
        const now = this._now();
        for (const [id, session] of this._sessions) {
            const refreshExpires = parseTimeMs(session.refreshExpires);
            const idle = now - session.lastUsedAt > this._idleTtlMs;
            if ((refreshExpires && refreshExpires <= now) || idle) this._sessions.delete(id);
        }
        for (const [id, pending] of this._pending) {
            if (now - pending.createdAt > this._pendingTtlMs) this._pending.delete(id);
        }
    }

    /* ---------- 登录相关 ---------- */

    /** 取一张图形验证码（无状态 ticket，不依赖 Cookie） */
    async getCaptcha() {
        const res = await upstreamRequest({
            method: 'GET',
            path: `${UPSTREAM_API_PREFIX}/site/captcha`,
            timeoutMs: this._timeoutMs
        });
        const payload = parseJsonSafe(res.text);
        if (!payload || payload.code !== 0 || !payload.data) {
            throw new PdriveError('图形验证码加载失败，请稍后重试', 'CAPTCHA_FAILED', 502, payload);
        }
        return {
            image: payload.data.image || '',
            ticket: payload.data.ticket || ''
        };
    }

    /**
     * 账号密码 + 图形验证码登录。
     * @param {{email?:string, password?:string, captcha?:string, ticket?:string}} input
     * @returns {Promise<{sessionId?:string, profile?:object, need2fa?:boolean, pendingId?:string}>}
     */
    async login(input) {
        const data = input && typeof input === 'object' ? input : {};
        const email = typeof data.email === 'string' ? data.email.trim() : '';
        const password = typeof data.password === 'string' ? data.password : '';
        if (!email || !password) {
            throw new PdriveError('请输入账号和密码', 'INVALID_INPUT', 400);
        }
        const body = {email, password};
        if (typeof data.captcha === 'string' && data.captcha) body.captcha = data.captcha.trim();
        if (typeof data.ticket === 'string' && data.ticket) body.ticket = data.ticket;

        const res = await upstreamRequest({
            method: 'POST',
            path: `${UPSTREAM_API_PREFIX}/session/token`,
            body,
            timeoutMs: this._timeoutMs
        });
        const payload = parseJsonSafe(res.text);
        if (!payload) {
            throw new PdriveError('云盘返回了无法识别的响应', 'BAD_UPSTREAM_RESPONSE', 502);
        }
        if (payload.code === 203) {
            // 需要二次验证：上游把本次登录的 session_id 放在 data 里
            const upstreamSessionId = this._upstreamSessionIdOf(payload.data);
            if (!upstreamSessionId) {
                throw new PdriveError('该账号启用了二次验证，但云盘没有返回验证会话', '2FA_UNSUPPORTED', 502);
            }
            const pendingId = newId(16);
            this._pending.set(pendingId, {upstreamSessionId, createdAt: this._now()});
            return {need2fa: true, pendingId};
        }
        if (payload.code !== 0) {
            throw this._loginError(payload);
        }
        return this._completeLogin(payload.data);
    }

    /**
     * 提交二次验证码，完成登录。
     * @param {{pendingId?:string, otp?:string}} input
     */
    async login2fa(input) {
        const data = input && typeof input === 'object' ? input : {};
        const pendingId = typeof data.pendingId === 'string' ? data.pendingId : '';
        const otp = typeof data.otp === 'string' ? data.otp.trim() : '';
        const pending = this._pending.get(pendingId);
        if (!pending || this._now() - pending.createdAt > this._pendingTtlMs) {
            this._pending.delete(pendingId);
            throw new PdriveError('二次验证已超时，请重新登录', '2FA_EXPIRED', 400);
        }
        if (!otp) throw new PdriveError('请输入二次验证码', 'INVALID_INPUT', 400);

        const res = await upstreamRequest({
            method: 'POST',
            path: `${UPSTREAM_API_PREFIX}/session/token/2fa`,
            body: {otp, session_id: pending.upstreamSessionId},
            timeoutMs: this._timeoutMs
        });
        const payload = parseJsonSafe(res.text);
        if (!payload) throw new PdriveError('云盘返回了无法识别的响应', 'BAD_UPSTREAM_RESPONSE', 502);
        if (payload.code !== 0) throw this._loginError(payload);
        this._pending.delete(pendingId);
        return this._completeLogin(payload.data);
    }

    _upstreamSessionIdOf(data) {
        if (!data || typeof data !== 'object') return '';
        return String(data.session_id || data.sessionId || data.id || '');
    }

    _loginError(payload) {
        const code = Number(payload && payload.code) || 0;
        const message = ERROR_MESSAGE_BY_CODE[code] ||
            (payload && typeof payload.msg === 'string' && payload.msg) ||
            '登录失败，请稍后重试';
        // 登录类错误统一按 400 返回（不暴露 401，避免被当成“会话过期”）
        return new PdriveError(message, `LOGIN_${code || 'FAILED'}`, 400, {code, msg: payload && payload.msg});
    }

    _completeLogin(data) {
        const token = (data && data.token) || {};
        const accessToken = token.access_token;
        const refreshToken = token.refresh_token;
        if (!accessToken || !refreshToken) {
            throw new PdriveError('云盘登录响应缺少令牌', 'BAD_LOGIN_RESPONSE', 502);
        }
        const sessionId = newId(32);
        const session = {
            id: sessionId,
            accessToken: String(accessToken),
            refreshToken: String(refreshToken),
            accessExpires: typeof token.access_expires === 'string' ? token.access_expires : '',
            refreshExpires: typeof token.refresh_expires === 'string' ? token.refresh_expires : '',
            profile: mapProfile(data && data.user),
            createdAt: this._now(),
            lastUsedAt: this._now(),
            refreshing: null
        };
        this._sessions.set(sessionId, session);
        return {sessionId, profile: session.profile};
    }

    /* ---------- 会话 ---------- */

    _requireSession(sessionId) {
        const id = typeof sessionId === 'string' ? sessionId : '';
        const session = id ? this._sessions.get(id) : null;
        if (!session) {
            throw new PdriveError('登录已过期，请重新登录', 'SESSION_EXPIRED', 401);
        }
        const refreshExpires = parseTimeMs(session.refreshExpires);
        if (refreshExpires && refreshExpires <= this._now()) {
            this._sessions.delete(session.id);
            throw new PdriveError('登录已过期，请重新登录', 'SESSION_EXPIRED', 401);
        }
        session.lastUsedAt = this._now();
        return session;
    }

    hasSession(sessionId) {
        return typeof sessionId === 'string' && this._sessions.has(sessionId);
    }

    /**
     * 用当前令牌向上游查一次资料（顺带验证会话仍然有效）。
     * @param {string} sessionId
     * @returns {Promise<object>} 公开资料
     */
    async fetchProfile(sessionId) {
        const session = this._requireSession(sessionId);
        const payload = await this.call(sessionId, 'GET', '/user/me');
        if (payload && payload.code === 0 && payload.data) {
            session.profile = mapProfile(payload.data);
        }
        return session.profile;
    }

    /** 注销：先让上游作废 refresh_token，再删本地会话（上游失败也照样删） */
    async logout(sessionId) {
        const id = typeof sessionId === 'string' ? sessionId : '';
        const session = id ? this._sessions.get(id) : null;
        this._sessions.delete(id);
        if (!session || !session.refreshToken) return {ok: true};
        try {
            await upstreamRequest({
                method: 'DELETE',
                path: `${UPSTREAM_API_PREFIX}/session/token`,
                body: {refresh_token: session.refreshToken},
                timeoutMs: this._timeoutMs
            });
        } catch (e) {
            // 上游不可达不影响本地注销
        }
        return {ok: true};
    }

    /* ---------- 令牌续期 ---------- */

    _isAccessExpiringSoon(session) {
        const expires = parseTimeMs(session.accessExpires);
        if (!expires) return false;
        return this._now() + ACCESS_REFRESH_SKEW_MS >= expires;
    }

    /**
     * 用 refresh_token 换新令牌；并发调用共用同一个 Promise（refresh_token 会轮换）。
     * 失败时清掉本地会话并抛 401。
     */
    _refresh(session) {
        if (session.refreshing) return session.refreshing;
        session.refreshing = (async () => {
            let res;
            try {
                res = await upstreamRequest({
                    method: 'POST',
                    path: `${UPSTREAM_API_PREFIX}/session/token/refresh`,
                    body: {refresh_token: session.refreshToken},
                    timeoutMs: this._timeoutMs
                });
            } catch (e) {
                // 网络错误：会话保留，把错误原样抛给调用方
                throw e;
            }
            const payload = parseJsonSafe(res.text);
            const data = payload && payload.code === 0 ? payload.data : null;
            if (!data || !data.access_token) {
                this._sessions.delete(session.id);
                throw new PdriveError('登录已过期，请重新登录', 'SESSION_EXPIRED', 401);
            }
            session.accessToken = String(data.access_token);
            // 服务端会轮换 refresh_token：新的没给就沿用旧的
            session.refreshToken = data.refresh_token ? String(data.refresh_token) : session.refreshToken;
            if (typeof data.access_expires === 'string') session.accessExpires = data.access_expires;
            if (typeof data.refresh_expires === 'string') session.refreshExpires = data.refresh_expires;
            return true;
        })().finally(() => {
            session.refreshing = null;
        });
        return session.refreshing;
    }

    /* ---------- 通用转发 ---------- */

    /**
     * 以指定会话调用上游 /api/v4 接口。
     * @param {string} sessionId
     * @param {string} method GET / POST / PUT / PATCH / DELETE
     * @param {string} rawPath 形如 /file、/file/search 的子路径（不含 /api/v4）
     * @param {object} [options]
     * @param {string} [options.query] 查询串（不含 ?）
     * @param {object} [options.body] JSON 请求体
     * @param {Buffer} [options.rawBody] 原始二进制请求体（仅上传分片）
     * @param {string} [options.contentType] rawBody 的 Content-Type
     * @param {number} [options.timeoutMs] 本次请求的超时覆盖
     * @returns {Promise<object>} 上游原始 JSON 包络 {code, msg, data, correlation_id}
     */
    async call(sessionId, method, rawPath, options = {}) {
        const verb = String(method || 'GET').toUpperCase();
        if (!ALLOWED_METHODS.has(verb)) {
            throw new PdriveError('不支持的请求方法', 'INVALID_METHOD', 405);
        }
        const path = normalizeApiPath(rawPath);
        const session = this._requireSession(sessionId);
        const query = typeof options.query === 'string' ? options.query : '';
        const body = options.body;
        const extra = {
            rawBody: Buffer.isBuffer(options.rawBody) ? options.rawBody : null,
            contentType: typeof options.contentType === 'string' ? options.contentType : '',
            // 二进制分片走更长的超时；其余接口沿用默认值
            timeoutMs: Number(options.timeoutMs) ||
                (Buffer.isBuffer(options.rawBody) ? this._uploadTimeoutMs : 0)
        };

        if (this._isAccessExpiringSoon(session)) {
            try {
                await this._refresh(session);
            } catch (e) {
                // 续期失败交给下面的请求自己去触发 401 流程
                if (e instanceof PdriveError && e.status === 401) throw e;
            }
        }

        let res = await this._send(session, verb, path, query, body, extra);
        let payload = this._toPayload(res);
        if (this._isUnauthorized(res, payload)) {
            // 令牌被提前作废/时钟偏差：续期一次再重试
            await this._refresh(session);
            res = await this._send(session, verb, path, query, body, extra);
            payload = this._toPayload(res);
            if (this._isUnauthorized(res, payload)) {
                this._sessions.delete(session.id);
                throw new PdriveError('登录已过期，请重新登录', 'SESSION_EXPIRED', 401);
            }
        }
        return payload;
    }

    _send(session, verb, path, query, body, extra) {
        const headers = {Authorization: `Bearer ${session.accessToken}`};
        const options = {
            method: verb,
            path: `${UPSTREAM_API_PREFIX}${path}`,
            query,
            headers,
            timeoutMs: (extra && extra.timeoutMs) || this._timeoutMs
        };
        if (extra && Buffer.isBuffer(extra.rawBody)) {
            options.rawBody = extra.rawBody;
            options.contentType = extra.contentType || 'application/octet-stream';
        } else if (body !== undefined && body !== null && verb !== 'GET') {
            options.body = body;
        }
        return upstreamRequest(options);
    }

    _toPayload(res) {
        const payload = parseJsonSafe(res.text);
        if (payload && typeof payload === 'object') return payload;
        // 上游返回了非 JSON（网关错误页 / HTML）：包装成统一包络
        return {
            code: res.status >= 400 ? res.status : 502,
            msg: res.status >= 400 ? `云端返回 HTTP ${res.status}` : '云端返回了无法识别的响应',
            data: null
        };
    }

    _isUnauthorized(res, payload) {
        return res.status === 401 || (payload && Number(payload.code) === 401);
    }
}

/* ---------------- HTTP 层（devServer 中间件 / 桌面端共用） ---------------- */

function hostnameOf(hostHeader) {
    if (typeof hostHeader !== 'string') return '';
    const value = hostHeader.trim().toLowerCase();
    if (!value) return '';
    if (value.startsWith('[')) {
        const end = value.indexOf(']');
        return end === -1 ? '' : value.slice(0, end + 1);
    }
    const colon = value.lastIndexOf(':');
    return colon === -1 ? value : value.slice(0, colon);
}

/** 只允许本机回环 Host：防 DNS rebinding 把外部域名指到 127.0.0.1 来盗用网关 */
function isLoopbackHost(hostHeader) {
    const name = hostnameOf(hostHeader);
    return name === 'localhost' || name === '127.0.0.1' || name === '[::1]';
}

function jsonResult(status, json) {
    return {status, json};
}

function errorResult(error) {
    if (error instanceof PdriveError) {
        return jsonResult(error.status || 500, {
            ok: false,
            error: {code: error.code || 'PDRIVE_ERROR', message: error.message}
        });
    }
    return jsonResult(500, {ok: false, error: {code: 'INTERNAL_ERROR', message: '网关内部错误'}});
}

/**
 * 把一次网关调用翻译成 {status, json}。与传输层无关：
 *   - dev：webpack devServer 中间件把 Node 的 req 转成这里的入参；
 *   - 桌面端：主进程可用同一函数响应自定义协议请求。
 *
 * @param {PdriveGateway} gateway
 * @param {object} request
 * @param {string} request.method
 * @param {string} request.path 相对挂载点的路径，如 /login、/api/file
 * @param {string} [request.query] 查询串（不含 ?）
 * @param {object} request.headers 小写键名的请求头
 * @param {string} [request.rawBody] 原始请求体（JSON 文本）
 * @param {Buffer} [request.rawBuffer] 原始请求体（仅上传分片的二进制字节）
 * @param {object} [options]
 * @param {string} [options.allowOrigin] 额外的可信 Origin（如桌面端自定义协议）
 */
async function handleRequest(gateway, request, options = {}) {
    const method = String(request.method || 'GET').toUpperCase();
    const headers = request.headers || {};
    const path = String(request.path || '/');

    // 1) 只接受本机页面：Host 必须是回环地址（防 DNS rebinding）
    if (!isLoopbackHost(headers.host)) {
        return jsonResult(403, {ok: false, error: {code: 'FORBIDDEN_HOST', message: '仅允许本机页面访问'}});
    }
    // 2) 带 Origin 的请求必须严格同源（防跨站请求）
    if (headers.origin !== undefined) {
        const host = String(headers.host || '').toLowerCase();
        const origin = String(headers.origin || '').toLowerCase();
        const allowed = [`http://${host}`, `https://${host}`];
        if (options.allowOrigin) allowed.push(String(options.allowOrigin).toLowerCase());
        if (allowed.indexOf(origin) === -1) {
            return jsonResult(403, {ok: false, error: {code: 'FORBIDDEN_ORIGIN', message: '跨站请求被拒绝'}});
        }
    }

    const rawBody = typeof request.rawBody === 'string' ? request.rawBody : '';
    const rawBuffer = Buffer.isBuffer(request.rawBuffer) ? request.rawBuffer : null;
    const contentType = String(headers['content-type'] || '').toLowerCase();

    let parsedBody = null;
    if (rawBody) {
        if (contentType.indexOf('application/json') !== 0) {
            return jsonResult(415, {ok: false, error: {code: 'UNSUPPORTED_MEDIA_TYPE', message: '仅接受 application/json'}});
        }
        parsedBody = parseJsonSafe(rawBody);
        if (parsedBody === null || typeof parsedBody !== 'object') {
            return jsonResult(400, {ok: false, error: {code: 'INVALID_JSON', message: '请求体不是合法的 JSON'}});
        }
    }

    const sessionId = typeof headers[SESSION_HEADER] === 'string' ? headers[SESSION_HEADER] : '';
    const query = typeof request.query === 'string' ? request.query : '';

    try {
        if (path === '/captcha') {
            if (method !== 'GET') return jsonResult(405, {ok: false, error: {code: 'INVALID_METHOD', message: '请使用 GET'}});
            const captcha = await gateway.getCaptcha();
            return jsonResult(200, Object.assign({ok: true}, captcha));
        }
        if (path === '/login') {
            if (method !== 'POST') return jsonResult(405, {ok: false, error: {code: 'INVALID_METHOD', message: '请使用 POST'}});
            const result = await gateway.login(parsedBody || {});
            return jsonResult(200, Object.assign({ok: true}, result));
        }
        if (path === '/login/2fa') {
            if (method !== 'POST') return jsonResult(405, {ok: false, error: {code: 'INVALID_METHOD', message: '请使用 POST'}});
            const result = await gateway.login2fa(parsedBody || {});
            return jsonResult(200, Object.assign({ok: true}, result));
        }
        if (path === '/session' || path === '/refresh') {
            if (method !== 'GET' && method !== 'POST') {
                return jsonResult(405, {ok: false, error: {code: 'INVALID_METHOD', message: '请使用 GET 或 POST'}});
            }
            const profile = await gateway.fetchProfile(sessionId);
            return jsonResult(200, {ok: true, profile});
        }
        if (path === '/logout') {
            if (method !== 'POST') return jsonResult(405, {ok: false, error: {code: 'INVALID_METHOD', message: '请使用 POST'}});
            await gateway.logout(sessionId);
            return jsonResult(200, {ok: true});
        }
        if (path === '/api' || path.indexOf('/api/') === 0) {
            if (!ALLOWED_METHODS.has(method)) {
                return jsonResult(405, {ok: false, error: {code: 'INVALID_METHOD', message: '不支持的请求方法'}});
            }
            const apiPath = path.slice('/api'.length) || '/';
            // 唯一放行的二进制通道：上传分片（POST /file/upload/{sessionId}/{index}）
            if (method === 'POST' && UPLOAD_CHUNK_PATH_RE.test(apiPath)) {
                if (contentType.indexOf('application/octet-stream') !== 0) {
                    return jsonResult(415, {
                        ok: false,
                        error: {code: 'UNSUPPORTED_MEDIA_TYPE', message: '上传分片仅接受 application/octet-stream'}
                    });
                }
                if (rawBuffer === null) {
                    return jsonResult(400, {
                        ok: false,
                        error: {code: 'BAD_REQUEST', message: '上传分片缺少二进制请求体'}
                    });
                }
                const chunkPayload = await gateway.call(sessionId, 'POST', apiPath, {
                    query,
                    rawBody: rawBuffer,
                    contentType: 'application/octet-stream'
                });
                return jsonResult(200, chunkPayload);
            }
            const payload = await gateway.call(sessionId, method, apiPath, {query, body: parsedBody || undefined});
            return jsonResult(200, payload);
        }
        return jsonResult(404, {ok: false, error: {code: 'NOT_FOUND', message: '网关没有这个接口'}});
    } catch (error) {
        return errorResult(error);
    }
}

/** 从 Node 的 IncomingMessage 里读原始请求体为 Buffer（带上限） */
function readRawBuffer(req, limitBytes) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        let done = false;
        req.on('data', chunk => {
            if (done) return;
            size += chunk.length;
            if (size > limitBytes) {
                done = true;
                reject(new PdriveError('请求体过大', 'BODY_TOO_LARGE', 413));
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (!done) resolve(Buffer.concat(chunks));
        });
        req.on('error', () => {
            if (!done) reject(new PdriveError('读取请求失败', 'BAD_REQUEST', 400));
        });
    });
}

/** 当前是否真是「上传分片」通道：POST /api/file/upload/{sessionId}/{index} */
function isUploadChunkRequest(method, path) {
    if (method !== 'POST') return false;
    if (path.indexOf('/api/') !== 0) return false;
    return UPLOAD_CHUNK_PATH_RE.test(path.slice('/api'.length));
}

/**
 * 生成 connect/express 风格的中间件，挂在 `app.use('/pdrive', middleware)` 上使用。
 * @param {object} [options]
 * @param {PdriveGateway} [options.gateway] 不传则新建一个（每个 devServer 进程一份）
 * @param {string} [options.mount='/pdrive']
 * @param {number} [options.bodyLimitBytes]
 * @param {number} [options.uploadBodyLimitBytes] 单个上传分片的请求体上限
 */
function createPdriveDevMiddleware(options = {}) {
    const gateway = options.gateway || new PdriveGateway();
    const mount = options.mount || GATEWAY_MOUNT;
    const bodyLimit = Number(options.bodyLimitBytes) || DEFAULT_BODY_LIMIT_BYTES;
    const uploadBodyLimit = Number(options.uploadBodyLimitBytes) || DEFAULT_UPLOAD_BODY_LIMIT_BYTES;

    return function pdriveDevMiddleware(req, res) {
        const originalUrl = req.originalUrl || req.url || '/';
        let rest = originalUrl;
        if (rest === mount || rest.startsWith(`${mount}/`)) {
            rest = rest.slice(mount.length) || '/';
        }
        const qIndex = rest.indexOf('?');
        const path = qIndex === -1 ? rest : rest.slice(0, qIndex);
        const query = qIndex === -1 ? '' : rest.slice(qIndex + 1);

        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('X-Content-Type-Options', 'nosniff');

        const method = String(req.method || 'GET').toUpperCase();
        const needBody = method !== 'GET' && method !== 'HEAD';
        const uploadChunk = isUploadChunkRequest(method, path);
        const limitBytes = uploadChunk ? uploadBodyLimit : bodyLimit;

        const bodyPromise = needBody ? readRawBuffer(req, limitBytes) : Promise.resolve(Buffer.alloc(0));
        bodyPromise
            .then(rawBuffer => handleRequest(gateway, {
                method,
                path,
                query,
                headers: req.headers || {},
                rawBody: uploadChunk ? '' : rawBuffer.toString('utf8'),
                rawBuffer: uploadChunk ? rawBuffer : null
            }))
            .then(result => {
                if (res.writableEnded) return;
                res.statusCode = result.status;
                res.setHeader('Content-Type', 'application/json; charset=utf-8');
                res.end(JSON.stringify(result.json));
            })
            .catch(error => {
                if (res.writableEnded) return;
                const result = errorResult(error);
                res.statusCode = result.status;
                res.setHeader('Content-Type', 'application/json; charset=utf-8');
                res.end(JSON.stringify(result.json));
            });
    };
}

module.exports = {
    UPSTREAM_ORIGIN,
    UPSTREAM_API_PREFIX,
    SESSION_HEADER,
    PdriveError,
    PdriveGateway,
    createPdriveDevMiddleware,
    createPdriveGateway: options => new PdriveGateway(options),
    handleRequest,
    normalizeApiPath,
    isLoopbackHost,
    mapProfile
};
