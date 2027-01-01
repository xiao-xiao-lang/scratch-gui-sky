/**
 * skyeditor-account 临时占位实现
 * ---------------------------------------------------------------------------
 * 真实模块是与本仓库平级的私有仓库（`../skyeditor-account`），目前没有公开源码，
 * Cloudflare 构建时只能克隆本仓库，无法获取它。这里提供与现有调用方形状兼容的
 * 最小空实现：所有账号一律视为未登录，登录 / 云盘 / 绑定等操作返回空结果，
 * 保证界面渲染与生产构建可以正常完成。
 *
 * 后续公开源码后：把 webpack.config.js 中的 `skyeditor-account$` alias 指回真实包，
 * 并把各文件里的 'skyeditor-account' import 恢复即可，本文件可删除。
 */

export const CREATOR_BASE_URL = 'https://forum.ctspace.xyz/api';
export const CTSPACE_CLOUD_SERVER = 'wss://clouddata.turbowarp.org';
export const PDRIVE_PROVIDER_ID = 'pdrive';
export const POINTERE_PROVIDER_ID = 'pointere';

export const apiClient = {
    baseUrl: '/api',
    getToken: () => null,
    request: async () => null,
    get: async () => null,
    post: async () => null,
    getMe: async () => null,
    getCaptcha: async () => null,
    login: async () => null,
    register: async () => null,
    getUserByUsername: async () => null
};

export const sessionManager = {
    isLoggedIn: () => false,
    restore: async () => null,
    refresh: async () => null,
    setSession: () => {},
    getToken: () => null
};

export const bindSessionApi = () => {};

export const setApiBaseUrl = baseUrl => {
    if (typeof baseUrl === 'string') {
        apiClient.baseUrl = baseUrl;
    }
};

export class CloudProjectApi {
    constructor (client) {
        this.client = client;
    }
}

export const accounts = {
    subscribe: () => () => {},
    registerLoginHandler: () => () => {},
    isLoggedIn: () => false,
    getAccount: () => null,
    getProfile: () => null,
    getCredential: () => null,
    getToken: () => null,
    getProvider: id => ({id, name: id, label: id}),
    listBindableProviders: () => [],
    openLogin: async () => null,
    requireLogin: async () => null,
    logout: async () => {},
    setAccount: () => {},
    bindToPrimary: () => {},
    updateProfile: () => {}
};

/* ---------------- 账号 / 登录辅助 ---------------- */

export const solvePow = async () => null;
export const readAuth = () => ({cookie: null, profile: null});
export const saveAuth = () => {};
export const clearAuth = () => {};
export const clearBrowserCookie = () => {};
export const withCookie = url => url;

export const fetchQrCode = async () => null;
export const checkQrCode = async () => null;
export const fetchProfile = async () => null;
export const completeLogin = async () => null;

/* ---------------- 个人资料媒体缓存 ---------------- */

export const clearProfileMediaCache = () => {};
export const ensureProfileMediaCache = () => null;
export const getCachedDecoCatalog = () => null;
export const syncProfileMedia = async () => null;
export const syncProfileMediaCatalog = async () => null;

/* ---------------- 云盘（pdrive） ---------------- */

export const fetchDriveCaptcha = async () => null;
export const loginPdrive = async () => null;
export const submitPdrive2fa = async () => null;
export const fetchPdriveSession = async () => null;
export const pdriveGatewayRequest = async () => null;
export const pdriveGatewayUploadChunk = async () => null;

/* ---------------- PointerEditor OAuth ---------------- */

export const pointereCredentialFromToken = () => ({});
export const createPkcePair = async () => ({verifier: '', challenge: '', state: ''});
export const buildAuthorizeUrl = () => '';
export const openAuthorizeWindow = () => null;
export const exchangeCode = async () => null;
export const fetchUserInfo = async () => null;
export const loginWithPassword = async () => null;
export const requestAuthorizationCode = async () => null;
export const fetchRegisterCaptcha = async () => null;
export const registerAccount = async () => null;
export const resendVerificationEmail = async () => null;
export const parseCallbackUrl = () => ({code: null, state: null});
export const resolveRedirectUri = () => '';

export default accounts;
