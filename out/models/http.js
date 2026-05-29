"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.httpPostJson = httpPostJson;
const https = __importStar(require("https"));
async function httpPostJson(args) {
    const bodyText = JSON.stringify(args.body);
    const headers = {
        'content-type': 'application/json',
        ...args.headers,
    };
    const fetchImpl = globalThis.fetch;
    if (typeof fetchImpl === 'function') {
        const res = await fetchImpl(args.url, {
            method: 'POST',
            headers,
            body: bodyText,
            signal: args.signal,
        });
        return { ok: res.ok, status: res.status, bodyText: await res.text() };
    }
    return await httpsPostJsonFallback({
        url: args.url,
        headers,
        bodyText,
        signal: args.signal,
    });
}
async function httpsPostJsonFallback(args) {
    return await new Promise((resolve, reject) => {
        const u = new URL(args.url);
        const req = https.request({
            protocol: u.protocol,
            hostname: u.hostname,
            port: u.port ? Number(u.port) : undefined,
            path: `${u.pathname}${u.search}`,
            method: 'POST',
            headers: {
                ...args.headers,
                'content-length': Buffer.byteLength(args.bodyText).toString(),
            },
        }, (res) => {
            const chunks = [];
            res.on('data', (d) => chunks.push(Buffer.isBuffer(d) ? d : Buffer.from(String(d))));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                const status = typeof res.statusCode === 'number' ? res.statusCode : 0;
                resolve({ ok: status >= 200 && status < 300, status, bodyText: text });
            });
        });
        req.on('error', reject);
        if (args.signal) {
            if (args.signal.aborted) {
                req.destroy(new Error('Aborted'));
                reject(new Error('Aborted'));
                return;
            }
            const onAbort = () => {
                req.destroy(new Error('Aborted'));
                reject(new Error('Aborted'));
            };
            args.signal.addEventListener('abort', onAbort, { once: true });
            req.on('close', () => args.signal?.removeEventListener('abort', onAbort));
        }
        req.write(args.bodyText);
        req.end();
    });
}
//# sourceMappingURL=http.js.map