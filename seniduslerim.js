"use strict";

import http2 from 'http2';
import tls from 'tls';
import fs from 'fs';
import WebSocket from 'ws';

const CONFIG = {
    token: '',
    password: '',
    guildId: '',
    webhook: '',
    host: 'canary.discord.com',
    requests: 1,
    sessions: 3,
    mfaRefreshMs: 4 * 60 * 1000,
};

const DISCORD_IP = '162.159.128.233';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
const XPROPS = 'eyJicm93c2VyIjoiQ2hyb21lIiwiYnJvd3Nlcl91c2VyX2FnZW50IjoiQ2hyb21lIiwiY2xpZW50X2J1aWxkX251bWJlciI6MzU1NjI0fQ==';
const VANITY_PATH = `/api/v9/guilds/${CONFIG.guildId}/vanity-url`;
const CIPHERS = 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA256';

const BASE = {
    ':method': 'PATCH',
    ':path': VANITY_PATH,
    ':authority': CONFIG.host,
    ':scheme': 'https',
    authorization: CONFIG.token,
    'user-agent': UA,
    'x-super-properties': XPROPS,
    'content-type': 'application/json',
};
const PING_HDR = {
    ':method': 'GET',
    ':path': '/api/v9/users/@me',
    ':authority': CONFIG.host,
    ':scheme': 'https',
    authorization: CONFIG.token,
};

const BODY_PREFIX = Buffer.from('{"code":"');
const BODY_SUFFIX = Buffer.from('"}');

let mfa = '';
let claimHdrs = null;
let heartbeat = null;
let ready = false;
const vanityCache = new Map();
const bodyCache = new Map();

const log = {
    ok: (m) => console.log(`[+] ${m}`),
    fail: (m) => console.log(`[-] ${m}`),
    info: (m) => console.log(`[>] ${m}`),
};

const getBody = (code) => {
    let b = bodyCache.get(code);
    if (!b) {
        const codeLen = Buffer.byteLength(code, 'utf8');
        b = Buffer.allocUnsafe(BODY_PREFIX.length + codeLen + BODY_SUFFIX.length);
        BODY_PREFIX.copy(b, 0);
        b.write(code, BODY_PREFIX.length, 'utf8');
        BODY_SUFFIX.copy(b, BODY_PREFIX.length + codeLen);
        bodyCache.set(code, b);
    }
    return b;
};

const TLS_OPTS = {
    host: DISCORD_IP,
    port: 443,
    servername: CONFIG.host,
    ALPNProtocols: ['h2'],
    rejectUnauthorized: false,
    ciphers: CIPHERS,
};

const buildSession = () => {
    const s = http2.connect(`https://${CONFIG.host}`, {
        settings: { enablePush: false, initialWindowSize: 1048576, maxConcurrentStreams: 1000 },
        lookup: (_h, _o, cb) => cb(null, DISCORD_IP, 4),
        createConnection: (_authority, options) => {
            const sock = tls.connect({ ...TLS_OPTS, ...options });
            sock.setNoDelay(true);
            sock.setKeepAlive(true, 1000);
            return sock;
        },
    });
    s.on('error', () => { });
    return s;
};

const pool = Array.from({ length: CONFIG.sessions }, () => buildSession());

const waitForPool = () => Promise.all(
    pool.map((s, i) => new Promise((res) => {
        s.once('connect', () => {
            const r = s.request(PING_HDR, { weight: 1 });
            r.on('response', () => r.resume());
            r.on('error', () => { });
            r.end();
            log.ok(`session ${i + 1} ready`);
            res();
        });
    }))
);

const MFA_FILE = 'mfa.txt';
const loadMfaFile = () => {
    try {
        const token = fs.readFileSync(MFA_FILE, 'utf8').trim();
        if (token && token !== mfa) {
            mfa = token;
            claimHdrs = { ...BASE, 'x-discord-mfa-authorization': mfa };
        }
    } catch { }
};
loadMfaFile();
try { fs.watch(MFA_FILE, loadMfaFile); } catch { }

const mfaReq = (sess, hdrs, body = null) => new Promise((res, rej) => {
    const stream = sess.request(hdrs);
    const chunks = [];
    let status = 0;
    stream.on('response', (h) => { status = h[':status']; });
    stream.on('data', (c) => chunks.push(c));
    stream.on('end', () => {
        try { res({ status, body: JSON.parse(Buffer.concat(chunks).toString()) }); }
        catch { res({ status, body: {} }); }
    });
    stream.on('error', (e) => { stream.destroy(); rej(e); });
    body ? stream.end(body) : stream.end();
});

const openMfaSess = () => new Promise((res, rej) => {
    const s = http2.connect(`https://${CONFIG.host}`, {
        lookup: (_h, _o, cb) => cb(null, DISCORD_IP, 4),
        createConnection: (_a, options) => {
            const sock = tls.connect({ ...TLS_OPTS, ...options });
            sock.setNoDelay(true);
            sock.setKeepAlive(true, 1000);
            return sock;
        },
    });
    s.on('connect', () => res(s));
    s.on('error', rej);
});

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

const refreshMfa = async (attempt = 1) => {
    let sess;
    try {
        sess = await openMfaSess();
        const MFA_H = {
            ':method': 'PATCH', ':path': `/api/v9/guilds/${CONFIG.guildId}/vanity-url`,
            ':authority': CONFIG.host, ':scheme': 'https',
            authorization: CONFIG.token, 'user-agent': UA,
            'x-super-properties': XPROPS, 'content-type': 'application/json',
        };
        const { status: cs, body: ch } = await mfaReq(sess, MFA_H);
        if (cs === 429) {
            const w = Math.min(30000 * attempt, 120000);
            log.info(`mfa rate limited â retry in ${w / 1000}s`);
            await sleep(w); return refreshMfa(attempt + 1);
        }
        if (ch.code !== 60003 || !ch.mfa?.ticket) {
            log.fail(`mfa challenge (${cs}): ${JSON.stringify(ch).slice(0, 120)}`); return;
        }
        const FINISH_H = {
            ':method': 'POST', ':path': '/api/v9/mfa/finish',
            ':authority': CONFIG.host, ':scheme': 'https',
            authorization: CONFIG.token, 'user-agent': UA,
            'x-super-properties': XPROPS, 'content-type': 'application/json',
        };
        const { status: rs, body: result } = await mfaReq(sess, FINISH_H,
            Buffer.from(JSON.stringify({ ticket: ch.mfa.ticket, mfa_type: 'password', data: CONFIG.password })));
        if (rs === 429) {
            const w = Math.min(30000 * attempt, 120000);
            log.info(`mfa finish rate limited â retry in ${w / 1000}s`);
            await sleep(w); return refreshMfa(attempt + 1);
        }
        if (result.token) {
            mfa = result.token;
            claimHdrs = { ...BASE, 'x-discord-mfa-authorization': mfa };
            log.ok('mfa refreshed');
        } else {
            log.fail(`mfa failed (${rs}): ${JSON.stringify(result).slice(0, 120)}`);
        }
    } catch (e) { log.fail(`mfa error: ${e.message}`); }
    finally { if (sess && !sess.destroyed) sess.close(); }
};

const notify = (code) => {
    if (!CONFIG.webhook) return;
    const content = `**||@everyone||\n\`\`\`json\n{\n  "code": "${code}",\n  "uses": 0\n}\`\`\`**`;
    fetch(CONFIG.webhook, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content }),
    }).catch(() => { });
};

const claim = (code) => {
    if (!claimHdrs) { log.fail('no mfa token'); return; }

    const body = getBody(code);
    const t0 = Date.now();
    let sniped = false;
    let firstErr = '';

    for (let s = 0; s < CONFIG.sessions; s++) {
        const sess = pool[s];
        const si = s;
        for (let i = 0; i < CONFIG.requests; i++) {
            const ri = i;
            const req = sess.request({ ...claimHdrs, 'content-length': String(body.length) }, { weight: 255 });

            req.on('response', (h) => {
                const status = h[':status'];
                if ((status === 200 || status === 204) && !sniped) {
                    sniped = true;
                    req.resume();
                    const ms = Date.now() - t0;
                    log.ok(`/${code}  ${ms}ms  s${si + 1}r${ri + 1}`);
                } else {
                    if (!firstErr) {
                        const chunks = [];
                        req.on('data', c => chunks.push(c));
                        req.on('end', () => { firstErr = `${status} ${Buffer.concat(chunks).toString().slice(0, 150)}`; });
                    } else {
                        req.resume();
                    }
                }
            });

            req.on('error', (e) => { if (!firstErr) firstErr = e.message; });
            req.end(body);
        }
    }

    log.info(`sniping ${code}`);
    setTimeout(() => { if (!sniped) log.fail(`/${code} failed - ${firstErr}`); }, 3000);
};

const connect = () => {
    const ws = new WebSocket('wss://gateway.discord.gg/?v=10&encoding=json', {
        perMessageDeflate: false,
        handshakeTimeout: 5000,
    });

    ws.on('open', () => {
        ws.send(JSON.stringify({
            op: 2, d: {
                token: CONFIG.token, intents: 1,
                properties: { os: 'linux', browser: 'chrome', device: 'face' },
            },
        }));
    });

    ws.on('message', (raw) => {
        if (raw.indexOf('GUILD_UPDATE') === -1 &&
            raw.indexOf('GUILD_DELETE') === -1 &&
            raw.indexOf('"READY"') === -1 &&
            raw.indexOf('"op":10') === -1) return;

        let p;
        try { p = JSON.parse(raw); } catch { return; }
        const { op, t, d } = p;

        if (op === 10) {
            clearInterval(heartbeat);
            heartbeat = setInterval(
                () => ws.readyState === WebSocket.OPEN && ws.send('{"op":1,"d":null}'),
                d.heartbeat_interval,
            );
            return;
        }
        if (op === 11) return;

        if (t === 'READY') {
            for (const g of d.guilds) {
                if (g.vanity_url_code) vanityCache.set(g.id, g.vanity_url_code);
            }
            if (!ready) {
                ready = true;
                log.ok('connected');
            }
            return;
        }

        if (t === 'GUILD_UPDATE') {
            const old = vanityCache.get(d.id);
            const cur = d.vanity_url_code ?? null;
            if (old && old !== cur) claim(old);
            if (cur) vanityCache.set(d.id, cur);
            else vanityCache.delete(d.id);
            return;
        }

        if (t === 'GUILD_DELETE') {
            const id = d.id ?? d.guild_id;
            const old = vanityCache.get(id);
            if (old) { claim(old); vanityCache.delete(id); }
        }
    });

    ws.on('close', () => { ready = false; clearInterval(heartbeat); setTimeout(connect, 1000); });
    ws.on('error', () => { });
};

setInterval(() => {
    pool.forEach((s, i) => {
        if (s.destroyed) { pool[i] = buildSession(); return; }
        const r = s.request(PING_HDR, { weight: 1 });
        r.on('response', () => r.resume());
        r.on('error', () => { });
        r.end();
    });
}, 30_000);

log.info('starting...');
(async () => {
    await waitForPool();
    await refreshMfa();
    setInterval(refreshMfa, CONFIG.mfaRefreshMs);
    connect();
})();
