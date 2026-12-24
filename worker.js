/**
 * Aria Control-Plane Relay — Cloudflare Worker + Durable Object (MIT / Apache-2.0).
 *
 * Clean-room, zero-knowledge relay for standalone phone-to-phone Listen Hub (R775 / R796).
 * - Relays ONLY opaque E2E-encrypted envelopes (AES-256-GCM; key derived client-side
 *   from room_code + #k= fragment secret — this Worker NEVER sees track titles, chat,
 *   usernames, or room PINs!).
 * - Zero audio bytes traverse this relay: each client streams independently (local copy
 *   or YouTube Music auto-fallback / embedded YT player).
 * - Supports WebSocket hibernation for $0/month Cloudflare free-tier operation.
 * - Hardened /join browser guest app with per-request CSP nonce, strict URL/art/ID
 *   sanitization, Referrer-Policy: no-referrer, 3-column desktop workspace, full emoji
 *   picker, Co-DJ controls, clickable shared playlists, drift-gated Listen Live, and
 *   persistent guest IDs.
 */

const MAX_MEMBERS = 16;
const MAX_MESSAGE_BYTES = 65536;
const ROOM_TTL_MS = 6 * 3600 * 1000;
const RATE_WINDOW_MS = 10_000;
const MAX_MSGS_PER_WINDOW = 60;
const MAX_RATE_STRIKES = 3;
const UTF8 = new TextEncoder();

const CORS_HEADERS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
};

function generateNonce() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function buildHtmlSecurityHeaders(nonce, isCfPreview = false) {
    const headers = {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Content-Security-Policy': [
            "default-src 'none'",
            `script-src 'nonce-${nonce}'`,
            "style-src 'unsafe-inline'",
            'img-src https: data:',
            'frame-src https://www.youtube-nocookie.com',
            'connect-src wss: ws://localhost:* ws://127.0.0.1:* https:',
            "base-uri 'none'",
            "form-action 'none'",
            isCfPreview ? 'frame-ancestors https://dash.cloudflare.com' : "frame-ancestors 'none'",
        ].join('; '),
    };
    if (!isCfPreview) {
        headers['X-Frame-Options'] = 'DENY';
    }
    return headers;
}

export class AriaRelayRoom {
    constructor(state) {
        this.state = state;
        this.createdAt = 0;
        this.expiresAt = 0;
        this.lastStoredAt = 0;
        this.hostSocket = null;
        this.rateBuckets = new WeakMap();
        // Zero-cost edge ping/pong keep-alive: answers without waking DO from hibernation.
        if (typeof this.state.setWebSocketAutoResponse === 'function' && typeof WebSocketRequestResponsePair === 'function') {
            this.state.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
        }
    }

    async _ensureExpiryLoaded() {
        if (!this.expiresAt && this.state.storage?.get) {
            try {
                const saved = await this.state.storage.get('expiresAt');
                if (typeof saved === 'number' && saved > 0) this.expiresAt = saved;
            } catch { /* ignore */ }
        }
    }

    async _touchExpiry(now) {
        this.expiresAt = now + ROOM_TTL_MS;
        // Persist at most once every 30 minutes to minimize SQLite storage writes on Free Tier.
        if (this.state.storage?.put && now - this.lastStoredAt > 30 * 60 * 1000) {
            this.lastStoredAt = now;
            try {
                await this.state.storage.put('expiresAt', this.expiresAt);
            } catch { /* ignore */ }
        }
    }

    async fetch(request) {
        const url = new URL(request.url);
        const now = Date.now();
        await this._ensureExpiryLoaded();

        if (request.method === 'OPTIONS') {
            return new Response(null, { status: 204, headers: CORS_HEADERS });
        }

        if (url.pathname.endsWith('/preview') && request.method === 'GET') {
            const hostCount = typeof this.state.getWebSockets === 'function'
                ? this.state.getWebSockets('host').length
                : (this.hostSocket ? 1 : 0);
            const isClosed = this.closed || Boolean(await this.state.storage?.get?.('closed'));
            if (isClosed || !this.expiresAt || now > this.expiresAt || hostCount === 0) {
                return Response.json(
                    {
                        status: 'error',
                        code: isClosed ? 'ROOM_ENDED' : (hostCount === 0 && this.expiresAt && now <= this.expiresAt ? 'HOST_OFFLINE' : 'ROOM_NOT_FOUND'),
                        hostConnected: false,
                    },
                    { status: isClosed || (hostCount === 0 && this.expiresAt) ? 410 : 404, headers: CORS_HEADERS }
                );
            }
            const sockets = this.state.getWebSockets();
            return Response.json(
                {
                    status: 'ok',
                    hostConnected: true,
                    memberCount: sockets.length,
                    maxMembers: MAX_MEMBERS,
                    expiresAt: this.expiresAt,
                },
                { status: 200, headers: CORS_HEADERS }
            );
        }

        if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
            return new Response('Expected WebSocket Upgrade', { status: 426, headers: CORS_HEADERS });
        }

        // Validate Origin scheme when supplied by browsers (native desktop/mobile apps may omit Origin).
        const origin = request.headers.get('Origin');
        if (origin && origin !== 'null') {
            try {
                const parsedOrigin = new URL(origin);
                const allowedScheme = ['https:', 'http:', 'tauri:', 'capacitor:', 'app:'].includes(parsedOrigin.protocol);
                if (!allowedScheme) {
                    return Response.json({ status: 'error', code: 'FORBIDDEN_ORIGIN' }, { status: 403, headers: CORS_HEADERS });
                }
            } catch {
                return Response.json({ status: 'error', code: 'INVALID_ORIGIN' }, { status: 403, headers: CORS_HEADERS });
            }
        }

        const isHostConn = url.searchParams.get('host') === '1';
        if (!isHostConn) {
            const hostCount = typeof this.state.getWebSockets === 'function'
                ? this.state.getWebSockets('host').length
                : (this.hostSocket ? 1 : 0);
            const isClosed = this.closed || Boolean(await this.state.storage?.get?.('closed'));
            if (isClosed || !this.expiresAt || now > this.expiresAt || hostCount === 0) {
                return Response.json(
                    { status: 'error', code: isClosed ? 'ROOM_ENDED' : 'HOST_OFFLINE', hostConnected: false },
                    { status: 410, headers: CORS_HEADERS }
                );
            }
        } else {
            this.closed = false;
            if (this.state.storage?.delete) {
                try { await this.state.storage.delete('closed'); } catch { /* ignore */ }
            }
            if (!this.createdAt || now > this.expiresAt) {
                this.createdAt = now;
            }
            await this._touchExpiry(now);
        }

        const existing = this.state.getWebSockets();
        if (existing.length >= MAX_MEMBERS) {
            return Response.json(
                { status: 'error', code: 'ROOM_FULL', maxMembers: MAX_MEMBERS },
                { status: 429, headers: CORS_HEADERS }
            );
        }

        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        this.state.acceptWebSocket(server, isHostConn ? ['host'] : []);
        if (isHostConn) this.hostSocket = server;
        return new Response(null, { status: 101, webSocket: client });
    }

    async webSocketMessage(ws, message) {
        if (typeof message !== 'string') return;
        if (message.length > MAX_MESSAGE_BYTES || UTF8.encode(message).byteLength > MAX_MESSAGE_BYTES) return;
        const now = Date.now();

        let bucket = this.rateBuckets.get(ws);
        if (!bucket || now - bucket.start > RATE_WINDOW_MS) {
            bucket = { start: now, count: 0, strikes: bucket?.strikes || 0 };
            this.rateBuckets.set(ws, bucket);
        }
        bucket.count += 1;
        if (bucket.count > MAX_MSGS_PER_WINDOW) {
            bucket.strikes += 1;
            if (bucket.strikes >= MAX_RATE_STRIKES) {
                try { ws.close(1008, 'rate_limited'); } catch { /* ignore */ }
            }
            return;
        }

        let parsed;
        try { parsed = JSON.parse(message); } catch { return; }
        if (!parsed || parsed.v !== 1 || typeof parsed.iv !== 'string' || typeof parsed.ct !== 'string') return;
        if (parsed.iv.length > 64 || parsed.ct.length > MAX_MESSAGE_BYTES) return;

        if (now - this.lastStoredAt > 30 * 60 * 1000) {
            await this._touchExpiry(now);
        } else {
            this.expiresAt = now + ROOM_TTL_MS;
        }
        for (const peer of this.state.getWebSockets()) {
            if (peer !== ws) {
                try {
                    peer.send(message);
                } catch {
                    /* ignore closed socket */
                }
            }
        }
    }

    async alarm() {
        const hostCount = typeof this.state.getWebSockets === 'function'
            ? this.state.getWebSockets('host').length
            : (this.hostSocket ? 1 : 0);
        if (hostCount === 0) {
            this.closed = true;
            this.expiresAt = 0;
            this.lastStoredAt = 0;
            if (this.state.storage?.put) {
                try { await this.state.storage.put('closed', true); } catch { /* ignore */ }
            }
            if (this.state.storage?.delete) {
                try { await this.state.storage.delete('expiresAt'); } catch { /* ignore */ }
            }
            for (const peer of this.state.getWebSockets()) {
                try { peer.close(4000, 'room_ended'); } catch { /* ignore */ }
            }
        }
    }

    async webSocketClose(ws, code) {
        const isHostTagged = this.hostSocket === ws || (typeof this.state.getTags === 'function' && this.state.getTags(ws)?.includes('host'));
        if (isHostTagged) {
            this.hostSocket = null;
            if (code === 4000) {
                this.closed = true;
                this.expiresAt = 0;
                this.lastStoredAt = 0;
                if (this.state.storage?.put) {
                    try { await this.state.storage.put('closed', true); } catch { /* ignore */ }
                }
                if (this.state.storage?.delete) {
                    try { await this.state.storage.delete('expiresAt'); } catch { /* ignore */ }
                }
                for (const peer of this.state.getWebSockets()) {
                    if (peer !== ws) {
                        try { peer.close(4000, 'room_ended'); } catch { /* ignore */ }
                    }
                }
            } else if (this.state.storage?.setAlarm) {
                // Grace period for brief mobile/network drops before expiring the room.
                try { await this.state.storage.setAlarm(Date.now() + 60_000); } catch { /* ignore */ }
            }
        }
        try {
            ws.close(1000, 'closed');
        } catch {
            /* ignore */
        }
    }
}

function renderGuestHtml(nonce) {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"/>
<meta name="theme-color" content="#070a10"/>
<title>Aria Listen Hub</title>
<style>
  :root{
    color-scheme:dark;
    --bg:#06080d;
    --glass:rgba(15,19,28,.68);
    --glass-strong:rgba(11,14,22,.84);
    --glass-soft:rgba(255,255,255,.045);
    --line:rgba(255,255,255,.10);
    --line-hi:rgba(255,255,255,.18);
    --fg:#f8fafc;
    --mut:#9aa8be;
    --pri:#2ee96b;
    --cyan:#22d3ee;
    --rose:#fb7185;
    --amber:#fbbf24;
    --ease:cubic-bezier(.22,1,.36,1);
    --spring:cubic-bezier(.34,1.56,.64,1);
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{margin:0;min-height:100%;font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg);overflow-x:hidden;-webkit-font-smoothing:antialiased}
  ::-webkit-scrollbar{width:5px;height:5px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:rgba(255,255,255,.14);border-radius:999px}::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.26)}
  #bgBlur{position:fixed;inset:-48px;background-size:cover;background-position:center;filter:blur(58px) saturate(175%) brightness(.34);opacity:.65;transition:background-image .7s ease,opacity .5s ease;pointer-events:none;z-index:0;transform:scale(1.06)}
  #bgWash{position:fixed;inset:0;background:radial-gradient(circle at 12% -6%,rgba(46,233,107,.16),transparent 42%),radial-gradient(circle at 88% 4%,rgba(34,211,238,.12),transparent 44%),radial-gradient(circle at 50% 110%,rgba(46,233,107,.08),transparent 46%),linear-gradient(180deg,rgba(6,8,13,.40) 0%,rgba(6,8,13,.88) 100%);pointer-events:none;z-index:1}
  #bgDither{position:fixed;inset:0;pointer-events:none;z-index:1;opacity:.018;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='120'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='120' height='120' filter='url(%23n)' opacity='1'/%3E%3C/svg%3E")}
  .shell{position:relative;z-index:2;min-height:100dvh;display:flex;flex-direction:column}
  header{position:sticky;top:0;z-index:30;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:calc(11px + env(safe-area-inset-top,0px)) max(16px,env(safe-area-inset-right,0px)) 11px max(16px,env(safe-area-inset-left,0px));background:rgba(8,11,17,.66);backdrop-filter:blur(26px) saturate(165%);-webkit-backdrop-filter:blur(26px) saturate(165%);border-bottom:1px solid var(--line);box-shadow:inset 0 -1px 0 rgba(255,255,255,.04)}
  .brand{display:flex;align-items:center;gap:10px;min-width:0}
  .logo-box{width:34px;height:34px;border-radius:11px;background:linear-gradient(135deg,rgba(46,233,107,.20),rgba(34,211,238,.12));border:1px solid rgba(46,233,107,.30);display:flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 0 18px rgba(46,233,107,.20)}
  .h-title{font-size:15px;font-weight:800;letter-spacing:-.025em;white-space:nowrap}
  .badge{font-size:10px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;padding:3.5px 9px;border-radius:999px;background:rgba(46,233,107,.14);color:var(--pri);border:1px solid rgba(46,233,107,.32);white-space:nowrap;display:inline-flex;align-items:center;gap:5px}
  .badge.closed{background:rgba(251,113,133,.18);color:var(--rose);border-color:rgba(251,113,133,.36)}
  .badge.codj{background:rgba(34,211,238,.18);color:var(--cyan);border-color:rgba(34,211,238,.36)}
  .badge.warn{background:rgba(251,191,36,.16);color:var(--amber);border-color:rgba(251,191,36,.32)}
  .pulse-dot{width:6px;height:6px;border-radius:50%;background:currentColor;box-shadow:0 0 8px currentColor;animation:pulse 1.8s ease-in-out infinite}
  @keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.45;transform:scale(.82)}}
  .h-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end}
  .btn{border:1px solid var(--line);background:rgba(255,255,255,.07);color:var(--fg);border-radius:999px;padding:8px 13px;font-size:12px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap;transition:transform .16s var(--spring),background .16s var(--ease),border-color .16s var(--ease),box-shadow .16s var(--ease);box-shadow:inset 0 1px 0 rgba(255,255,255,.08)}
  .btn:hover{background:rgba(255,255,255,.12);border-color:var(--line-hi)}.btn:active{transform:scale(.95)}
  .btn:disabled{opacity:.55;cursor:default;transform:none}
  .btn-pri{background:linear-gradient(135deg,#3cf578,#20d65d);color:#041208;border-color:transparent;box-shadow:inset 0 1px 0 rgba(255,255,255,.45),0 6px 20px -6px rgba(46,233,107,.55)}
  .btn-pri:hover{background:linear-gradient(135deg,#5bf88f,#2ee96b)}
  .btn-live-on{background:rgba(46,233,107,.20);color:var(--pri);border-color:rgba(46,233,107,.48);box-shadow:0 0 16px -4px rgba(46,233,107,.45)}
  .btn-cyan{background:rgba(34,211,238,.16);color:#a5f3fc;border-color:rgba(34,211,238,.38)}
  .btn-danger{background:rgba(251,113,133,.16);color:#fecdd3;border-color:rgba(251,113,133,.36)}
  .btn-sm{padding:5.5px 10px;font-size:11px}
  .btn-xs{padding:4px 8px;font-size:10.5px}
  main{flex:1;width:100%;max-width:1460px;margin:0 auto;padding:18px max(16px,env(safe-area-inset-right,0px)) 110px max(16px,env(safe-area-inset-left,0px))}
  .join-wrap{max-width:430px;margin:40px auto;padding:22px}
  .card{background:var(--glass);backdrop-filter:blur(26px) saturate(165%);-webkit-backdrop-filter:blur(26px) saturate(165%);border:1px solid var(--line);border-radius:24px;padding:16px;box-shadow:inset 0 1px 0 rgba(255,255,255,.13),0 24px 54px -20px rgba(0,0,0,.78);animation:fadeUp .32s var(--ease) both}
  @keyframes fadeUp{from{opacity:0;transform:translateY(10px) scale(.99)}to{opacity:1;transform:translateY(0) scale(1)}}
  /* 3-Column Desktop Layout: Left Now Playing, Center Queue/Library, Right Connected People */
  .grid-main{display:grid;grid-template-columns:minmax(290px,350px) minmax(0,1fr) minmax(245px,290px);gap:16px;align-items:start}
  .sticky-col{position:sticky;top:72px}
  @media(max-width:1119px){.grid-main{grid-template-columns:minmax(290px,350px) minmax(0,1fr)}.right-rail{grid-column:1 / -1;position:static}}
  @media(max-width:900px){.grid-main{grid-template-columns:1fr;gap:14px}.sticky-col,.right-rail{position:static}.mob-pane-hidden{display:none!important}header{padding:calc(9px + env(safe-area-inset-top,0px)) 12px 9px}main{padding:12px 12px 104px}.hide-sm{display:none!important}.card{border-radius:22px;padding:14px}.join-wrap{margin:20px auto;padding:18px}}
  .col{display:flex;flex-direction:column;gap:12px}.row{display:flex;align-items:center;gap:8px}.between{justify-content:space-between}.wrap{flex-wrap:wrap}
  .mut{color:var(--mut);font-size:12px}.err{color:#fecdd3;font-size:12px;font-weight:600;padding:8px 11px;border-radius:12px;background:rgba(251,113,133,.14);border:1px solid rgba(251,113,133,.32)}
  h1{font-size:22px;margin:0;font-weight:800;letter-spacing:-.03em}h2{font-size:11px;margin:0;font-weight:800;letter-spacing:.09em;text-transform:uppercase;color:rgba(226,232,240,.82)}
  input{width:100%;padding:10px 13px;border-radius:14px;border:1px solid var(--line);background:rgba(4,7,12,.52);color:var(--fg);font-size:13px;outline:none;transition:border-color .16s var(--ease),box-shadow .16s var(--ease)}
  input::placeholder{color:rgba(154,168,190,.65)}
  input:focus{border-color:rgba(46,233,107,.55);box-shadow:0 0 0 3px rgba(46,233,107,.14)}
  input[type=range]{padding:0;border:0;background:transparent;accent-color:var(--pri);height:18px}
  .hero-art{position:relative;width:100%;aspect-ratio:1/1;max-height:280px;border-radius:20px;background:linear-gradient(145deg,rgba(46,233,107,.10),rgba(34,211,238,.08),rgba(255,255,255,.03));border:1px solid rgba(255,255,255,.14);display:flex;align-items:center;justify-content:center;font-size:52px;overflow:hidden;box-shadow:0 22px 46px -14px rgba(0,0,0,.78),inset 0 1px 0 rgba(255,255,255,.18)}
  .hero-art img{width:100%;height:100%;object-fit:cover;display:block}
  .eq{display:inline-flex;align-items:flex-end;gap:2px;height:12px}
  .eq i{display:block;width:2.5px;height:4px;border-radius:2px;background:currentColor;animation:eq 1.1s ease-in-out infinite}
  .eq i:nth-child(2){animation-delay:.2s}.eq i:nth-child(3){animation-delay:.4s}
  .eq.paused i{animation-play-state:paused;height:4px}
  @keyframes eq{0%,100%{height:3px}50%{height:12px}}
  .prog{height:5px;border-radius:999px;background:rgba(255,255,255,.12);overflow:hidden;margin-top:4px}
  .prog>div{height:100%;background:linear-gradient(90deg,var(--pri),var(--cyan));width:0%;border-radius:999px;transition:width .28s linear;box-shadow:0 0 10px rgba(46,233,107,.55)}
  .codj-bar{padding:10px;border-radius:16px;background:rgba(34,211,238,.08);border:1px solid rgba(34,211,238,.26);display:flex;flex-direction:column;gap:8px}
  .rx-wrap{position:relative}
  .rx{display:flex;align-items:center;gap:3px;padding:5px;border-radius:18px;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.09);flex-wrap:wrap;justify-content:center}
  .rx button{font-size:17px;width:34px;height:34px;padding:0;border-radius:12px;border:0;background:transparent;color:var(--fg);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;transition:transform .15s var(--spring),background .14s}
  .rx button:hover{background:rgba(255,255,255,.12)}.rx button:active{transform:scale(.80)}
  .rx .rx-more{font-size:13px;font-weight:800;background:rgba(255,255,255,.08);border:1px solid var(--line)}
  .rx-pop{position:absolute;bottom:calc(100% + 8px);left:0;right:0;z-index:40;padding:10px;border-radius:18px;background:rgba(12,16,25,.95);backdrop-filter:blur(26px);border:1px solid var(--line-hi);box-shadow:0 20px 44px -10px rgba(0,0,0,.85);max-height:240px;overflow-y:auto;display:flex;flex-direction:column;gap:8px}
  .rx-cat{font-size:9.5px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;color:var(--mut)}
  .rx-grid{display:grid;grid-template-columns:repeat(6,1fr);gap:4px}
  .rx-grid button{font-size:18px;height:34px;border:0;border-radius:10px;background:rgba(255,255,255,.04);cursor:pointer;transition:transform .14s var(--spring),background .12s}
  .rx-grid button:hover{background:rgba(255,255,255,.14);transform:scale(1.12)}
  .tabs{display:inline-flex;gap:4px;padding:4px;border-radius:999px;background:rgba(255,255,255,.05);border:1px solid var(--line);overflow-x:auto;max-width:100%;scrollbar-width:none}
  .tabs::-webkit-scrollbar{display:none}
  .tab{border:0;background:transparent;color:var(--mut);font-size:12px;font-weight:700;padding:7px 14px;border-radius:999px;cursor:pointer;white-space:nowrap;transition:all .18s var(--ease)}
  .tab.active{background:rgba(255,255,255,.14);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.22),0 4px 12px -4px rgba(0,0,0,.45)}
  .chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
  .chip{border:1px solid var(--line);background:rgba(255,255,255,.04);color:var(--mut);font-size:11px;font-weight:700;padding:5.5px 11px;border-radius:999px;cursor:pointer;transition:all .15s var(--ease);display:inline-flex;align-items:center;gap:5px}
  .chip:hover{color:#fff;background:rgba(255,255,255,.09)}
  .chip.active{background:rgba(46,233,107,.16);border-color:rgba(46,233,107,.45);color:var(--pri)}
  .list{display:flex;flex-direction:column;gap:8px;max-height:540px;overflow-y:auto;padding-right:2px}
  .grid-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(142px,1fr));gap:10px;max-height:560px;overflow-y:auto;padding-right:2px}
  @media(max-width:520px){.grid-cards{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}}
  .tcard{display:flex;flex-direction:column;gap:6px;padding:8px;border-radius:16px;background:var(--glass-soft);border:1px solid rgba(255,255,255,.07);box-shadow:inset 0 1px 0 rgba(255,255,255,.06);transition:transform .18s var(--ease),border-color .16s,background .16s}
  .tcard:hover{background:rgba(255,255,255,.085);border-color:rgba(255,255,255,.16);transform:translateY(-2px)}
  .thumb{width:100%;aspect-ratio:1/1;border-radius:11px;background:linear-gradient(135deg,rgba(46,233,107,.14),rgba(34,211,238,.12));overflow:hidden;display:flex;align-items:center;justify-content:center;font-size:24px;color:rgba(255,255,255,.45);border:1px solid rgba(255,255,255,.06)}
  .thumb img,.thumb-sm img{width:100%;height:100%;object-fit:cover;display:block}
  .thumb-sm{width:46px;height:46px;border-radius:12px;background:rgba(255,255,255,.06);overflow:hidden;flex-shrink:0;display:flex;align-items:center;justify-content:center;font-size:18px;border:1px solid rgba(255,255,255,.10)}
  .item{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:16px;background:var(--glass-soft);border:1px solid rgba(255,255,255,.06);box-shadow:inset 0 1px 0 rgba(255,255,255,.05);transition:background .15s,border-color .15s}
  .item:hover{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.12)}
  .trunc{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .guest-pill{display:flex;align-items:center;gap:9px;padding:8px 10px;border-radius:14px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.07);font-size:12.5px}
  .pend-card{display:flex;flex-direction:column;gap:6px;padding:9px 10px;border-radius:14px;background:rgba(251,191,36,.10);border:1px solid rgba(251,191,36,.28);font-size:12px}
  .av{width:28px;height:28px;border-radius:50%;background:linear-gradient(135deg,rgba(46,233,107,.28),rgba(34,211,238,.22));border:1px solid rgba(255,255,255,.14);color:#eafff1;font-weight:800;display:flex;align-items:center;justify-content:center;font-size:11px;flex-shrink:0}
  .banner{padding:13px 16px;border-radius:18px;background:rgba(251,113,133,.14);backdrop-filter:blur(18px);border:1px solid rgba(251,113,133,.36);color:#fecdd3;font-size:13px;font-weight:600;display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
  .toast{position:fixed;top:68px;left:50%;transform:translateX(-50%);z-index:95;padding:9px 16px;border-radius:999px;background:rgba(12,16,25,.92);border:1px solid rgba(34,211,238,.40);color:#e0f2fe;font-size:12px;font-weight:700;backdrop-filter:blur(18px);box-shadow:0 12px 30px rgba(0,0,0,.55)}
  .yt-box{border-radius:16px;overflow:hidden;border:1px solid var(--line-hi);background:rgba(0,0,0,.72);display:flex;flex-direction:column}
  .yt-box iframe{width:100%;aspect-ratio:16/9;border:0;display:block;background:#000}
  .yt-foot{display:flex;align-items:center;justify-content:space-between;gap:6px;padding:7px 10px;background:rgba(10,14,22,.88)}
  .mob-nav{display:none;position:fixed;bottom:calc(12px + env(safe-area-inset-bottom,0px));left:50%;transform:translateX(-50%);z-index:35;background:rgba(12,16,24,.80);backdrop-filter:blur(28px) saturate(180%);-webkit-backdrop-filter:blur(28px) saturate(180%);border:1px solid rgba(255,255,255,.14);box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 18px 40px -10px rgba(0,0,0,.85);border-radius:999px;padding:5px;gap:3px}
  @media(max-width:900px){.mob-nav{display:inline-flex}}
  .mob-nav button{border:0;background:transparent;color:var(--mut);font-size:11px;font-weight:700;padding:8px 13px;border-radius:999px;cursor:pointer;white-space:nowrap;transition:all .18s var(--ease)}
  .mob-nav button.active{color:#041208;background:linear-gradient(135deg,#3cf578,#20d65d);box-shadow:0 4px 14px -4px rgba(46,233,107,.55)}
  .burst{position:fixed;bottom:92px;left:50%;pointer-events:none;animation:rise 1.9s var(--ease) forwards;z-index:99;display:flex;flex-direction:column;align-items:center;gap:2px;filter:drop-shadow(0 8px 16px rgba(0,0,0,.55))}
  .burst-em{font-size:32px;line-height:1}
  .burst-nm{font-size:10px;font-weight:700;color:#fff;background:rgba(0,0,0,.62);padding:2px 7px;border-radius:999px;border:1px solid rgba(255,255,255,.18);white-space:nowrap}
  @keyframes rise{0%{opacity:0;transform:translate(-50%,0) scale(.65)}18%{opacity:1;transform:translate(-50%,-24px) scale(1.18)}100%{opacity:0;transform:translate(-50%,-155px) scale(.86)}}
  .hide{display:none!important}
  @media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important}}
  @media(prefers-reduced-transparency:reduce){.card,header,.mob-nav,.rx-pop{backdrop-filter:none;-webkit-backdrop-filter:none;background:#111622}}
</style>
</head>
<body>
<div id="bgBlur"></div><div id="bgWash"></div><div id="bgDither"></div>
<div id="toast" class="toast hide" role="status"></div>
<div class="shell">
  <header>
    <div class="brand">
      <div class="logo-box" aria-hidden="true">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#2ee96b" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>
      </div>
      <span class="h-title">Aria</span>
      <span id="statusBadge" class="badge"><i class="pulse-dot"></i><span id="statusText">Ready</span></span>
      <span id="roleBadge" class="badge codj hide">Co-DJ</span>
    </div>
    <div class="h-actions">
      <button id="toggleLiveBtn" class="btn hide" type="button">Listen Live</button>
      <a id="openAppBtn" class="btn btn-pri" href="#" rel="noopener noreferrer">Open in Aria</a>
    </div>
  </header>

  <main>
    <div id="closedBanner" class="banner hide" role="alert">
      <span id="closedText">Host ended this Listen Hub session.</span>
      <button id="reconnectBtn" class="btn btn-sm" type="button">Rejoin</button>
    </div>
    <div id="codjBanner" class="banner hide" role="status" style="background:rgba(46,233,107,.14);border-color:rgba(46,233,107,.38);color:#d7ffe3">
      <span><strong>Co-DJ Active</strong> — playback controls, request approvals, and guest admits are unlocked.</span>
      <button id="codjBannerDismiss" class="btn btn-sm" type="button">Got it</button>
    </div>

    <div id="joinCard" class="join-wrap card col">
      <div class="col" style="gap:5px">
        <h1>Join Listen Hub</h1>
        <div id="roomMeta" class="mut">End-to-end encrypted room — zero app install needed.</div>
      </div>
      <input id="nameInput" placeholder="Your display name" maxlength="32" autocomplete="nickname"/>
      <input id="roomInput" placeholder="Room code (e.g. 9SN2SU)" maxlength="12" autocomplete="off" spellcheck="false" style="text-transform:uppercase;letter-spacing:.12em;font-weight:700"/>
      <input id="pinInput" placeholder="Room PIN (if required)" inputmode="numeric" maxlength="10" autocomplete="off" spellcheck="false"/>
      <div id="joinErr" class="err hide" role="alert"></div>
      <button id="joinBtn" class="btn btn-pri" type="button" style="padding:12px 16px;font-size:13.5px">Join Room</button>
      <div class="mut" style="font-size:11px;text-align:center">AES-256-GCM encrypted · Keys stay inside your URL fragment</div>
    </div>

    <div id="roomArea" class="grid-main hide">
      <!-- LEFT RAIL: Now Playing + Embedded YT + Co-DJ Transport + Expanded Reactions -->
      <div id="leftPane" class="col sticky-col">
        <div class="card col">
          <div class="hero-art" id="npArtBox" aria-label="Album artwork">🎵</div>
          <div class="col" style="gap:5px">
            <div class="row between">
              <span class="badge" id="npStatusBadge"><span class="eq paused" id="npEq"><i></i><i></i><i></i></span><span id="npStatusText">Waiting</span></span>
              <span class="mut" id="npClock" style="font-variant-numeric:tabular-nums;font-weight:600">0:00 / 0:00</span>
            </div>
            <div id="npTitle" style="font-size:19px;font-weight:800;letter-spacing:-.025em;line-height:1.2" class="trunc">Nothing playing yet</div>
            <div id="npArtist" class="mut trunc" style="font-size:13px">Host will start the music shortly</div>
            <div class="prog"><div id="npBar"></div></div>
            <div class="row wrap" style="padding-top:4px">
              <button id="playNpYtBtn" class="btn btn-sm btn-cyan" type="button">▶ Play on YT</button>
              <button id="resyncLiveBtn" class="btn btn-sm hide" type="button">↻ Re-sync Host</button>
            </div>
          </div>

          <div id="ytWrap" class="yt-box hide">
            <iframe id="ytFrame" title="Aria Embedded YouTube Player" allow="autoplay; encrypted-media" referrerpolicy="strict-origin-when-cross-origin"></iframe>
            <div class="yt-foot">
              <span class="mut trunc" id="liveSyncHint" style="font-size:11px;color:#e0f2fe">Ready</span>
              <div class="row" style="gap:5px">
                <button id="unlockAudioBtn" class="btn btn-xs btn-pri hide" type="button">Unmute</button>
                <button id="closeYtBtn" class="btn btn-xs" type="button">✕</button>
              </div>
            </div>
          </div>

          <div id="codjControls" class="codj-bar hide">
            <div class="row between">
              <span style="font-size:10px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;color:var(--cyan)">Co-DJ Host Controls</span>
              <span class="mut" style="font-size:10px">Live</span>
            </div>
            <div class="row between">
              <button id="ctlPrev" class="btn btn-sm" type="button" aria-label="Previous">⏮</button>
              <button id="ctlPlay" class="btn btn-sm btn-pri" type="button" style="flex:1">Play / Pause</button>
              <button id="ctlNext" class="btn btn-sm" type="button" aria-label="Next">⏭</button>
              <button id="ctlMute" class="btn btn-sm" type="button" aria-label="Mute">🔊</button>
            </div>
            <div class="row">
              <span class="mut" style="font-size:10.5px">Vol</span>
              <input id="ctlVol" type="range" min="0" max="100" value="80"/>
            </div>
          </div>

          <div class="rx-wrap">
            <div id="rxPop" class="rx-pop hide" aria-label="More reactions"></div>
            <div class="rx" id="rxBar" aria-label="Send reaction">
              <button type="button" data-e="🔥" aria-label="Fire">🔥</button>
              <button type="button" data-e="❤️" aria-label="Heart">❤️</button>
              <button type="button" data-e="🎉" aria-label="Party">🎉</button>
              <button type="button" data-e="👏" aria-label="Clap">👏</button>
              <button type="button" data-e="🎧" aria-label="Headphones">🎧</button>
              <button type="button" data-e="✨" aria-label="Sparkles">✨</button>
              <button type="button" data-e="😍" aria-label="Love">😍</button>
              <button type="button" data-e="🙌" aria-label="Praise">🙌</button>
              <button type="button" data-e="💯" aria-label="100">💯</button>
              <button type="button" data-e="🕺" aria-label="Dance">🕺</button>
              <button type="button" id="rxMoreBtn" class="rx-more" aria-label="More emojis">＋</button>
            </div>
          </div>
        </div>
      </div>

      <!-- CENTER WORKSPACE: Queue, Room Library + Shared Playlists + YT/Local Search, My Requests -->
      <div id="centerPane" class="card col">
        <div class="row between wrap">
          <div class="tabs" id="mainTabs" role="tablist">
            <button class="tab active" role="tab" data-tab="queue" type="button">Queue &amp; Requests</button>
            <button class="tab" role="tab" data-tab="library" type="button">Room Library</button>
            <button class="tab" role="tab" data-tab="mine" type="button">My Requests</button>
          </div>
          <button id="refreshBtn" class="btn btn-sm" type="button">↻ Sync</button>
        </div>

        <div id="tabQueue" class="col">
          <div class="row">
            <input id="quickSearchInput" placeholder="Search & request any song (local or YouTube Music)..." maxlength="120"/>
            <button id="quickSearchBtn" class="btn btn-pri" type="button">Search</button>
          </div>
          <div id="quickSearchResults" class="list hide"></div>
          <h2>Up Next &amp; Pending Requests</h2>
          <div id="queueList" class="list"><div class="mut">Queue is empty</div></div>
        </div>

        <div id="tabLibrary" class="col hide">
          <div class="row">
            <input id="libSearchInput" placeholder="Search host library, playlists, or YouTube Music..." maxlength="120"/>
            <button id="libSearchBtn" class="btn btn-pri" type="button">Search</button>
          </div>
          <div class="chips" id="sourceChips">
            <button class="chip active" data-src="all" type="button">All</button>
            <button class="chip" data-src="local" type="button">Host Local</button>
            <button class="chip" data-src="ytm" type="button">YouTube Music</button>
          </div>
          <div id="memberChips" class="chips"></div>
          <div id="playlistsRow" class="chips"></div>
          <div id="activeFilterRow" class="row hide">
            <button id="clearPlaylistBtn" class="btn btn-xs" type="button">← All Tracks</button>
            <span id="activePlaylistLabel" class="mut" style="font-weight:700;color:#fff"></span>
          </div>
          <div id="catalogGrid" class="grid-cards"><div class="mut">Loading host library...</div></div>
          <button id="loadMoreBtn" class="btn hide" type="button">Load More Tracks</button>
        </div>

        <div id="tabMine" class="col hide">
          <h2>My Requests</h2>
          <div id="myReqList" class="list"><div class="mut">You haven't requested any songs yet.</div></div>
        </div>
      </div>

      <!-- RIGHT RAIL: Connected People + Waiting Approvals (Co-DJ / Host) -->
      <aside id="rightPane" class="col sticky-col right-rail">
        <div class="card col">
          <div class="row between">
            <h2>Connected People</h2>
            <span class="mut" id="guestCount">0 online</span>
          </div>
          <div id="peopleList" class="col" style="gap:7px"><div class="mut">No guests yet</div></div>
        </div>
        <div id="pendingBox" class="card col hide">
          <div class="row between">
            <h2 style="color:var(--amber)">Waiting Room</h2>
            <span class="badge warn" id="pendingCount">0</span>
          </div>
          <div id="pendingList" class="col" style="gap:7px"></div>
        </div>
      </aside>
    </div>
  </main>

  <nav class="mob-nav" id="mobNav" aria-label="Guest navigation">
    <button class="active" data-mob="queue" type="button">Queue</button>
    <button data-mob="library" type="button">Library</button>
    <button data-mob="mine" type="button">Requests</button>
    <button data-mob="people" type="button">People</button>
  </nav>
</div>

<script nonce="${nonce}">
(async()=>{
  const $=id=>document.getElementById(id);
  const randHex=n=>{const a=new Uint8Array(n);crypto.getRandomValues(a);return Array.from(a,b=>b.toString(16).padStart(2,'0')).join('');};
  const safeYtId=v=>{const s=String(v||'').trim();return /^[A-Za-z0-9_-]{6,20}$/.test(s)?s:'';};
  const safeArtUrl=u=>{
    if(typeof u!=='string')return'';
    const s=u.trim();
    if(!s||s.length>16000)return'';
    if(/^data:image\\/(webp|png|jpeg|jpg);base64,[A-Za-z0-9+/=]+$/i.test(s))return s;
    try{const p=new URL(s);if(p.protocol==='https:'&&!p.username&&!p.password)return p.href;}catch{}
    return'';
  };
  const safeRelayWs=raw=>{
    const fallback=location.origin.replace(/^https:/i,'wss:').replace(/^http:/i,'ws:');
    if(!raw)return fallback;
    try{
      const p=new URL(raw);
      const isLocal=p.hostname==='localhost'||p.hostname==='127.0.0.1';
      if(p.username||p.password)return fallback;
      if(p.host===location.host&&(p.protocol==='wss:'||(isLocal&&p.protocol==='ws:')))return p.origin;
      return fallback;
    }catch{return fallback;}
  };
  // Persistent guest device ID (survives refresh / Rejoin so kicks & blocks stay enforceable).
  const loadOrCreateGuestId=()=>{
    const keyName='aria_guest_device_id';
    try{
      const existing=localStorage.getItem(keyName);
      if(existing&&/^web_[a-f0-9]{16,32}$/.test(existing))return existing;
    }catch{}
    try{
      const m=document.cookie.match(/(?:^|;\\s*)aria_gid=(web_[a-f0-9]{16,32})/);
      if(m&&m[1]){try{localStorage.setItem(keyName,m[1]);}catch{}return m[1];}
    }catch{}
    const created='web_'+randHex(10);
    try{localStorage.setItem(keyName,created);}catch{}
    try{document.cookie='aria_gid='+created+'; Max-Age=31536000; SameSite=Lax; path=/';}catch{}
    return created;
  };
  let toastT=null;
  const showToast=msg=>{const el=$('toast');el.textContent=String(msg||'');el.classList.remove('hide');if(toastT)clearTimeout(toastT);toastT=setTimeout(()=>el.classList.add('hide'),2600);};
  const setStatus=(label,cls)=>{const b=$('statusBadge');$('statusText').textContent=label;b.className='badge'+(cls?' '+cls:'');};
  const setImg=(el,url,fallbackText)=>{
    el.textContent='';
    const safe=safeArtUrl(url);
    if(safe){
      const img=document.createElement('img');
      img.src=safe;img.alt='';img.referrerPolicy='no-referrer';img.decoding='async';
      img.onerror=()=>{el.textContent=fallbackText;};
      el.appendChild(img);
    }else{el.textContent=fallbackText;}
  };
  const fmt=s=>{s=Math.max(0,Math.floor(Number(s||0)));return Math.floor(s/60)+':'+String(s%60).padStart(2,'0');};
  const qp=new URLSearchParams(location.search);
  const fp=new URLSearchParams((location.hash||'').replace(/^#/,''));
  let code=(qp.get('room')||qp.get('code')||'').toUpperCase().replace(/[^A-Z0-9]/g,'').slice(0,12);
  let secret=fp.get('k')||'';
  let pin=fp.get('p')||'';
  const relayWs=safeRelayWs(qp.get('relay'));
  $('roomInput').value=code;$('pinInput').value=pin;
  try{$('nameInput').value=localStorage.getItem('aria_guest_name')||sessionStorage.getItem('aria_guest_name')||'';}catch{}
  const makeAppUrl=()=>{const s=new URLSearchParams({relay:relayWs});const f=[];if(secret)f.push('k='+encodeURIComponent(secret));if(pin)f.push('p='+encodeURIComponent(pin));return code?'aria://together/'+encodeURIComponent(code)+'?'+s.toString()+(f.length?'#'+f.join('&'):''):'aria://';};
  $('openAppBtn').href=makeAppUrl();
  if(!code||!secret){setStatus('Invite Needed','warn');$('roomMeta').textContent='Open the full Aria invite link containing #k= secret key to join securely.';}
  else{setStatus(code,'');}

  // Expanded Emoji Picker (DOM-only, zero innerHTML)
  const EMOJI_CATS=[
    ['Hype',['🔥','🎉','🙌','💯','⚡','🚀','🤩','💥','🥳','👑','🍾','🎆']],
    ['Music',['🎧','🎵','🎶','🎸','🥁','🎹','🎤','🔊','💿','🕺','💃','📻']],
    ['Love',['❤️','😍','💖','🥰','🥹','🫶','💋','🌹','✨','💫','⭐','🤍']],
    ['Mood',['👏','😎','🤯','😭','😂','🫡','🤝','👌','😮','🫠','🫶','🙏']],
  ];
  const rxPop=$('rxPop');
  EMOJI_CATS.forEach(([cat,list])=>{
    const h=document.createElement('div');h.className='rx-cat';h.textContent=cat;rxPop.appendChild(h);
    const g=document.createElement('div');g.className='rx-grid';
    list.forEach(em=>{
      const b=document.createElement('button');b.type='button';b.textContent=em;b.setAttribute('aria-label',em);
      b.onclick=()=>{sendReaction(em);rxPop.classList.add('hide');};
      g.appendChild(b);
    });
    rxPop.appendChild(g);
  });

  const guestId=loadOrCreateGuestId();
  let key=null,ws=null,pingT=null,joined=false,sessionToken='',myRole='guest',activeTab='queue';
  let liveOn=false,manualYtMode=false,activeYtId='',activeYtTrackKey='',lastYtTime=0,lastYtTimeAt=0,lastSyncSeekAt=0,lastPlaySent=null;
  let srcFilter='all',ownerId='host',activePlaylistId=null,libOffset=0,libHasMore=false,catalog=[],searchMode=false;
  let state={is_enabled:true,control_mode:'owner',now_playing:null,requests:[],guests:[],shared_playlists:[],user_libraries:{},co_djs:[],pending_approvals:{},is_playing:false,position_sec:0,pos_ts:0};
  const artCache=new Map(),requestedArt=new Set(),pending=new Map();

  const toB64=u8=>btoa(String.fromCharCode(...u8)).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/g,'');
  const fromB64=s=>{const p=s.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((s.length+3)%4);const b=atob(p);const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
  async function deriveKey(c,s){const e=new TextEncoder();const ikm=await crypto.subtle.importKey('raw',e.encode(c.toUpperCase()+':'+s),'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:e.encode('aria-listen-hub-e2ee-v1'),info:e.encode('room-envelope')},ikm,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
  async function hashChan(c,s){const buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('aria-relay-channel-v1:'+c.toUpperCase()+':'+s));return Array.from(new Uint8Array(buf)).slice(0,16).map(b=>b.toString(16).padStart(2,'0')).join('');}
  async function sendEnv(obj){if(!ws||ws.readyState!==1||!key)return false;const iv=new Uint8Array(12);crypto.getRandomValues(iv);const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify({...obj,ts:Date.now()}))));ws.send(JSON.stringify({v:1,iv:toB64(iv),ct:toB64(ct)}));return true;}
  function rpc(op,payload,timeout=8000){return new Promise(res=>{const id='r_'+randHex(6);const t=setTimeout(()=>{pending.delete(id);res(null);},timeout);pending.set(id,v=>{clearTimeout(t);res(v);});sendEnv({op,rpc_id:id,guest_id:guestId,session_token:sessionToken,...(payload||{})});});}
  function burst(em,sender){
    if(typeof em!=='string'||em.length>12)return;
    const el=document.createElement('div');el.className='burst';el.style.left=(36+Math.random()*28)+'%';
    const eEl=document.createElement('span');eEl.className='burst-em';eEl.textContent=em;el.appendChild(eEl);
    if(sender){const nEl=document.createElement('span');nEl.className='burst-nm';nEl.textContent=String(sender).slice(0,20);el.appendChild(nEl);}
    document.body.appendChild(el);setTimeout(()=>el.remove(),1950);
  }
  function sendReaction(em){burst(em,$('nameInput').value.trim()||'You');sendEnv({op:'reaction',emoji:em,guest_name:$('nameInput').value.trim()||'Guest',combo:1});}
  function syncYt(cmd,args){const fr=$('ytFrame');if(!fr||!fr.contentWindow||!activeYtId)return;try{fr.contentWindow.postMessage(JSON.stringify({event:'command',func:cmd,args:args||[]}),'https://www.youtube-nocookie.com');}catch{}}
  // Track actual YouTube iframe playback position for drift-gated Listen Live sync
  window.addEventListener('message',ev=>{
    if(ev.origin!=='https://www.youtube-nocookie.com')return;
    try{
      const data=typeof ev.data==='string'?JSON.parse(ev.data):ev.data;
      if(data?.event==='infoDelivery'&&data.info&&typeof data.info.currentTime==='number'){
        lastYtTime=data.info.currentTime;lastYtTimeAt=Date.now();
      }
    }catch{}
  });
  const artOf=t=>{if(!t)return'';const yid=safeYtId(t.youtube_id||t.videoId||t.video_id);if(yid)return'https://i.ytimg.com/vi/'+yid+'/hqdefault.jpg';const a=safeArtUrl(t.art_url||t.artwork_url||'');if(a)return a;const uid=String(t.song_uid||t.id||'');return safeArtUrl(artCache.get(uid)||'');};
  const livePos=()=>{const np=state.now_playing;const base=Number(state.position_sec||np?.position||0);const el=state.is_playing?Math.max(0,(Date.now()-(state.pos_ts||Date.now()))/1000):0;const dur=Number(np?.duration||0);return dur>0?Math.min(dur,base+el):base+el;};
  const isCoDj=()=>myRole==='co_dj'||(Array.isArray(state.co_djs)&&state.co_djs.includes(guestId));
  const canControlTransport=()=>isCoDj()||state.control_mode==='everyone'||state.control_mode==='open';
  const trackKey=t=>String(t?.song_uid||'')+'|'+String(t?.title||'')+'|'+String(t?.artist||'');

  function openEmbeddedYt(yid,label,startSec,isManual){
    const clean=safeYtId(yid);
    if(!clean){showToast('No YouTube stream found for this track');return;}
    manualYtMode=Boolean(isManual);
    activeYtId=clean;lastYtTime=Number(startSec||0);lastYtTimeAt=Date.now();lastSyncSeekAt=Date.now();lastPlaySent=null;
    $('ytWrap').classList.remove('hide');
    const safeOrigin=encodeURIComponent(location.origin||'https://www.youtube-nocookie.com');
    const fr=$('ytFrame');
    fr.onload=()=>{try{fr.contentWindow?.postMessage(JSON.stringify({event:'listening',id:'aria_yt'}),'https://www.youtube-nocookie.com');}catch{}};
    fr.src='https://www.youtube-nocookie.com/embed/'+clean+'?enablejsapi=1&autoplay=1&playsinline=1&controls=1&rel=0&origin='+safeOrigin+'&start='+Math.max(0,Math.floor(startSec||0));
    $('unlockAudioBtn').classList.remove('hide');
    $('resyncLiveBtn').classList.toggle('hide',!liveOn&&!manualYtMode);
    $('liveSyncHint').textContent=isManual?('Playing independently: '+String(label||'Track')):('Synced to host at '+fmt(startSec||0));
  }

  async function playTrackOnYt(t,isManual){
    if(!t)return;
    let yid=safeYtId(t.youtube_id||t.videoId||t.video_id);
    if(!yid){
      $('liveSyncHint').textContent='Searching YouTube...';
      const r=await rpc('resolve_yt_stream',{title:String(t.title||''),artist:String(t.artist||'')},9000);
      yid=safeYtId(r?.youtube_id);
    }
    if(!yid){
      if(isManual)showToast('No YouTube video found for "'+String(t.title||'track')+'"');
      else $('liveSyncHint').textContent='No YouTube match for this track — use ▶ Play on YT';
      return;
    }
    if(isManual){activeYtTrackKey='manual:'+trackKey(t);openEmbeddedYt(yid,t.title,0,true);}
    else{activeYtTrackKey=trackKey(t);openEmbeddedYt(yid,t.title,livePos(),false);}
  }

  async function fetchMissingArt(tracks){
    const need=tracks.filter(t=>!artOf(t)&&t.song_uid&&!requestedArt.has(String(t.song_uid))).map(t=>String(t.song_uid));
    for(let i=0;i<Math.min(need.length,24);i+=6){
      const batch=need.slice(i,i+6);batch.forEach(u=>requestedArt.add(u));
      rpc('get_track_art',{song_uids:batch},6000).then(res=>{
        if(res?.art&&typeof res.art==='object'){
          Object.entries(res.art).forEach(([k,v])=>{const sv=safeArtUrl(v);if(sv)artCache.set(String(k),sv);});
          renderCatalog();renderNowPlaying();renderQueue();
        }
      });
    }
  }

  function renderRoleUI(){
    const codj=isCoDj();
    $('roleBadge').classList.toggle('hide',!codj);
    if(!codj)$('codjBanner').classList.add('hide');
    $('codjControls').classList.toggle('hide',!canControlTransport());
    renderPeople();
    renderQueue();
  }
  $('codjBannerDismiss').onclick=()=>$('codjBanner').classList.add('hide');

  function renderNowPlaying(){
    const np=state.now_playing;
    $('npTitle').textContent=np?.title||'Nothing playing yet';
    $('npArtist').textContent=np?.artist||'Host will start the music shortly';
    $('npStatusText').textContent=np?(state.is_playing?'Playing':'Paused'):'Waiting';
    $('npEq').classList.toggle('paused',!(np&&state.is_playing));
    const art=artOf(np);
    setImg($('npArtBox'),art,'🎵');
    $('bgBlur').style.backgroundImage=art?('url('+JSON.stringify(art)+')'):'none';
    $('resyncLiveBtn').classList.toggle('hide',!(liveOn||manualYtMode)||!np);
    if(liveOn&&!manualYtMode&&np){
      const tk=trackKey(np);
      const hostPos=livePos();
      if(tk!==activeYtTrackKey){
        activeYtTrackKey=tk;
        const yid=safeYtId(np.youtube_id);
        if(yid){openEmbeddedYt(yid,np.title,hostPos,false);}
        else{
          // Clear previous song's stream while resolving new track
          activeYtId='';$('ytFrame').src='about:blank';$('ytWrap').classList.remove('hide');$('liveSyncHint').textContent='Matching host track on YouTube...';
          playTrackOnYt(np,false);
        }
      }else if(activeYtId){
        // Drift-gated sync: avoid stuttering iframe on every 5s tick!
        const estGuest=lastYtTime+(state.is_playing?Math.max(0,(Date.now()-lastYtTimeAt)/1000):0);
        const drift=Math.abs(hostPos-estGuest);
        if(lastPlaySent!==state.is_playing){
          lastPlaySent=state.is_playing;
          syncYt(state.is_playing?'playVideo':'pauseVideo');
        }
        if(drift>3.0&&(Date.now()-lastSyncSeekAt)>4500){
          lastSyncSeekAt=Date.now();lastYtTime=hostPos;lastYtTimeAt=Date.now();
          syncYt('seekTo',[Math.floor(hostPos),true]);
          $('liveSyncHint').textContent='Re-synced at '+fmt(hostPos);
        }else{
          $('liveSyncHint').textContent=state.is_playing?('Locked to host ('+drift.toFixed(1)+'s drift)'):'Host paused';
        }
      }
    }
  }

  function renderPeople(){
    const guests=Array.isArray(state.guests)?state.guests:[];
    $('guestCount').textContent=guests.length+' online';
    const box=$('peopleList');box.textContent='';
    if(!guests.length){const d=document.createElement('div');d.className='mut';d.textContent='No guests connected yet';box.appendChild(d);}
    else{
      guests.forEach(g=>{
        const row=document.createElement('div');row.className='guest-pill';
        const av=document.createElement('div');av.className='av';av.textContent=String(g.guest_name||'?')[0].toUpperCase();
        const nmWrap=document.createElement('div');nmWrap.style.cssText='flex:1;min-width:0';
        const nm=document.createElement('div');nm.className='trunc';nm.style.cssText='font-weight:700';nm.textContent=String(g.guest_name||'Guest')+(g.guest_id===guestId?' (You)':'');
        const meta=document.createElement('div');meta.className='mut';meta.style.fontSize='10.5px';meta.textContent=(Number(g.request_count)||0)+' requests';
        nmWrap.append(nm,meta);
        row.append(av,nmWrap);
        if(g.role==='co_dj'||(Array.isArray(state.co_djs)&&state.co_djs.includes(g.guest_id))){
          const b=document.createElement('span');b.className='badge codj';b.textContent='Co-DJ';row.appendChild(b);
        }
        box.appendChild(row);
      });
    }
    // Pending approvals panel visible to Co-DJs (Co-DJs can admit waiting/kicked guests, never remove bans)
    const pMap=(state.pending_approvals&&typeof state.pending_approvals==='object')?state.pending_approvals:{};
    const pEntries=Object.entries(pMap);
    const showPending=isCoDj()&&pEntries.length>0;
    $('pendingBox').classList.toggle('hide',!showPending);
    if(showPending){
      $('pendingCount').textContent=String(pEntries.length);
      const pList=$('pendingList');pList.textContent='';
      pEntries.forEach(([gid,info])=>{
        const card=document.createElement('div');card.className='pend-card';
        const top=document.createElement('div');top.style.fontWeight='700';top.textContent=String(info?.guest_name||gid);
        const sub=document.createElement('div');sub.className='mut';sub.style.fontSize='10.5px';sub.textContent=String(info?.reason||'Waiting for approval');
        const acts=document.createElement('div');acts.className='row';
        const ok=document.createElement('button');ok.type='button';ok.className='btn btn-xs btn-pri';ok.textContent='Admit';
        ok.onclick=()=>sendEnv({op:'admit_guest',guest_id:guestId,session_token:sessionToken,target_guest_id:gid,allow:true});
        const no=document.createElement('button');no.type='button';no.className='btn btn-xs btn-danger';no.textContent='Decline';
        no.onclick=()=>sendEnv({op:'admit_guest',guest_id:guestId,session_token:sessionToken,target_guest_id:gid,allow:false});
        acts.append(ok,no);card.append(top,sub,acts);pList.appendChild(card);
      });
    }
  }

  function renderQueue(){
    const reqs=Array.isArray(state.requests)?state.requests:[];
    const codj=isCoDj();
    const qBox=$('queueList');qBox.textContent='';
    if(!reqs.length){const d=document.createElement('div');d.className='mut';d.textContent='Queue is empty — request a song from Room Library or Search!';qBox.appendChild(d);}
    else{
      reqs.forEach(r=>{
        const s=r.song||r;const art=artOf(s);
        const item=document.createElement('div');item.className='item';
        const th=document.createElement('div');th.className='thumb-sm';setImg(th,art,'🎵');
        const info=document.createElement('div');info.style.cssText='min-width:0;flex:1';
        const ti=document.createElement('div');ti.className='trunc';ti.style.cssText='font-size:13px;font-weight:700';ti.textContent=String(r.title||s.title||'');
        const sub=document.createElement('div');sub.className='mut trunc';sub.textContent=String(r.artist||s.artist||'')+' · '+String(r.guest_name||'Guest')+(r.approved?' · Approved':'')+(r.match_status==='local_offline'?' · Offline Match':'');
        info.append(ti,sub);
        const acts=document.createElement('div');acts.className='row wrap';acts.style.gap='5px';
        const playB=document.createElement('button');playB.type='button';playB.className='btn btn-xs btn-cyan';playB.textContent='▶';playB.title='Play on Embedded YT';
        playB.onclick=()=>playTrackOnYt(s,true);
        const vb=document.createElement('button');vb.type='button';vb.className='btn btn-xs';vb.textContent='▲ '+(Number(r.votes)||1);
        vb.onclick=()=>sendEnv({op:'vote',req_id:String(r.id||''),guest_id:guestId,guest_name:$('nameInput').value.trim()||'Guest'});
        acts.append(playB,vb);
        if(codj){
          if(!r.approved&&r.status!=='auto_added'){
            const ab=document.createElement('button');ab.type='button';ab.className='btn btn-xs btn-pri';ab.textContent='✓';ab.title='Approve request';
            ab.onclick=()=>sendEnv({op:'approve_request',req_id:String(r.id||''),guest_id:guestId,session_token:sessionToken});
            acts.appendChild(ab);
          }
          const rb=document.createElement('button');rb.type='button';rb.className='btn btn-xs btn-danger';rb.textContent='✕';rb.title='Remove request';
          rb.onclick=()=>sendEnv({op:'remove_request',req_id:String(r.id||''),guest_id:guestId,session_token:sessionToken});
          acts.appendChild(rb);
        }
        item.append(th,info,acts);qBox.appendChild(item);
      });
    }
    const mine=reqs.filter(r=>r.guest_id===guestId);
    const mBox=$('myReqList');mBox.textContent='';
    if(!mine.length){const d=document.createElement('div');d.className='mut';d.textContent="You haven't requested any songs yet.";mBox.appendChild(d);}
    else{
      mine.forEach(r=>{
        const item=document.createElement('div');item.className='item';
        const info=document.createElement('div');info.style.cssText='min-width:0;flex:1';
        const ti=document.createElement('div');ti.className='trunc';ti.style.cssText='font-size:13px;font-weight:700';ti.textContent=String(r.title||'');
        const sub=document.createElement('div');sub.className='mut';sub.textContent=String(r.artist||'')+' · '+String(r.status||'pending');
        info.append(ti,sub);
        const db=document.createElement('button');db.type='button';db.className='btn btn-sm';db.textContent='Withdraw';
        db.onclick=()=>sendEnv({op:'withdraw_request',req_id:String(r.id||''),guest_id:guestId});
        item.append(info,db);mBox.appendChild(item);
      });
    }
  }

  function renderCatalog(){
    const libs=state.user_libraries||{};
    const mBox=$('memberChips');mBox.textContent='';
    Object.entries(libs).forEach(([id,info])=>{
      const b=document.createElement('button');b.type='button';b.className='chip'+(ownerId===id&&!activePlaylistId?' active':'');
      b.textContent=String(info?.owner_name||id)+' ('+(Number(info?.track_count)||0)+')';
      b.onclick=()=>{ownerId=id;activePlaylistId=null;libOffset=0;searchMode=false;loadCatalog(false);};
      mBox.appendChild(b);
    });
    const pls=Array.isArray(state.shared_playlists)?state.shared_playlists:[];
    const pBox=$('playlistsRow');pBox.textContent='';
    pls.slice(0,20).forEach(p=>{
      const pid=String(p.playlist_id??p.id??'');
      const b=document.createElement('button');b.type='button';b.className='chip'+(activePlaylistId===pid?' active':'');
      b.textContent='📋 '+String(p.playlist_name||'Playlist')+' ('+(Number(p.song_count)||0)+')';
      b.onclick=()=>loadPlaylistTracks(pid,String(p.playlist_name||'Playlist'));
      pBox.appendChild(b);
    });
    $('activeFilterRow').classList.toggle('hide',!activePlaylistId);
    const grid=$('catalogGrid');grid.textContent='';
    if(!catalog.length){const d=document.createElement('div');d.className='mut';d.textContent=searchMode?'No matching tracks found in host library or YouTube Music.':'No tracks loaded yet — tap ↻ Sync or try searching.';grid.appendChild(d);}
    else{
      catalog.forEach(t=>{
        const card=document.createElement('div');card.className='tcard';
        const th=document.createElement('div');th.className='thumb';setImg(th,artOf(t),'🎵');
        const ti=document.createElement('div');ti.className='trunc';ti.style.cssText='font-size:12px;font-weight:700';ti.textContent=String(t.title||'Untitled');
        const ar=document.createElement('div');ar.className='mut trunc';ar.style.fontSize='11px';ar.textContent=String(t.artist||'');
        const btns=document.createElement('div');btns.className='row';btns.style.gap='4px';
        const add=document.createElement('button');add.type='button';add.className='btn btn-xs btn-pri';add.style.flex='1';add.textContent='+ Req';
        add.onclick=()=>requestTrack(t,add);
        const py=document.createElement('button');py.type='button';py.className='btn btn-xs btn-cyan';py.textContent='▶';py.title='Play on Embedded YT';
        py.onclick=()=>playTrackOnYt(t,true);
        btns.append(add,py);
        card.append(th,ti,ar,btns);grid.appendChild(card);
      });
    }
    $('loadMoreBtn').classList.toggle('hide',!libHasMore||searchMode||Boolean(activePlaylistId));
  }

  async function loadSharedPlaylists(){
    if(!joined)return;
    const res=await rpc('get_shared_playlists',{},7000);
    if(Array.isArray(res?.playlists)){state.shared_playlists=res.playlists;renderCatalog();}
  }

  async function loadPlaylistTracks(pid,name){
    if(!joined||!pid)return;
    activePlaylistId=pid;searchMode=false;libHasMore=false;
    $('activePlaylistLabel').textContent='Playlist: '+name;
    $('activeFilterRow').classList.remove('hide');
    $('catalogGrid').textContent='';const ld=document.createElement('div');ld.className='mut';ld.textContent='Loading playlist...';$('catalogGrid').appendChild(ld);
    const res=await rpc('get_playlist_tracks',{playlist_id:pid},9000);
    const tracks=Array.isArray(res?.tracks)?res.tracks:[];
    catalog=tracks;renderCatalog();fetchMissingArt(tracks);
  }

  async function requestTrack(t,btn){
    if(btn){btn.textContent='Sent ✓';btn.disabled=true;}
    await sendEnv({op:'request_song',guest_id:guestId,session_token:sessionToken,guest_name:$('nameInput').value.trim()||'Guest',song:{song_uid:String(t.song_uid||''),title:String(t.title||''),artist:String(t.artist||t.channel||''),youtube_id:safeYtId(t.videoId||t.video_id||t.youtube_id),artwork_url:artOf(t),duration:Number(t.duration_sec||t.duration||0),source:t.source||'local'}});
  }

  async function loadCatalog(append){
    if(!joined)return;
    if(!append){libOffset=0;$('catalogGrid').textContent='';const d=document.createElement('div');d.className='mut';d.textContent='Loading library...';$('catalogGrid').appendChild(d);}
    const res=await rpc('get_user_library',{owner_id:ownerId,offset:libOffset,limit:30,q:$('libSearchInput').value.trim()},9000);
    const tracks=Array.isArray(res?.tracks)?res.tracks:[];
    catalog=append?[...catalog,...tracks]:tracks;
    libOffset=append?libOffset+tracks.length:tracks.length;
    libHasMore=Boolean(res?.has_more);
    renderCatalog();fetchMissingArt(tracks);
  }

  async function runSearch(q,target){
    q=String(q||'').trim();if(!q)return;
    if(!joined){showToast('Join the room first to search');return;}
    if(target==='quick'){$('quickSearchResults').classList.remove('hide');$('quickSearchResults').textContent='';const ld=document.createElement('div');ld.className='mut';ld.textContent='Searching...';$('quickSearchResults').appendChild(ld);}
    else{activePlaylistId=null;$('activeFilterRow').classList.add('hide');$('catalogGrid').textContent='';const ld=document.createElement('div');ld.className='mut';ld.textContent='Searching...';$('catalogGrid').appendChild(ld);}
    const res=await rpc('browse_songs',{q,source:target==='quick'?'all':srcFilter,limit:24,offset:0},9500);
    const tracks=Array.isArray(res?.songs)?res.songs:(Array.isArray(res?.results)?res.results:[]);
    if(target==='quick'){
      const box=$('quickSearchResults');box.textContent='';
      if(!tracks.length){const d=document.createElement('div');d.className='mut';d.textContent='No results found';box.appendChild(d);return;}
      tracks.forEach(t=>{
        const item=document.createElement('div');item.className='item';
        const th=document.createElement('div');th.className='thumb-sm';setImg(th,artOf(t),'🎵');
        const info=document.createElement('div');info.style.cssText='min-width:0;flex:1';
        const ti=document.createElement('div');ti.className='trunc';ti.style.cssText='font-size:13px;font-weight:700';ti.textContent=String(t.title||'');
        const sub=document.createElement('div');sub.className='mut trunc';sub.textContent=String(t.artist||'')+' · '+(t.source==='ytm'?'YouTube Music':'Host Local');
        info.append(ti,sub);
        const acts=document.createElement('div');acts.className='row';acts.style.gap='4px';
        const py=document.createElement('button');py.type='button';py.className='btn btn-xs btn-cyan';py.textContent='▶';py.onclick=()=>playTrackOnYt(t,true);
        const b=document.createElement('button');b.type='button';b.className='btn btn-xs btn-pri';b.textContent='+ Req';b.onclick=()=>requestTrack(t,b);
        acts.append(py,b);item.append(th,info,acts);box.appendChild(item);
      });
      fetchMissingArt(tracks);
    }else{
      searchMode=true;catalog=tracks;libHasMore=false;renderCatalog();fetchMissingArt(tracks);
    }
  }

  const clearRoomState=(reason,hardBlocked)=>{
    joined=false;liveOn=false;manualYtMode=false;activeYtId='';activeYtTrackKey='';sessionToken='';myRole='guest';activePlaylistId=null;
    $('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('toggleLiveBtn').classList.add('hide');$('resyncLiveBtn').classList.add('hide');
    state={is_enabled:false,control_mode:'owner',now_playing:null,requests:[],guests:[],shared_playlists:[],user_libraries:{},co_djs:[],pending_approvals:{},is_playing:false,position_sec:0,pos_ts:0};
    catalog=[];renderNowPlaying();renderRoleUI();renderCatalog();
    setStatus(hardBlocked?'Blocked':'Closed','closed');
    $('closedText').textContent=String(reason||'Host ended this Listen Hub session.');
    $('reconnectBtn').classList.toggle('hide',Boolean(hardBlocked));
    $('closedBanner').classList.remove('hide');
  };

  const applyMobileView=view=>{
    const isMob=window.innerWidth<=900;
    document.querySelectorAll('[data-mob]').forEach(el=>el.classList.toggle('active',el.dataset.mob===view));
    if(!isMob){$('centerPane').classList.remove('mob-pane-hidden');$('rightPane').classList.remove('mob-pane-hidden');return;}
    if(view==='people'){$('centerPane').classList.add('mob-pane-hidden');$('rightPane').classList.remove('mob-pane-hidden');}
    else{$('rightPane').classList.add('mob-pane-hidden');$('centerPane').classList.remove('mob-pane-hidden');switchTab(view);}
  };

  const switchTab=tab=>{
    activeTab=tab;
    document.querySelectorAll('[data-tab]').forEach(el=>el.classList.toggle('active',el.dataset.tab===tab));
    $('tabQueue').classList.toggle('hide',tab!=='queue');
    $('tabLibrary').classList.toggle('hide',tab!=='library');
    $('tabMine').classList.toggle('hide',tab!=='mine');
    if(tab==='library'&&joined){if(!state.shared_playlists?.length)loadSharedPlaylists();if(catalog.length===0&&!activePlaylistId)loadCatalog(false);}
  };
  document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{switchTab(b.dataset.tab);if(window.innerWidth<=900)applyMobileView(b.dataset.tab);});
  document.querySelectorAll('[data-mob]').forEach(b=>b.onclick=()=>applyMobileView(b.dataset.mob));
  window.addEventListener('resize',()=>{if(window.innerWidth>900){$('centerPane').classList.remove('mob-pane-hidden');$('rightPane').classList.remove('mob-pane-hidden');}});
  $('sourceChips').querySelectorAll('[data-src]').forEach(b=>b.onclick=()=>{srcFilter=b.dataset.src;$('sourceChips').querySelectorAll('[data-src]').forEach(x=>x.classList.toggle('active',x===b));const q=$('libSearchInput').value.trim();if(q)runSearch(q,'lib');else{activePlaylistId=null;searchMode=false;loadCatalog(false);}});
  $('clearPlaylistBtn').onclick=()=>{activePlaylistId=null;searchMode=false;loadCatalog(false);};
  $('quickSearchBtn').onclick=()=>runSearch($('quickSearchInput').value,'quick');
  $('quickSearchInput').onkeydown=e=>{if(e.key==='Enter')runSearch($('quickSearchInput').value,'quick');};
  $('libSearchBtn').onclick=()=>{const q=$('libSearchInput').value.trim();if(q)runSearch(q,'lib');else{activePlaylistId=null;searchMode=false;loadCatalog(false);}};
  $('libSearchInput').onkeydown=e=>{if(e.key==='Enter')$('libSearchBtn').onclick();};
  $('loadMoreBtn').onclick=()=>loadCatalog(true);
  $('refreshBtn').onclick=()=>{sendEnv({op:'state_pull'});if(activeTab==='library'){loadSharedPlaylists();loadCatalog(false);}};
  $('rxBar').querySelectorAll('[data-e]').forEach(b=>b.onclick=()=>sendReaction(b.dataset.e));
  $('rxMoreBtn').onclick=e=>{e.stopPropagation();rxPop.classList.toggle('hide');};
  document.addEventListener('click',e=>{if(!rxPop.contains(e.target)&&e.target!==$('rxMoreBtn'))rxPop.classList.add('hide');});
  $('playNpYtBtn').onclick=()=>playTrackOnYt(state.now_playing,true);
  $('resyncLiveBtn').onclick=()=>{manualYtMode=false;liveOn=true;activeYtTrackKey='';$('toggleLiveBtn').classList.add('btn-live-on');$('toggleLiveBtn').textContent='Live: On';renderNowPlaying();};
  $('closeYtBtn').onclick=()=>{manualYtMode=false;activeYtId='';activeYtTrackKey='';lastPlaySent=null;$('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('unlockAudioBtn').classList.add('hide');};
  $('toggleLiveBtn').onclick=()=>{manualYtMode=false;liveOn=!liveOn;$('toggleLiveBtn').classList.toggle('btn-live-on',liveOn);$('toggleLiveBtn').textContent=liveOn?'Live: On':'Listen Live';if(!liveOn){activeYtId='';activeYtTrackKey='';$('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('unlockAudioBtn').classList.add('hide');$('resyncLiveBtn').classList.add('hide');}else renderNowPlaying();};
  $('unlockAudioBtn').onclick=()=>{syncYt('unMute');syncYt('playVideo');$('unlockAudioBtn').classList.add('hide');};
  $('reconnectBtn').onclick=()=>{$('closedBanner').classList.add('hide');$('joinCard').classList.remove('hide');$('roomArea').classList.add('hide');$('joinBtn').disabled=false;$('joinBtn').textContent='Join Room';};

  // Co-DJ / Everyone transport commands
  $('ctlPrev').onclick=()=>sendEnv({op:'playback_control',guest_id:guestId,session_token:sessionToken,action:'prev'});
  $('ctlPlay').onclick=()=>sendEnv({op:'playback_control',guest_id:guestId,session_token:sessionToken,action:state.is_playing?'pause':'play'});
  $('ctlNext').onclick=()=>sendEnv({op:'playback_control',guest_id:guestId,session_token:sessionToken,action:'next'});
  $('ctlMute').onclick=()=>sendEnv({op:'playback_control',guest_id:guestId,session_token:sessionToken,action:'mute',muted:!Boolean(state.muted)});
  $('ctlVol').oninput=e=>sendEnv({op:'playback_control',guest_id:guestId,session_token:sessionToken,action:'volume',volume:Math.max(0,Math.min(1,Number(e.target.value)/100))});

  setInterval(()=>{const np=state.now_playing;const dur=Number(np?.duration||0);const pos=livePos();$('npClock').textContent=fmt(pos)+' / '+fmt(dur);if(dur>0)$('npBar').style.width=Math.min(100,Math.max(0,(pos/dur)*100))+'%';},500);

  let joinTimeoutT=null;
  const showExpiredState=msg=>{
    if(joinTimeoutT){clearTimeout(joinTimeoutT);joinTimeoutT=null;}
    if(pingT){clearInterval(pingT);pingT=null;}
    if(ws){try{ws.close(1000,'expired');}catch{}ws=null;}
    joined=false;setStatus('Ended','warn');
    $('joinCard').classList.add('hide');$('roomArea').classList.add('hide');$('toggleLiveBtn').classList.add('hide');
    $('closedText').textContent=msg||'This party room has expired or ended.';
    $('closedBanner').classList.remove('hide');
    $('joinBtn').textContent='Join Room';$('joinBtn').disabled=false;
  };
  // Preflight check on load so expired links never show the default Join form.
  (async()=>{
    if(!code||!secret)return;
    try{
      const httpBase=relayWs.replace(/^wss:\\/\\//i,'https://').replace(/^ws:\\/\\//i,'http://');
      const ch=await hashChan(code,secret);
      const r=await fetch(httpBase+'/relay/'+ch+'/preview');
      if(!r.ok){showExpiredState('This party room has expired or the host has left.');return;}
      const d=await r.json().catch(()=>null);
      if(d&&d.hostConnected===false){showExpiredState('This party room has expired or the host has left.');}
    }catch{}
  })();

  $('joinBtn').onclick=async()=>{
    const name=$('nameInput').value.trim()||'Guest';
    code=$('roomInput').value.trim().toUpperCase().replace(/[^A-Z0-9]/g,'').slice(0,12);
    pin=$('pinInput').value.trim();
    if(!code||!secret){$('joinErr').textContent='Missing room code or #k= encryption key. Please open the full invite link.';$('joinErr').classList.remove('hide');return;}
    try{localStorage.setItem('aria_guest_name',name);}catch{}
    sessionStorage.setItem('aria_guest_name',name);
    $('openAppBtn').href=makeAppUrl();
    $('joinErr').classList.add('hide');$('joinBtn').textContent='Connecting...';$('joinBtn').disabled=true;
    if(pingT){clearInterval(pingT);pingT=null;}
    if(joinTimeoutT){clearTimeout(joinTimeoutT);joinTimeoutT=null;}
    if(ws){try{ws.close(1000,'reconnect');}catch{}ws=null;}
    key=await deriveKey(code,secret);
    const chan=await hashChan(code,secret);
    const httpBase=relayWs.replace(/^wss:\\/\\//i,'https://').replace(/^ws:\\/\\//i,'http://');
    try{
      const pre=await fetch(httpBase+'/relay/'+chan+'/preview');
      if(!pre.ok){showExpiredState('This party room has expired or the host has left.');return;}
      const pd=await pre.json().catch(()=>null);
      if(pd&&pd.hostConnected===false){showExpiredState('This party room has expired or the host has left.');return;}
    }catch{}
    ws=new WebSocket(relayWs+'/relay/'+chan);
    const currentWs=ws;
    ws.onopen=()=>{
      if(ws!==currentWs)return;
      setStatus('Connecting…','warn');
      pingT=setInterval(()=>{if(ws&&ws.readyState===1)try{ws.send('ping');}catch{}},45000);
      joinTimeoutT=setTimeout(()=>{if(!joined)showExpiredState('No response from host — this party room has expired.');},8000);
      sendEnv({op:'join_request',guest_id:guestId,device_id:guestId,guest_name:name,pin});
      sendEnv({op:'state_pull'});
    };
    ws.onmessage=async ev=>{
      if(ws!==currentWs||typeof ev.data!=='string'||ev.data==='pong')return;
      try{
        const env=JSON.parse(ev.data);if(!env?.iv||!env?.ct)return;
        const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:fromB64(env.iv)},key,fromB64(env.ct));
        const m=JSON.parse(new TextDecoder().decode(pt));
        if(m.op==='art_batch'&&m.art&&typeof m.art==='object'){
          Object.entries(m.art).forEach(([k,v])=>{const sv=safeArtUrl(v);if(sv)artCache.set(String(k),sv);});
          renderCatalog();renderNowPlaying();renderQueue();return;
        }
        if(m.op==='rpc_response'&&m.rpc_id&&pending.has(m.rpc_id)){pending.get(m.rpc_id)(m.data??null);pending.delete(m.rpc_id);return;}
        if(m.op==='reaction'&&m.emoji){burst(m.emoji,m.guest_name);return;}
        if(m.op==='role_changed'&&String(m.target_guest_id||'')===guestId){
          const prevRole=myRole;
          myRole=String(m.role||'guest');
          if(myRole==='co_dj'&&prevRole!=='co_dj'){
            $('codjBanner').classList.remove('hide');
            try{navigator.vibrate&&navigator.vibrate([18,40,28]);}catch{}
          }else if(myRole!=='co_dj'){
            $('codjBanner').classList.add('hide');
          }
          showToast(myRole==='co_dj'?'You were promoted to Co-DJ! Controls unlocked.':'You are now a Listener');
          renderRoleUI();sendEnv({op:'state_pull'});return;
        }
        if(m.op==='join_result'&&String(m.guest_id||'')===guestId){
          if(m.status==='ok'){
            if(m.session_token)sessionToken=String(m.session_token);
            if(m.role)myRole=String(m.role);
            joined=true;$('closedBanner').classList.add('hide');$('joinCard').classList.add('hide');$('roomArea').classList.remove('hide');$('toggleLiveBtn').classList.remove('hide');
            if(window.innerWidth<=900)applyMobileView('queue');
            sendEnv({op:'state_pull'});
            setTimeout(()=>{loadSharedPlaylists();if(activeTab==='library')loadCatalog(false);},350);
          }
          else if(m.status==='pending_approval'){$('joinErr').textContent=m.kicked?'Kicked previously — waiting for Host or Co-DJ approval to return...':'Waiting for Host or Co-DJ approval...';$('joinErr').classList.remove('hide');}
          else if(m.status==='blocked'){clearRoomState(m.error||'You are blocked from this room. Ask the host to unblock you in Blocked Guests.',true);}
          else{$('joinErr').textContent=String(m.error||'Invalid or missing room PIN');$('joinErr').classList.remove('hide');$('joinBtn').textContent='Join Room';$('joinBtn').disabled=false;}
          return;
        }
        if((m.op==='guest_blocked'||m.op==='guest_kicked'||m.op==='guest_declined'||m.op==='session_revoked')&&(!m.target_guest_id||String(m.target_guest_id)===guestId)){
          const hard=m.op==='guest_blocked'||Boolean(m.blocked);
          clearRoomState(m.reason||(hard?'You have been blocked from this room.':m.op==='guest_kicked'?'You were kicked — ask Host or Co-DJ to allow return.':'Your session expired — please rejoin.'),hard);
          return;
        }
        if(m.op==='room_closed'){clearRoomState(m.reason||'Host ended this Listen Hub session.',false);return;}
        if(m.op==='state_sync'&&m.state){
          if(joinTimeoutT){clearTimeout(joinTimeoutT);joinTimeoutT=null;}
          if(m.state.is_enabled===false){clearRoomState('Host ended this Listen Hub session.',false);return;}
          setStatus('Live · '+code,'');
          const nextRole=(Array.isArray(m.state.co_djs)&&m.state.co_djs.includes(guestId))?'co_dj':(Array.isArray(m.state.guests)?(m.state.guests.find(g=>g.guest_id===guestId)?.role||'guest'):'guest');
          myRole=nextRole;
          const prevNp=state.now_playing;
          state={...state,...m.state,now_playing:(m.state.now_playing!==undefined?m.state.now_playing:prevNp),is_playing:Boolean((m.state.now_playing!==undefined?m.state.now_playing:prevNp)?.is_playing),position_sec:Number((m.state.now_playing!==undefined?m.state.now_playing:prevNp)?.position||0),pos_ts:Number((m.state.now_playing!==undefined?m.state.now_playing:prevNp)?.position_ts||Date.now())};
          if(typeof m.state.volume==='number'&&document.activeElement!==$('ctlVol'))$('ctlVol').value=String(Math.round(m.state.volume*100));
          renderNowPlaying();renderRoleUI();renderQueue();if(catalog.length||activeTab==='library')renderCatalog();
          return;
        }
        if(m.op==='playback_tick'){
          const prevTitle=state.now_playing?.title||'';
          state.is_playing=Boolean(m.is_playing);
          if(typeof m.position==='number')state.position_sec=m.position;
          state.pos_ts=Number(m.position_ts||Date.now());
          if(m.title&&(!state.now_playing||m.title!==prevTitle)){
            const sameSong=Boolean(m.song_uid&&state.now_playing?.song_uid===m.song_uid);
            state.now_playing={
              ...(sameSong?state.now_playing:{}),
              song_uid:String(m.song_uid||(sameSong?state.now_playing?.song_uid:'')||''),
              art_url:m.art_url||m.artwork_url||(sameSong?state.now_playing?.art_url:'')||'',
              title:String(m.title),
              artist:String(m.artist||''),
              youtube_id:safeYtId(m.youtube_id),
              duration:Number(m.duration||0),
            };
          }else if(m.youtube_id&&state.now_playing){state.now_playing.youtube_id=safeYtId(m.youtube_id);}
          renderNowPlaying();
        }
      }catch{}
    };
    ws.onclose=ev=>{if(ws!==currentWs)return;if(pingT){clearInterval(pingT);pingT=null;}if(joinTimeoutT){clearTimeout(joinTimeoutT);joinTimeoutT=null;}if(ev&&ev.code===4000){showExpiredState('Host ended this Listen Hub session.');return;}if(joined)setStatus('Reconnecting','warn');$('joinBtn').textContent='Reconnect';$('joinBtn').disabled=false;};
    ws.onerror=()=>{if(ws!==currentWs)return;$('joinErr').textContent='Could not connect to relay room.';$('joinErr').classList.remove('hide');$('joinBtn').textContent='Join Room';$('joinBtn').disabled=false;};
  };
})();
</script>
</body>
</html>`;
}

export default {
    async fetch(request, env) {
        if (request.method === 'OPTIONS') {
            return new Response(null, { status: 204, headers: CORS_HEADERS });
        }
        const url = new URL(request.url);
        const accept = request.headers.get('Accept') || '';
        if (url.pathname === '/join' || (url.pathname === '/' && accept.includes('text/html'))) {
            const nonce = generateNonce();
            const hostHdr = (request.headers.get('Host') || '').toLowerCase();
            const refHdr = (request.headers.get('Referer') || '').toLowerCase();
            const isCfPreview =
                url.hostname.endsWith('.preview.cloudflarepreviews.com')
                || hostHdr.endsWith('.preview.cloudflarepreviews.com')
                || refHdr.startsWith('https://dash.cloudflare.com/');
            return new Response(renderGuestHtml(nonce), {
                status: 200,
                headers: buildHtmlSecurityHeaders(nonce, isCfPreview),
            });
        }
        const m = url.pathname.match(/^\/relay\/([A-Za-z0-9_-]{8,64})(\/preview)?$/);
        if (!m) {
            return Response.json(
                { status: 'ok', service: 'aria-relay', protocol: 'e2ee-v1', maxMembers: MAX_MEMBERS },
                { status: 200, headers: CORS_HEADERS }
            );
        }
        const roomHash = m[1];
        const id = env.ARIA_ROOMS.idFromName(roomHash);
        const stub = env.ARIA_ROOMS.get(id);
        return stub.fetch(request);
    },
};
