/**
 * Aria Control-Plane Relay — Cloudflare Worker + Durable Object (MIT / Apache-2.0).
 *
 * Clean-room, zero-knowledge relay for standalone phone-to-phone Listen Hub (R775).
 * - Relays ONLY opaque E2E-encrypted envelopes (AES-256-GCM; key derived client-side
 *   from room_code + #k= fragment secret — this Worker NEVER sees track titles, chat,
 *   usernames, or room PINs!).
 * - Zero audio bytes traverse this relay: each client streams independently (local copy
 *   or YouTube Music auto-fallback).
 * - Supports WebSocket hibernation for $0/month Cloudflare free-tier operation.
 * - Hardened /join browser guest app with per-request CSP nonce, strict URL/art/ID
 *   sanitization, Referrer-Policy: no-referrer, and Aria Mobile-grade frosted glass UI.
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
            if (!this.expiresAt || now > this.expiresAt) {
                return Response.json(
                    { status: 'error', code: 'ROOM_NOT_FOUND' },
                    { status: 404, headers: CORS_HEADERS }
                );
            }
            const sockets = this.state.getWebSockets();
            return Response.json(
                {
                    status: 'ok',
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

        const existing = this.state.getWebSockets();
        if (existing.length >= MAX_MEMBERS) {
            return Response.json(
                { status: 'error', code: 'ROOM_FULL', maxMembers: MAX_MEMBERS },
                { status: 429, headers: CORS_HEADERS }
            );
        }

        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        if (!this.createdAt || now > this.expiresAt) {
            this.createdAt = now;
        }
        await this._touchExpiry(now);

        this.state.acceptWebSocket(server);
        return new Response(null, { status: 101, webSocket: client });
    }

    async webSocketMessage(ws, message) {
        if (typeof message !== 'string') return;
        // Measure true UTF-8 byte length (prevents multibyte strings bypassing MAX_MESSAGE_BYTES).
        if (message.length > MAX_MESSAGE_BYTES || UTF8.encode(message).byteLength > MAX_MESSAGE_BYTES) return;
        const now = Date.now();

        // Per-socket burst protection; close abusive sockets after repeated violations.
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

        // Only relay JSON envelope objects with expected E2EE shape (v, iv, ct).
        let parsed;
        try { parsed = JSON.parse(message); } catch { return; }
        if (!parsed || parsed.v !== 1 || typeof parsed.iv !== 'string' || typeof parsed.ct !== 'string') return;
        if (parsed.iv.length > 64 || parsed.ct.length > MAX_MESSAGE_BYTES) return;

        if (now - this.lastStoredAt > 30 * 60 * 1000) {
            await this._touchExpiry(now);
        } else {
            this.expiresAt = now + ROOM_TTL_MS;
        }
        // Broadcast opaque E2E-encrypted envelope to all other peers in room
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

    async webSocketClose(ws) {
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
    --glass-strong:rgba(11,14,22,.82);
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
  /* Dynamic blurred album-art backdrop + anti-banding dither (Aria Mobile signature look) */
  #bgBlur{position:fixed;inset:-48px;background-size:cover;background-position:center;filter:blur(58px) saturate(175%) brightness(.34);opacity:.65;transition:background-image .7s ease,opacity .5s ease;pointer-events:none;z-index:0;transform:scale(1.06)}
  #bgWash{position:fixed;inset:0;background:radial-gradient(circle at 12% -6%,rgba(46,233,107,.16),transparent 42%),radial-gradient(circle at 88% 4%,rgba(34,211,238,.12),transparent 44%),radial-gradient(circle at 50% 110%,rgba(46,233,107,.08),transparent 46%),linear-gradient(180deg,rgba(6,8,13,.40) 0%,rgba(6,8,13,.88) 100%);pointer-events:none;z-index:1}
  #bgDither{position:fixed;inset:0;pointer-events:none;z-index:1;opacity:.018;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='120'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='120' height='120' filter='url(%23n)' opacity='1'/%3E%3C/svg%3E")}
  .shell{position:relative;z-index:2;min-height:100dvh;display:flex;flex-direction:column}
  header{position:sticky;top:0;z-index:30;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:calc(11px + env(safe-area-inset-top,0px)) max(16px,env(safe-area-inset-right,0px)) 11px max(16px,env(safe-area-inset-left,0px));background:rgba(8,11,17,.64);backdrop-filter:blur(26px) saturate(165%);-webkit-backdrop-filter:blur(26px) saturate(165%);border-bottom:1px solid var(--line);box-shadow:inset 0 -1px 0 rgba(255,255,255,.04)}
  .brand{display:flex;align-items:center;gap:10px;min-width:0}
  .logo-box{width:34px;height:34px;border-radius:11px;background:linear-gradient(135deg,rgba(46,233,107,.20),rgba(34,211,238,.12));border:1px solid rgba(46,233,107,.30);display:flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 0 18px rgba(46,233,107,.20)}
  .h-title{font-size:15px;font-weight:800;letter-spacing:-.025em;white-space:nowrap}
  .badge{font-size:10px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;padding:3.5px 9px;border-radius:999px;background:rgba(46,233,107,.14);color:var(--pri);border:1px solid rgba(46,233,107,.32);white-space:nowrap;display:inline-flex;align-items:center;gap:5px}
  .badge.closed{background:rgba(251,113,133,.18);color:var(--rose);border-color:rgba(251,113,133,.36)}
  .badge.codj{background:rgba(34,211,238,.18);color:var(--cyan);border-color:rgba(34,211,238,.36)}
  .badge.warn{background:rgba(251,191,36,.16);color:var(--amber);border-color:rgba(251,191,36,.32)}
  .pulse-dot{width:6px;height:6px;border-radius:50%;background:currentColor;box-shadow:0 0 8px currentColor;animation:pulse 1.8s ease-in-out infinite}
  @keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.45;transform:scale(.82)}}
  .h-actions{display:flex;align-items:center;gap:8px}
  .btn{border:1px solid var(--line);background:rgba(255,255,255,.07);color:var(--fg);border-radius:999px;padding:8px 14px;font-size:12px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap;transition:transform .16s var(--spring),background .16s var(--ease),border-color .16s var(--ease),box-shadow .16s var(--ease);box-shadow:inset 0 1px 0 rgba(255,255,255,.08)}
  .btn:hover{background:rgba(255,255,255,.12);border-color:var(--line-hi)}.btn:active{transform:scale(.95)}
  .btn:disabled{opacity:.55;cursor:default;transform:none}
  .btn-pri{background:linear-gradient(135deg,#3cf578,#20d65d);color:#041208;border-color:transparent;box-shadow:inset 0 1px 0 rgba(255,255,255,.45),0 6px 20px -6px rgba(46,233,107,.55)}
  .btn-pri:hover{background:linear-gradient(135deg,#5bf88f,#2ee96b)}
  .btn-live-on{background:rgba(46,233,107,.20);color:var(--pri);border-color:rgba(46,233,107,.48);box-shadow:0 0 16px -4px rgba(46,233,107,.45)}
  .btn-sm{padding:6px 11px;font-size:11px}
  main{flex:1;width:100%;max-width:1280px;margin:0 auto;padding:20px max(18px,env(safe-area-inset-right,0px)) 110px max(18px,env(safe-area-inset-left,0px))}
  .join-wrap{max-width:430px;margin:40px auto;padding:22px}
  .card{background:var(--glass);backdrop-filter:blur(26px) saturate(165%);-webkit-backdrop-filter:blur(26px) saturate(165%);border:1px solid var(--line);border-radius:24px;padding:18px;box-shadow:inset 0 1px 0 rgba(255,255,255,.13),0 24px 54px -20px rgba(0,0,0,.78);animation:fadeUp .34s var(--ease) both}
  @keyframes fadeUp{from{opacity:0;transform:translateY(10px) scale(.99)}to{opacity:1;transform:translateY(0) scale(1)}}
  .grid-main{display:grid;grid-template-columns:minmax(330px,410px) minmax(0,1fr);gap:20px;align-items:start}
  @media(max-width:900px){.grid-main{grid-template-columns:1fr;gap:14px}header{padding:calc(9px + env(safe-area-inset-top,0px)) 12px 9px}main{padding:12px 12px 104px}.hide-sm{display:none!important}.card{border-radius:22px;padding:14px}.join-wrap{margin:20px auto;padding:18px}}
  .col{display:flex;flex-direction:column;gap:14px}.row{display:flex;align-items:center;gap:10px}.between{justify-content:space-between}.wrap{flex-wrap:wrap}
  .mut{color:var(--mut);font-size:12px}.err{color:#fecdd3;font-size:12px;font-weight:600;padding:8px 11px;border-radius:12px;background:rgba(251,113,133,.14);border:1px solid rgba(251,113,133,.32)}
  h1{font-size:22px;margin:0;font-weight:800;letter-spacing:-.03em}h2{font-size:11px;margin:0;font-weight:800;letter-spacing:.09em;text-transform:uppercase;color:rgba(226,232,240,.80)}
  input{width:100%;padding:11px 14px;border-radius:14px;border:1px solid var(--line);background:rgba(4,7,12,.52);color:var(--fg);font-size:13.5px;outline:none;transition:border-color .16s var(--ease),box-shadow .16s var(--ease)}
  input::placeholder{color:rgba(154,168,190,.65)}
  input:focus{border-color:rgba(46,233,107,.55);box-shadow:0 0 0 3px rgba(46,233,107,.14)}
  .hero-art{position:relative;width:100%;aspect-ratio:1/1;max-height:310px;border-radius:20px;background:linear-gradient(145deg,rgba(46,233,107,.10),rgba(34,211,238,.08),rgba(255,255,255,.03));border:1px solid rgba(255,255,255,.14);display:flex;align-items:center;justify-content:center;font-size:52px;overflow:hidden;box-shadow:0 22px 46px -14px rgba(0,0,0,.78),inset 0 1px 0 rgba(255,255,255,.18)}
  .hero-art img{width:100%;height:100%;object-fit:cover;display:block}
  .eq{display:inline-flex;align-items:flex-end;gap:2px;height:12px}
  .eq i{display:block;width:2.5px;height:4px;border-radius:2px;background:currentColor;animation:eq 1.1s ease-in-out infinite}
  .eq i:nth-child(2){animation-delay:.2s}.eq i:nth-child(3){animation-delay:.4s}
  .eq.paused i{animation-play-state:paused;height:4px}
  @keyframes eq{0%,100%{height:3px}50%{height:12px}}
  .prog{height:5px;border-radius:999px;background:rgba(255,255,255,.12);overflow:hidden;margin-top:6px}
  .prog>div{height:100%;background:linear-gradient(90deg,var(--pri),var(--cyan));width:0%;border-radius:999px;transition:width .28s linear;box-shadow:0 0 10px rgba(46,233,107,.55)}
  .rx{display:flex;align-items:center;justify-content:space-between;gap:6px;padding:6px;border-radius:999px;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.09)}
  .rx button{flex:1;font-size:17px;padding:6px 4px;border-radius:999px;border:0;background:transparent;cursor:pointer;transition:transform .16s var(--spring),background .14s}
  .rx button:hover{background:rgba(255,255,255,.10)}.rx button:active{transform:scale(.80)}
  .tabs{display:inline-flex;gap:4px;padding:4px;border-radius:999px;background:rgba(255,255,255,.05);border:1px solid var(--line);overflow-x:auto;max-width:100%;scrollbar-width:none}
  .tabs::-webkit-scrollbar{display:none}
  .tab{border:0;background:transparent;color:var(--mut);font-size:12px;font-weight:700;padding:7px 15px;border-radius:999px;cursor:pointer;white-space:nowrap;transition:all .18s var(--ease)}
  .tab.active{background:rgba(255,255,255,.14);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.22),0 4px 12px -4px rgba(0,0,0,.45)}
  .chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
  .chip{border:1px solid var(--line);background:rgba(255,255,255,.04);color:var(--mut);font-size:11px;font-weight:700;padding:5.5px 12px;border-radius:999px;cursor:pointer;transition:all .15s var(--ease)}
  .chip:hover{color:#fff;background:rgba(255,255,255,.09)}
  .chip.active{background:rgba(46,233,107,.16);border-color:rgba(46,233,107,.45);color:var(--pri)}
  .list{display:flex;flex-direction:column;gap:8px;max-height:520px;overflow-y:auto;padding-right:2px}
  .grid-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(146px,1fr));gap:11px;max-height:560px;overflow-y:auto;padding-right:2px}
  @media(max-width:520px){.grid-cards{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}}
  .tcard{display:flex;flex-direction:column;gap:7px;padding:9px;border-radius:16px;background:var(--glass-soft);border:1px solid rgba(255,255,255,.07);box-shadow:inset 0 1px 0 rgba(255,255,255,.06);transition:transform .18s var(--ease),border-color .16s,background .16s}
  .tcard:hover{background:rgba(255,255,255,.085);border-color:rgba(255,255,255,.16);transform:translateY(-2px)}
  .thumb{width:100%;aspect-ratio:1/1;border-radius:11px;background:linear-gradient(135deg,rgba(46,233,107,.14),rgba(34,211,238,.12));overflow:hidden;display:flex;align-items:center;justify-content:center;font-size:24px;color:rgba(255,255,255,.45);border:1px solid rgba(255,255,255,.06)}
  .thumb img,.thumb-sm img{width:100%;height:100%;object-fit:cover;display:block}
  .thumb-sm{width:48px;height:48px;border-radius:12px;background:rgba(255,255,255,.06);overflow:hidden;flex-shrink:0;display:flex;align-items:center;justify-content:center;font-size:18px;border:1px solid rgba(255,255,255,.10)}
  .item{display:flex;align-items:center;gap:11px;padding:9px 11px;border-radius:16px;background:var(--glass-soft);border:1px solid rgba(255,255,255,.06);box-shadow:inset 0 1px 0 rgba(255,255,255,.05);transition:background .15s,border-color .15s}
  .item:hover{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.12)}
  .trunc{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .guest-pill{display:flex;align-items:center;gap:9px;padding:7px 11px;border-radius:14px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.06);font-size:12.5px}
  .av{width:28px;height:28px;border-radius:50%;background:linear-gradient(135deg,rgba(46,233,107,.28),rgba(34,211,238,.22));border:1px solid rgba(255,255,255,.14);color:#eafff1;font-weight:800;display:flex;align-items:center;justify-content:center;font-size:11px;flex-shrink:0}
  .banner{padding:14px 16px;border-radius:18px;background:rgba(251,113,133,.14);backdrop-filter:blur(18px);border:1px solid rgba(251,113,133,.36);color:#fecdd3;font-size:13px;font-weight:600;display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
  .yt-mini{border-radius:16px;overflow:hidden;border:1px solid var(--line);background:rgba(0,0,0,.62);height:84px;display:flex;align-items:center;gap:11px;padding-right:11px}
  .yt-mini iframe{width:140px;height:84px;border:0;flex-shrink:0}
  /* Signature Aria Mobile floating detached frosted pill navigation dock */
  .mob-nav{display:none;position:fixed;bottom:calc(12px + env(safe-area-inset-bottom,0px));left:50%;transform:translateX(-50%);z-index:35;background:rgba(12,16,24,.78);backdrop-filter:blur(28px) saturate(180%);-webkit-backdrop-filter:blur(28px) saturate(180%);border:1px solid rgba(255,255,255,.14);box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 18px 40px -10px rgba(0,0,0,.85);border-radius:999px;padding:5px;gap:4px}
  @media(max-width:900px){.mob-nav{display:inline-flex}}
  .mob-nav button{border:0;background:transparent;color:var(--mut);font-size:11.5px;font-weight:700;padding:8px 18px;border-radius:999px;cursor:pointer;white-space:nowrap;transition:all .18s var(--ease)}
  .mob-nav button.active{color:#041208;background:linear-gradient(135deg,#3cf578,#20d65d);box-shadow:0 4px 14px -4px rgba(46,233,107,.55)}
  .burst{position:fixed;bottom:92px;left:50%;font-size:30px;pointer-events:none;animation:rise 1.6s var(--ease) forwards;z-index:99;filter:drop-shadow(0 8px 16px rgba(0,0,0,.45))}
  @keyframes rise{0%{opacity:0;transform:translate(-50%,0) scale(.65)}18%{opacity:1;transform:translate(-50%,-24px) scale(1.2)}100%{opacity:0;transform:translate(-50%,-145px) scale(.86)}}
  .hide{display:none!important}
  @media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important}}
  @media(prefers-reduced-transparency:reduce){.card,header,.mob-nav{backdrop-filter:none;-webkit-backdrop-filter:none;background:#111622}}
</style>
</head>
<body>
<div id="bgBlur"></div><div id="bgWash"></div><div id="bgDither"></div>
<div class="shell">
  <header>
    <div class="brand">
      <div class="logo-box" aria-hidden="true">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#2ee96b" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>
      </div>
      <span class="h-title">Aria</span>
      <span id="statusBadge" class="badge"><i class="pulse-dot"></i><span id="statusText">Ready</span></span>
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
      <div class="col">
        <div class="card col">
          <div class="hero-art" id="npArtBox" aria-label="Album artwork">🎵</div>
          <div class="col" style="gap:5px">
            <div class="row between">
              <span class="badge" id="npStatusBadge"><span class="eq paused" id="npEq"><i></i><i></i><i></i></span><span id="npStatusText">Waiting</span></span>
              <span class="mut" id="npClock" style="font-variant-numeric:tabular-nums;font-weight:600">0:00 / 0:00</span>
            </div>
            <div id="npTitle" style="font-size:20px;font-weight:800;letter-spacing:-.025em;line-height:1.2" class="trunc">Nothing playing yet</div>
            <div id="npArtist" class="mut trunc" style="font-size:13px">Host will start the music shortly</div>
            <div class="prog"><div id="npBar"></div></div>
          </div>

          <div id="ytWrap" class="yt-mini hide">
            <iframe id="ytFrame" title="Aria Listen Live Synced Audio" allow="autoplay; encrypted-media" referrerpolicy="strict-origin-when-cross-origin"></iframe>
            <div class="col" style="gap:4px;min-width:0;flex:1">
              <div style="font-size:11.5px;font-weight:800;color:var(--pri)">Synced Stream</div>
              <div class="mut" id="liveSyncHint" style="font-size:11px">Locked to host clock</div>
              <button id="unlockAudioBtn" class="btn btn-sm btn-pri hide" type="button">Tap to Unlock</button>
            </div>
          </div>

          <div class="rx" id="rxBar" aria-label="Send reaction">
            <button type="button" data-e="🔥" aria-label="Fire">🔥</button>
            <button type="button" data-e="❤️" aria-label="Heart">❤️</button>
            <button type="button" data-e="🎉" aria-label="Party">🎉</button>
            <button type="button" data-e="👏" aria-label="Clap">👏</button>
            <button type="button" data-e="🎧" aria-label="Headphones">🎧</button>
            <button type="button" data-e="✨" aria-label="Sparkles">✨</button>
          </div>
        </div>

        <div class="card col">
          <div class="row between">
            <h2>Connected People</h2>
            <span class="mut" id="guestCount">0 online</span>
          </div>
          <div id="peopleList" class="col" style="gap:6px"><div class="mut">No guests yet</div></div>
        </div>
      </div>

      <div class="card col">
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
            <input id="quickSearchInput" placeholder="Search & request any song..." maxlength="120"/>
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
          <div id="catalogGrid" class="grid-cards"><div class="mut">Loading host library...</div></div>
          <button id="loadMoreBtn" class="btn hide" type="button">Load More Tracks</button>
        </div>

        <div id="tabMine" class="col hide">
          <h2>My Requests</h2>
          <div id="myReqList" class="list"><div class="mut">You haven't requested any songs yet.</div></div>
        </div>
      </div>
    </div>
  </main>

  <nav class="mob-nav" id="mobNav" aria-label="Guest navigation">
    <button class="active" data-tab="queue" type="button">Queue</button>
    <button data-tab="library" type="button">Library</button>
    <button data-tab="mine" type="button">Requests</button>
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
      // Only trust same-origin relay host by default to prevent ?relay= WebSocket hijacking.
      if(p.host===location.host&&(p.protocol==='wss:'||(isLocal&&p.protocol==='ws:')))return p.origin;
      return fallback;
    }catch{return fallback;}
  };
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
  const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const qp=new URLSearchParams(location.search);
  const fp=new URLSearchParams((location.hash||'').replace(/^#/,''));
  let code=(qp.get('room')||qp.get('code')||'').toUpperCase().replace(/[^A-Z0-9]/g,'').slice(0,12);
  let secret=fp.get('k')||'';
  let pin=fp.get('p')||'';
  const relayWs=safeRelayWs(qp.get('relay'));
  $('roomInput').value=code;$('pinInput').value=pin;$('nameInput').value=sessionStorage.getItem('aria_guest_name')||'';
  const makeAppUrl=()=>{const s=new URLSearchParams({relay:relayWs});const f=[];if(secret)f.push('k='+encodeURIComponent(secret));if(pin)f.push('p='+encodeURIComponent(pin));return code?'aria://together/'+encodeURIComponent(code)+'?'+s.toString()+(f.length?'#'+f.join('&'):''):'aria://';};
  $('openAppBtn').href=makeAppUrl();
  if(!code||!secret){setStatus('Invite Needed','warn');$('roomMeta').textContent='Open the full Aria invite link containing #k= secret key to join securely.';}
  else{setStatus(code,'');}

  let key=null,ws=null,pingT=null,joined=false,guestId='web_'+randHex(8),sessionToken='',liveOn=false,activeYtId='',srcFilter='all',ownerId='host',libOffset=0,libHasMore=false,catalog=[],searchMode=false;
  let state={is_enabled:true,now_playing:null,requests:[],guests:[],shared_playlists:[],user_libraries:{},is_playing:false,position_sec:0,pos_ts:0};
  const artCache=new Map(),requestedArt=new Set(),pending=new Map();
  const toB64=u8=>btoa(String.fromCharCode(...u8)).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/g,'');
  const fromB64=s=>{const p=s.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((s.length+3)%4);const b=atob(p);const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
  async function deriveKey(c,s){const e=new TextEncoder();const ikm=await crypto.subtle.importKey('raw',e.encode(c.toUpperCase()+':'+s),'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:e.encode('aria-listen-hub-e2ee-v1'),info:e.encode('room-envelope')},ikm,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
  async function hashChan(c,s){const buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('aria-relay-channel-v1:'+c.toUpperCase()+':'+s));return Array.from(new Uint8Array(buf)).slice(0,16).map(b=>b.toString(16).padStart(2,'0')).join('');}
  async function sendEnv(obj){if(!ws||ws.readyState!==1||!key)return false;const iv=new Uint8Array(12);crypto.getRandomValues(iv);const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify({...obj,ts:Date.now()}))));ws.send(JSON.stringify({v:1,iv:toB64(iv),ct:toB64(ct)}));return true;}
  function rpc(op,payload,timeout=7000){return new Promise(res=>{const id='r_'+randHex(6);const t=setTimeout(()=>{pending.delete(id);res(null);},timeout);pending.set(id,v=>{clearTimeout(t);res(v);});sendEnv({op,rpc_id:id,guest_id:guestId,session_token:sessionToken,...(payload||{})});});}
  function burst(em){if(typeof em!=='string'||em.length>8)return;const el=document.createElement('div');el.className='burst';el.textContent=em;el.style.left=(38+Math.random()*24)+'%';document.body.appendChild(el);setTimeout(()=>el.remove(),1650);}
  function syncYt(cmd,args){const fr=$('ytFrame');if(!fr||!fr.contentWindow||!activeYtId)return;try{fr.contentWindow.postMessage(JSON.stringify({event:'command',func:cmd,args:args||[]}),'https://www.youtube-nocookie.com');}catch{}}
  const artOf=t=>{if(!t)return'';const yid=safeYtId(t.youtube_id);if(yid)return'https://i.ytimg.com/vi/'+yid+'/hqdefault.jpg';const a=safeArtUrl(t.art_url||t.artwork_url||'');if(a)return a;const uid=String(t.song_uid||t.id||'');return safeArtUrl(artCache.get(uid)||'');};
  const livePos=()=>{const np=state.now_playing;const base=Number(state.position_sec||np?.position||0);const el=state.is_playing?Math.max(0,(Date.now()-(state.pos_ts||Date.now()))/1000):0;const dur=Number(np?.duration||0);return dur>0?Math.min(dur,base+el):base+el;};

  async function fetchMissingArt(tracks){
    const need=tracks.filter(t=>!artOf(t)&&t.song_uid&&!requestedArt.has(String(t.song_uid))).map(t=>String(t.song_uid));
    for(let i=0;i<Math.min(need.length,24);i+=6){
      const batch=need.slice(i,i+6);batch.forEach(u=>requestedArt.add(u));
      rpc('get_track_art',{song_uids:batch},6000).then(res=>{
        if(res?.art&&typeof res.art==='object'){
          Object.entries(res.art).forEach(([k,v])=>{const sv=safeArtUrl(v);if(sv)artCache.set(String(k),sv);});
          renderCatalog();renderNowPlaying();
        }
      });
    }
  }

  function renderNowPlaying(){
    const np=state.now_playing;
    $('npTitle').textContent=np?.title||'Nothing playing yet';
    $('npArtist').textContent=np?.artist||'Host will start the music shortly';
    $('npStatusText').textContent=np?(state.is_playing?'Playing':'Paused'):'Waiting';
    $('npEq').classList.toggle('paused',!(np&&state.is_playing));
    const art=artOf(np);
    setImg($('npArtBox'),art,'🎵');
    $('bgBlur').style.backgroundImage=art?('url('+JSON.stringify(art)+')'):'none';
    if(liveOn&&np){
      const ensureLive=async()=>{
        let yid=safeYtId(np.youtube_id);
        if(!yid){const r=await rpc('resolve_yt_stream',{title:np.title,artist:np.artist||''});yid=safeYtId(r?.youtube_id);}
        if(!yid){$('liveSyncHint').textContent='No stream found';return;}
        const pos=Math.floor(livePos());
        if(yid!==activeYtId){
          activeYtId=yid;$('ytWrap').classList.remove('hide');
          $('ytFrame').src='https://www.youtube-nocookie.com/embed/'+yid+'?enablejsapi=1&autoplay=1&playsinline=1&controls=1&rel=0&start='+pos;
          $('unlockAudioBtn').classList.remove('hide');
          $('liveSyncHint').textContent='Synced at '+fmt(pos);
        }else{
          syncYt(state.is_playing?'playVideo':'pauseVideo');
          if(pos>0)syncYt('seekTo',[pos,true]);
        }
      };
      ensureLive();
    }
  }

  function renderPeople(){
    const guests=Array.isArray(state.guests)?state.guests:[];
    $('guestCount').textContent=guests.length+' online';
    const box=$('peopleList');box.textContent='';
    if(!guests.length){const d=document.createElement('div');d.className='mut';d.textContent='No guests connected yet';box.appendChild(d);return;}
    guests.forEach(g=>{
      const row=document.createElement('div');row.className='guest-pill';
      const av=document.createElement('div');av.className='av';av.textContent=String(g.guest_name||'?')[0].toUpperCase();
      const nm=document.createElement('span');nm.className='trunc';nm.style.cssText='flex:1;font-weight:600';nm.textContent=String(g.guest_name||'Guest');
      row.append(av,nm);
      if(g.role==='co_dj'){const b=document.createElement('span');b.className='badge codj';b.textContent='Co-DJ';row.appendChild(b);}
      box.appendChild(row);
    });
  }

  function renderQueue(){
    const reqs=Array.isArray(state.requests)?state.requests:[];
    const qBox=$('queueList');qBox.textContent='';
    if(!reqs.length){const d=document.createElement('div');d.className='mut';d.textContent='Queue is empty — request a song from Room Library or Search!';qBox.appendChild(d);}
    else{
      reqs.forEach(r=>{
        const s=r.song||r;const art=artOf(s);
        const item=document.createElement('div');item.className='item';
        const th=document.createElement('div');th.className='thumb-sm';setImg(th,art,'🎵');
        const info=document.createElement('div');info.style.cssText='min-width:0;flex:1';
        const ti=document.createElement('div');ti.className='trunc';ti.style.cssText='font-size:13px;font-weight:700';ti.textContent=String(r.title||s.title||'');
        const sub=document.createElement('div');sub.className='mut trunc';sub.textContent=String(r.artist||s.artist||'')+' · '+String(r.guest_name||'Guest')+(r.match_status==='local_offline'?' · Offline Match':'');
        info.append(ti,sub);
        const vb=document.createElement('button');vb.type='button';vb.className='btn btn-sm';vb.textContent='▲ '+(Number(r.votes)||1);
        vb.onclick=()=>sendEnv({op:'vote',req_id:String(r.id||''),guest_id:guestId,guest_name:$('nameInput').value.trim()||'Guest'});
        item.append(th,info,vb);qBox.appendChild(item);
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
      const b=document.createElement('button');b.type='button';b.className='chip'+(ownerId===id?' active':'');
      b.textContent=String(info?.owner_name||id)+' ('+(Number(info?.track_count)||0)+')';
      b.onclick=()=>{ownerId=id;libOffset=0;searchMode=false;loadCatalog(false);};
      mBox.appendChild(b);
    });
    const pls=Array.isArray(state.shared_playlists)?state.shared_playlists:[];
    const pBox=$('playlistsRow');pBox.textContent='';
    pls.slice(0,12).forEach(p=>{
      const s=document.createElement('span');s.className='chip';s.style.cursor='default';
      s.textContent='📋 '+String(p.playlist_name||'Playlist')+' ('+(Number(p.song_count)||0)+')';
      pBox.appendChild(s);
    });
    const grid=$('catalogGrid');grid.textContent='';
    if(!catalog.length){const d=document.createElement('div');d.className='mut';d.textContent='No tracks found';grid.appendChild(d);}
    else{
      catalog.forEach(t=>{
        const card=document.createElement('div');card.className='tcard';
        const th=document.createElement('div');th.className='thumb';setImg(th,artOf(t),'🎵');
        const ti=document.createElement('div');ti.className='trunc';ti.style.cssText='font-size:12px;font-weight:700';ti.textContent=String(t.title||'Untitled');
        const ar=document.createElement('div');ar.className='mut trunc';ar.style.fontSize='11px';ar.textContent=String(t.artist||'');
        const add=document.createElement('button');add.type='button';add.className='btn btn-sm btn-pri';add.textContent='+ Request';
        add.onclick=()=>requestTrack(t,add);
        card.append(th,ti,ar,add);grid.appendChild(card);
      });
    }
    $('loadMoreBtn').classList.toggle('hide',!libHasMore||searchMode);
  }

  async function requestTrack(t,btn){
    if(btn){btn.textContent='Sent ✓';btn.disabled=true;}
    await sendEnv({op:'request_song',guest_id:guestId,session_token:sessionToken,guest_name:$('nameInput').value.trim()||'Guest',song:{song_uid:String(t.song_uid||''),title:String(t.title||''),artist:String(t.artist||t.channel||''),youtube_id:safeYtId(t.videoId||t.video_id||t.youtube_id),artwork_url:artOf(t),duration:Number(t.duration_sec||t.duration||0),source:t.source||'local'}});
  }

  async function loadCatalog(append){
    if(!joined)return;
    if(!append){libOffset=0;$('catalogGrid').textContent='';const d=document.createElement('div');d.className='mut';d.textContent='Loading library...';$('catalogGrid').appendChild(d);}
    const res=await rpc('get_user_library',{owner_id:ownerId,offset:libOffset,limit:30,q:$('libSearchInput').value.trim()});
    const tracks=Array.isArray(res?.tracks)?res.tracks:[];
    catalog=append?[...catalog,...tracks]:tracks;
    libOffset=append?libOffset+tracks.length:tracks.length;
    libHasMore=Boolean(res?.has_more);
    renderCatalog();
    fetchMissingArt(tracks);
  }

  async function runSearch(q,target){
    q=String(q||'').trim();if(!q)return;
    const res=await rpc('browse_songs',{q,source:target==='quick'?'all':srcFilter,limit:20,offset:0});
    const tracks=Array.isArray(res?.songs)?res.songs:(Array.isArray(res?.results)?res.results:[]);
    if(target==='quick'){
      const box=$('quickSearchResults');box.textContent='';box.classList.remove('hide');
      if(!tracks.length){const d=document.createElement('div');d.className='mut';d.textContent='No results found';box.appendChild(d);return;}
      tracks.forEach(t=>{
        const item=document.createElement('div');item.className='item';
        const th=document.createElement('div');th.className='thumb-sm';setImg(th,artOf(t),'🎵');
        const info=document.createElement('div');info.style.cssText='min-width:0;flex:1';
        const ti=document.createElement('div');ti.className='trunc';ti.style.cssText='font-size:13px;font-weight:700';ti.textContent=String(t.title||'');
        const sub=document.createElement('div');sub.className='mut trunc';sub.textContent=String(t.artist||'')+' · '+(t.source==='ytm'?'YouTube Music':'Host Local');
        info.append(ti,sub);
        const b=document.createElement('button');b.type='button';b.className='btn btn-sm btn-pri';b.textContent='+ Request';
        b.onclick=()=>requestTrack(t,b);
        item.append(th,info,b);box.appendChild(item);
      });
    }else{
      searchMode=true;catalog=tracks;libHasMore=false;renderCatalog();fetchMissingArt(tracks);
    }
  }

  const clearRoomState=reason=>{
    joined=false;liveOn=false;activeYtId='';sessionToken='';
    $('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('toggleLiveBtn').classList.add('hide');
    state={is_enabled:false,now_playing:null,requests:[],guests:[],shared_playlists:[],user_libraries:{},is_playing:false,position_sec:0,pos_ts:0};
    catalog=[];renderNowPlaying();renderPeople();renderQueue();renderCatalog();
    setStatus('Closed','closed');
    $('closedText').textContent=String(reason||'Host ended this Listen Hub session.');
    $('closedBanner').classList.remove('hide');
  };

  const switchTab=tab=>{
    document.querySelectorAll('[data-tab]').forEach(el=>el.classList.toggle('active',el.dataset.tab===tab));
    $('tabQueue').classList.toggle('hide',tab!=='queue');
    $('tabLibrary').classList.toggle('hide',tab!=='library');
    $('tabMine').classList.toggle('hide',tab!=='mine');
    if(tab==='library'&&catalog.length===0)loadCatalog(false);
  };
  document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>switchTab(b.dataset.tab));
  $('sourceChips').querySelectorAll('[data-src]').forEach(b=>b.onclick=()=>{srcFilter=b.dataset.src;$('sourceChips').querySelectorAll('[data-src]').forEach(x=>x.classList.toggle('active',x===b));const q=$('libSearchInput').value.trim();if(q)runSearch(q,'lib');else{searchMode=false;loadCatalog(false);}});
  $('quickSearchBtn').onclick=()=>runSearch($('quickSearchInput').value,'quick');
  $('quickSearchInput').onkeydown=e=>{if(e.key==='Enter')runSearch($('quickSearchInput').value,'quick');};
  $('libSearchBtn').onclick=()=>{const q=$('libSearchInput').value.trim();if(q)runSearch(q,'lib');else{searchMode=false;loadCatalog(false);}};
  $('libSearchInput').onkeydown=e=>{if(e.key==='Enter')$('libSearchBtn').onclick();};
  $('loadMoreBtn').onclick=()=>loadCatalog(true);
  $('refreshBtn').onclick=()=>sendEnv({op:'state_pull'});
  $('rxBar').querySelectorAll('[data-e]').forEach(b=>b.onclick=()=>{burst(b.dataset.e);sendEnv({op:'reaction',emoji:b.dataset.e,guest_name:$('nameInput').value.trim()||'Guest',combo:1});});
  $('toggleLiveBtn').onclick=()=>{liveOn=!liveOn;$('toggleLiveBtn').classList.toggle('btn-live-on',liveOn);$('toggleLiveBtn').textContent=liveOn?'Live: On':'Listen Live';if(!liveOn){activeYtId='';$('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('unlockAudioBtn').classList.add('hide');}else renderNowPlaying();};
  $('unlockAudioBtn').onclick=()=>{syncYt('unMute');syncYt('playVideo');$('unlockAudioBtn').classList.add('hide');};
  $('reconnectBtn').onclick=()=>{$('closedBanner').classList.add('hide');$('joinCard').classList.remove('hide');$('roomArea').classList.add('hide');$('joinBtn').disabled=false;$('joinBtn').textContent='Join Room';};

  setInterval(()=>{const np=state.now_playing;const dur=Number(np?.duration||0);const pos=livePos();$('npClock').textContent=fmt(pos)+' / '+fmt(dur);if(dur>0)$('npBar').style.width=Math.min(100,Math.max(0,(pos/dur)*100))+'%';},500);

  $('joinBtn').onclick=async()=>{
    const name=$('nameInput').value.trim()||'Guest';
    code=$('roomInput').value.trim().toUpperCase().replace(/[^A-Z0-9]/g,'').slice(0,12);
    pin=$('pinInput').value.trim();
    if(!code||!secret){$('joinErr').textContent='Missing room code or #k= encryption key. Please open the full invite link.';$('joinErr').classList.remove('hide');return;}
    sessionStorage.setItem('aria_guest_name',name);
    $('openAppBtn').href=makeAppUrl();
    $('joinErr').classList.add('hide');$('joinBtn').textContent='Connecting...';$('joinBtn').disabled=true;
    // Close any prior socket before opening a new one so reconnects never leak room slots.
    if(pingT){clearInterval(pingT);pingT=null;}
    if(ws){try{ws.close(1000,'reconnect');}catch{}ws=null;}
    key=await deriveKey(code,secret);
    const chan=await hashChan(code,secret);
    ws=new WebSocket(relayWs+'/relay/'+chan);
    const currentWs=ws;
    ws.onopen=()=>{
      if(ws!==currentWs)return;
      setStatus('Live · '+code,'');
      pingT=setInterval(()=>{if(ws&&ws.readyState===1)try{ws.send('ping');}catch{}},45000);
      sendEnv({op:'join_request',guest_id:guestId,guest_name:name,pin});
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
          renderCatalog();renderNowPlaying();return;
        }
        if(m.op==='rpc_response'&&m.rpc_id&&pending.has(m.rpc_id)){pending.get(m.rpc_id)(m.data??null);pending.delete(m.rpc_id);return;}
        if(m.op==='reaction'&&m.emoji){burst(m.emoji);return;}
        if(m.op==='role_changed'&&String(m.target_guest_id||'')===guestId){sendEnv({op:'state_pull'});return;}
        if(m.op==='join_result'&&String(m.guest_id||'')===guestId){
          if(m.status==='ok'){if(m.session_token)sessionToken=String(m.session_token);joined=true;$('closedBanner').classList.add('hide');$('joinCard').classList.add('hide');$('roomArea').classList.remove('hide');$('toggleLiveBtn').classList.remove('hide');sendEnv({op:'state_pull'});}
          else if(m.status==='pending_approval'){$('joinErr').textContent='Waiting for host approval...';$('joinErr').classList.remove('hide');}
          else{$('joinErr').textContent=String(m.error||'Invalid or missing room PIN');$('joinErr').classList.remove('hide');$('joinBtn').textContent='Join Room';$('joinBtn').disabled=false;}
          return;
        }
        if((m.op==='guest_kicked'||m.op==='guest_declined'||m.op==='session_revoked')&&(!m.target_guest_id||String(m.target_guest_id)===guestId)){
          clearRoomState(m.reason||(m.op==='guest_kicked'?'You were removed from this room.':'Your session expired — please rejoin.'));
          return;
        }
        if(m.op==='room_closed'){clearRoomState(m.reason||'Host ended this Listen Hub session.');return;}
        if(m.op==='state_sync'&&m.state){
          if(m.state.is_enabled===false){clearRoomState('Host ended this Listen Hub session.');return;}
          state={...state,...m.state,is_playing:Boolean(m.state.now_playing?.is_playing),position_sec:Number(m.state.now_playing?.position||0),pos_ts:Number(m.state.now_playing?.position_ts||Date.now())};
          renderNowPlaying();renderPeople();renderQueue();if(catalog.length)renderCatalog();
          return;
        }
        if(m.op==='playback_tick'){
          state.is_playing=Boolean(m.is_playing);
          if(typeof m.position==='number')state.position_sec=m.position;
          state.pos_ts=Number(m.position_ts||Date.now());
          if(m.title&&!state.now_playing)state.now_playing={title:String(m.title),artist:String(m.artist||''),youtube_id:safeYtId(m.youtube_id),duration:Number(m.duration||0)};
          if(m.youtube_id&&state.now_playing)state.now_playing.youtube_id=safeYtId(m.youtube_id);
          renderNowPlaying();
        }
      }catch{}
    };
    ws.onclose=()=>{if(ws!==currentWs)return;if(pingT){clearInterval(pingT);pingT=null;}if(joined)setStatus('Reconnecting','warn');$('joinBtn').textContent='Reconnect';$('joinBtn').disabled=false;};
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
        // Serve self-contained E2EE Browser Guest App on /join or browser HTML visits to /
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
