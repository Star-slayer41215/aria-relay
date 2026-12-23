/**
 * Aria Control-Plane Relay — Cloudflare Worker + Durable Object (MIT / Apache-2.0).
 *
 * Clean-room, zero-knowledge relay for standalone phone-to-phone Listen Hub (R775).
 * - Relays ONLY opaque E2E-encrypted envelopes (AES-256-GCM; key derived client-side
 *   from room_code + #k= fragment secret — this Worker NEVER sees track titles, chat,
 *   usernames, or room PINs!).
 * - Zero audio bytes traverse this relay: each phone streams independently (local copy
 *   or YouTube Music auto-fallback).
 * - Supports WebSocket hibernation for $0/month Cloudflare free-tier operation.
 */

const MAX_MEMBERS = 16;
const MAX_MESSAGE_BYTES = 65536;
const ROOM_TTL_MS = 6 * 3600 * 1000;
const RATE_WINDOW_MS = 10_000;
const MAX_MSGS_PER_WINDOW = 60;

const CORS_HEADERS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
};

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

        if (request.headers.get('Upgrade') !== 'websocket') {
            return new Response('Expected WebSocket Upgrade', { status: 426, headers: CORS_HEADERS });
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
        if (typeof message !== 'string' || message.length > MAX_MESSAGE_BYTES) return;
        const now = Date.now();

        // Simple per-socket burst protection to protect free-tier quota
        let bucket = this.rateBuckets.get(ws);
        if (!bucket || now - bucket.start > RATE_WINDOW_MS) {
            bucket = { start: now, count: 0 };
            this.rateBuckets.set(ws, bucket);
        }
        bucket.count += 1;
        if (bucket.count > MAX_MSGS_PER_WINDOW) return;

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

const GUEST_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"/>
<title>Aria Listen Hub</title>
<style>
  :root{color-scheme:dark;--bg:#06080d;--glass:rgba(16,20,30,.72);--glass2:rgba(255,255,255,.045);--line:rgba(255,255,255,.10);--fg:#f8fafc;--mut:#94a3b8;--pri:#2ee96b;--cyan:#22d3ee;--rose:#fb7185;}
  *{box-sizing:border-box}
  html,body{margin:0;min-height:100%;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg);overflow-x:hidden}
  #bgBlur{position:fixed;inset:-40px;background-size:cover;background-position:center;filter:blur(48px) saturate(165%) brightness(.34);opacity:.55;transition:background-image .6s ease,opacity .5s ease;pointer-events:none;z-index:0}
  #bgWash{position:fixed;inset:0;background:radial-gradient(circle at 12% -10%,rgba(46,233,107,.16),transparent 42%),radial-gradient(circle at 88% 0%,rgba(34,211,238,.12),transparent 44%),linear-gradient(180deg,rgba(6,8,13,.45),rgba(6,8,13,.88));pointer-events:none;z-index:1}
  .shell{position:relative;z-index:2;min-height:100vh;display:flex;flex-direction:column}
  header{position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 18px;background:rgba(8,11,17,.74);backdrop-filter:blur(20px) saturate(150%);-webkit-backdrop-filter:blur(20px) saturate(150%);border-bottom:1px solid var(--line)}
  .brand{display:flex;align-items:center;gap:10px;min-width:0}
  .dot{width:10px;height:10px;border-radius:50%;background:var(--pri);box-shadow:0 0 12px var(--pri);flex-shrink:0}
  .h-title{font-size:15px;font-weight:800;letter-spacing:-.02em;white-space:nowrap}
  .badge{font-size:10px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;padding:3px 9px;border-radius:999px;background:rgba(46,233,107,.14);color:var(--pri);border:1px solid rgba(46,233,107,.32);white-space:nowrap}
  .badge.closed{background:rgba(251,113,133,.18);color:var(--rose);border-color:rgba(251,113,133,.35)}
  .badge.codj{background:rgba(34,211,238,.18);color:var(--cyan);border-color:rgba(34,211,238,.35)}
  .h-actions{display:flex;align-items:center;gap:8px;flex-wrap:nowrap}
  .btn{border:1px solid var(--line);background:rgba(255,255,255,.07);color:var(--fg);border-radius:12px;padding:8px 13px;font-size:12px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap;transition:transform .12s ease,background .15s ease}
  .btn:hover{background:rgba(255,255,255,.12)}.btn:active{transform:scale(.96)}
  .btn-pri{background:var(--pri);color:#041208;border-color:transparent}.btn-pri:hover{background:#4bf282}
  .btn-live-on{background:rgba(46,233,107,.22);color:var(--pri);border-color:rgba(46,233,107,.5)}
  .btn-sm{padding:6px 10px;font-size:11px;border-radius:10px}
  main{flex:1;width:100%;max-width:1280px;margin:0 auto;padding:18px 18px 92px}
  .join-wrap{max-width:440px;margin:48px auto}
  .card{background:var(--glass);backdrop-filter:blur(22px) saturate(155%);-webkit-backdrop-filter:blur(22px) saturate(155%);border:1px solid var(--line);border-radius:22px;padding:16px;box-shadow:inset 0 1px 0 rgba(255,255,255,.09),0 22px 48px -18px rgba(0,0,0,.72)}
  .grid-main{display:grid;grid-template-columns:minmax(320px,420px) minmax(0,1fr);gap:18px;align-items:start}
  @media(max-width:900px){.grid-main{grid-template-columns:1fr;padding-bottom:14px}header{padding:10px 12px}.hide-sm{display:none!important}main{padding:12px 12px 92px}}
  .col{display:flex;flex-direction:column;gap:14px}.row{display:flex;align-items:center;gap:10px}.between{justify-content:space-between}.wrap{flex-wrap:wrap}
  .mut{color:var(--mut);font-size:12px}.err{color:var(--rose);font-size:12px;font-weight:600}
  h1{font-size:20px;margin:0;font-weight:800;letter-spacing:-.02em}h2{font-size:13px;margin:0;font-weight:800;letter-spacing:.04em;text-transform:uppercase;color:#e2e8f0}
  input{width:100%;padding:10px 13px;border-radius:12px;border:1px solid var(--line);background:rgba(0,0,0,.38);color:var(--fg);font-size:13px;outline:none}
  input:focus{border-color:rgba(46,233,107,.55)}
  .hero-art{width:100%;aspect-ratio:1/1;max-height:300px;border-radius:18px;object-fit:cover;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.12);display:flex;align-items:center;justify-content:center;font-size:48px;overflow:hidden}
  .hero-art img{width:100%;height:100%;object-fit:cover;display:block}
  .prog{height:5px;border-radius:999px;background:rgba(255,255,255,.12);overflow:hidden;margin-top:6px}.prog>div{height:100%;background:linear-gradient(90deg,var(--pri),var(--cyan));width:0%;transition:width .25s linear}
  .rx{display:flex;gap:6px;flex-wrap:wrap}.rx button{font-size:16px;padding:6px 10px;border-radius:999px;border:1px solid var(--line);background:rgba(255,255,255,.05);cursor:pointer;transition:transform .12s}.rx button:active{transform:scale(.88)}
  .tabs{display:inline-flex;gap:4px;padding:4px;border-radius:999px;background:rgba(255,255,255,.05);border:1px solid var(--line);overflow-x:auto;max-width:100%}
  .tab{border:0;background:transparent;color:var(--mut);font-size:12px;font-weight:700;padding:7px 14px;border-radius:999px;cursor:pointer;white-space:nowrap}
  .tab.active{background:rgba(255,255,255,.14);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.2)}
  .chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
  .chip{border:1px solid var(--line);background:rgba(255,255,255,.04);color:var(--mut);font-size:11px;font-weight:700;padding:5px 11px;border-radius:999px;cursor:pointer}
  .chip.active{background:rgba(46,233,107,.16);border-color:rgba(46,233,107,.45);color:var(--pri)}
  .list{display:flex;flex-direction:column;gap:8px;max-height:520px;overflow-y:auto;padding-right:2px}
  .grid-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(148px,1fr));gap:10px;max-height:540px;overflow-y:auto;padding-right:2px}
  .tcard{display:flex;flex-direction:column;gap:7px;padding:9px;border-radius:14px;background:var(--glass2);border:1px solid rgba(255,255,255,.06);transition:border-color .15s,background .15s}
  .tcard:hover{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.16)}
  .thumb{width:100%;aspect-ratio:1/1;border-radius:10px;background:linear-gradient(135deg,rgba(46,233,107,.14),rgba(34,211,238,.12));overflow:hidden;display:flex;align-items:center;justify-content:center;font-size:24px;color:rgba(255,255,255,.45)}
  .thumb img{width:100%;height:100%;object-fit:cover;display:block}
  .thumb-sm{width:46px;height:46px;border-radius:10px;background:rgba(255,255,255,.06);overflow:hidden;flex-shrink:0;display:flex;align-items:center;justify-content:center;font-size:18px;border:1px solid rgba(255,255,255,.08)}
  .thumb-sm img{width:100%;height:100%;object-fit:cover;display:block}
  .item{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:14px;background:var(--glass2);border:1px solid rgba(255,255,255,.06)}
  .trunc{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .guest-pill{display:flex;align-items:center;gap:8px;padding:6px 10px;border-radius:12px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.06);font-size:12px}
  .av{width:26px;height:26px;border-radius:50%;background:rgba(46,233,107,.2);color:var(--pri);font-weight:800;display:flex;align-items:center;justify-content:center;font-size:11px;flex-shrink:0}
  .banner{padding:14px 16px;border-radius:16px;background:rgba(251,113,133,.14);border:1px solid rgba(251,113,133,.38);color:#fecdd3;font-size:13px;font-weight:600;display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
  .yt-mini{position:relative;border-radius:14px;overflow:hidden;border:1px solid var(--line);background:#000;height:82px;display:flex;align-items:center;gap:10px;padding-right:10px}
  .yt-mini iframe{width:136px;height:82px;border:0;flex-shrink:0}
  .mob-nav{display:none;position:fixed;bottom:0;left:0;right:0;z-index:25;background:rgba(8,10,16,.92);backdrop-filter:blur(22px);border-top:1px solid var(--line);padding:8px 10px calc(8px + env(safe-area-inset-bottom,0px));justify-content:space-around}
  @media(max-width:900px){.mob-nav{display:flex}}
  .mob-nav button{border:0;background:transparent;color:var(--mut);font-size:11px;font-weight:700;padding:6px 12px;border-radius:10px;cursor:pointer}
  .mob-nav button.active{color:var(--pri);background:rgba(46,233,107,.12)}
  .burst{position:fixed;bottom:88px;left:50%;font-size:28px;pointer-events:none;animation:rise 1.6s ease-out forwards;z-index:99}
  @keyframes rise{0%{opacity:0;transform:translate(-50%,0) scale(.65)}18%{opacity:1;transform:translate(-50%,-20px) scale(1.18)}100%{opacity:0;transform:translate(-50%,-140px) scale(.88)}}
  .hide{display:none!important}
</style>
</head>
<body>
<div id="bgBlur"></div><div id="bgWash"></div>
<div class="shell">
  <header>
    <div class="brand">
      <div class="dot" id="liveDot"></div>
      <span class="h-title">Aria Listen Hub</span>
      <span id="statusBadge" class="badge">Connecting</span>
    </div>
    <div class="h-actions">
      <button id="toggleLiveBtn" class="btn hide" type="button">🎧 Listen Live</button>
      <a id="openAppBtn" class="btn btn-pri" href="#">Open in Aria</a>
    </div>
  </header>

  <main>
    <div id="closedBanner" class="banner hide">
      <span id="closedText">Host ended this Listen Hub session.</span>
      <button id="reconnectBtn" class="btn btn-sm" type="button">Rejoin</button>
    </div>

    <div id="joinCard" class="join-wrap card col">
      <div>
        <h1>Join Listen Hub</h1>
        <div id="roomMeta" class="mut" style="margin-top:4px">End-to-end encrypted relay guest mode — zero app install needed.</div>
      </div>
      <input id="nameInput" placeholder="Your display name" maxlength="32"/>
      <input id="roomInput" placeholder="Room code (e.g. 9SN2SU)" maxlength="12"/>
      <input id="pinInput" placeholder="Room PIN (if required)" inputmode="numeric" maxlength="10"/>
      <div id="joinErr" class="err hide"></div>
      <button id="joinBtn" class="btn btn-pri" type="button" style="padding:12px">Join Room</button>
    </div>

    <div id="roomArea" class="grid-main hide">
      <!-- Left Column: Now Playing Hero, Listen Live Sync, Reactions, Connected People -->
      <div class="col">
        <div class="card col">
          <div class="hero-art" id="npArtBox">🎵</div>
          <div class="col" style="gap:4px">
            <div class="row between">
              <span class="badge" id="npStatusBadge">Waiting</span>
              <span class="mut" id="npClock" style="font-variant-numeric:tabular-nums">0:00 / 0:00</span>
            </div>
            <div id="npTitle" style="font-size:19px;font-weight:800;letter-spacing:-.02em" class="trunc">Nothing playing yet</div>
            <div id="npArtist" class="mut trunc">Host will start the music shortly</div>
            <div class="prog"><div id="npBar"></div></div>
          </div>

          <div id="ytWrap" class="yt-mini hide">
            <iframe id="ytFrame" allow="autoplay; encrypted-media"></iframe>
            <div class="col" style="gap:4px;min-width:0;flex:1">
              <div style="font-size:11px;font-weight:800;color:var(--pri)">Synced Audio</div>
              <div class="mut" id="liveSyncHint" style="font-size:11px">Locked to host clock</div>
              <button id="unlockAudioBtn" class="btn btn-sm btn-pri hide" type="button">Tap to Unlock</button>
            </div>
          </div>

          <div class="rx" id="rxBar">
            <button type="button" data-e="🔥">🔥</button>
            <button type="button" data-e="❤️">❤️</button>
            <button type="button" data-e="🎉">🎉</button>
            <button type="button" data-e="👏">👏</button>
            <button type="button" data-e="🎧">🎧</button>
            <button type="button" data-e="✨">✨</button>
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

      <!-- Right Column: Queue & Requests | Room Library & Shared Playlists | My Requests -->
      <div class="card col">
        <div class="row between wrap">
          <div class="tabs" id="mainTabs">
            <button class="tab active" data-tab="queue" type="button">Queue &amp; Requests</button>
            <button class="tab" data-tab="library" type="button">Room Library</button>
            <button class="tab" data-tab="mine" type="button">My Requests</button>
          </div>
          <button id="refreshBtn" class="btn btn-sm" type="button">↻ Sync</button>
        </div>

        <!-- Tab 1: Queue & Requests -->
        <div id="tabQueue" class="col">
          <div class="row">
            <input id="quickSearchInput" placeholder="Quick search & request any song..."/>
            <button id="quickSearchBtn" class="btn btn-pri" type="button">Search</button>
          </div>
          <div id="quickSearchResults" class="list hide"></div>
          <h2>Up Next &amp; Pending Requests</h2>
          <div id="queueList" class="list"><div class="mut">Queue is empty</div></div>
        </div>

        <!-- Tab 2: Room Library & Shared Playlists + Search -->
        <div id="tabLibrary" class="col hide">
          <div class="row">
            <input id="libSearchInput" placeholder="Search host library, playlists, or YouTube Music..."/>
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

        <!-- Tab 3: My Requests -->
        <div id="tabMine" class="col hide">
          <h2>My Requests</h2>
          <div id="myReqList" class="list"><div class="mut">You haven't requested any songs yet.</div></div>
        </div>
      </div>
    </div>
  </main>

  <nav class="mob-nav" id="mobNav">
    <button class="active" data-tab="queue" type="button">Queue</button>
    <button data-tab="library" type="button">Library</button>
    <button data-tab="mine" type="button">Requests</button>
  </nav>
</div>

<script>
(async()=>{
  const $=id=>document.getElementById(id);
  const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const fmt=s=>{s=Math.max(0,Math.floor(Number(s||0)));return Math.floor(s/60)+':'+String(s%60).padStart(2,'0');};
  const qp=new URLSearchParams(location.search);
  const fp=new URLSearchParams((location.hash||'').replace(/^#/,''));
  let code=(qp.get('room')||qp.get('code')||'').toUpperCase().replace(/[^A-Z0-9]/g,'').slice(0,12);
  let secret=fp.get('k')||'';
  let pin=fp.get('p')||qp.get('pin')||'';
  const relayWs=(qp.get('relay')||location.origin.replace(/^https:/i,'wss:').replace(/^http:/i,'ws:')).replace(/\\/+$/,'');
  $('roomInput').value=code;$('pinInput').value=pin;$('nameInput').value=sessionStorage.getItem('aria_guest_name')||'';
  const makeAppUrl=()=>{const s=new URLSearchParams({relay:relayWs});const f=[];if(secret)f.push('k='+encodeURIComponent(secret));if(pin)f.push('p='+encodeURIComponent(pin));return code?'aria://together/'+encodeURIComponent(code)+'?'+s.toString()+(f.length?'#'+f.join('&'):''):'aria://';};
  $('openAppBtn').href=makeAppUrl();
  if(!code||!secret){$('statusBadge').textContent='Invite Needed';$('roomMeta').textContent='Open the full Aria invite link containing #k= secret key to join securely.';}
  else{$('statusBadge').textContent=code;}

  let key=null,ws=null,joined=false,guestId='web_'+Math.random().toString(36).slice(2,10),sessionToken='',liveOn=false,activeYtId='',srcFilter='all',ownerId='host',libOffset=0,libHasMore=false,catalog=[],searchMode=false;
  let state={is_enabled:true,now_playing:null,requests:[],guests:[],shared_playlists:[],user_libraries:{},is_playing:false,position_sec:0,pos_ts:0};
  const artCache=new Map(),requestedArt=new Set(),pending=new Map();
  const toB64=u8=>btoa(String.fromCharCode(...u8)).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/g,'');
  const fromB64=s=>{const p=s.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((s.length+3)%4);const b=atob(p);const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
  async function deriveKey(c,s){const e=new TextEncoder();const ikm=await crypto.subtle.importKey('raw',e.encode(c.toUpperCase()+':'+s),'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:e.encode('aria-listen-hub-e2ee-v1'),info:e.encode('room-envelope')},ikm,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
  async function hashChan(c,s){const buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('aria-relay-channel-v1:'+c.toUpperCase()+':'+s));return Array.from(new Uint8Array(buf)).slice(0,16).map(b=>b.toString(16).padStart(2,'0')).join('');}
  async function sendEnv(obj){if(!ws||ws.readyState!==1||!key)return false;const iv=new Uint8Array(12);crypto.getRandomValues(iv);const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify({...obj,ts:Date.now()}))));ws.send(JSON.stringify({v:1,iv:toB64(iv),ct:toB64(ct)}));return true;}
  function rpc(op,payload,timeout=7000){return new Promise(res=>{const id='r_'+Math.random().toString(36).slice(2,9);const t=setTimeout(()=>{pending.delete(id);res(null);},timeout);pending.set(id,v=>{clearTimeout(t);res(v);});sendEnv({op,rpc_id:id,guest_id:guestId,session_token:sessionToken,...(payload||{})});});}
  function burst(em){const el=document.createElement('div');el.className='burst';el.textContent=em;el.style.left=(38+Math.random()*24)+'%';document.body.appendChild(el);setTimeout(()=>el.remove(),1650);}
  function syncYt(cmd,args){const fr=$('ytFrame');if(!fr||!fr.contentWindow||!activeYtId)return;try{fr.contentWindow.postMessage(JSON.stringify({event:'command',func:cmd,args:args||[]}),'*');}catch{}}
  const artOf=t=>{if(!t)return'';if(t.youtube_id)return'https://i.ytimg.com/vi/'+encodeURIComponent(t.youtube_id)+'/hqdefault.jpg';if(t.art_url&&/^https?:/i.test(t.art_url))return t.art_url;if(t.artwork_url&&/^https?:/i.test(t.artwork_url))return t.artwork_url;const uid=String(t.song_uid||t.id||'');return artCache.get(uid)||'';};
  const livePos=()=>{const np=state.now_playing;const base=Number(state.position_sec||np?.position||0);const el=state.is_playing?Math.max(0,(Date.now()-(state.pos_ts||Date.now()))/1000):0;const dur=Number(np?.duration||0);return dur>0?Math.min(dur,base+el):base+el;};

  async function fetchMissingArt(tracks){
    const need=tracks.filter(t=>!artOf(t)&&t.song_uid&&!requestedArt.has(String(t.song_uid))).map(t=>String(t.song_uid));
    for(let i=0;i<Math.min(need.length,24);i+=6){
      const batch=need.slice(i,i+6);batch.forEach(u=>requestedArt.add(u));
      rpc('get_track_art',{song_uids:batch},6000).then(res=>{
        if(res?.art){Object.entries(res.art).forEach(([k,v])=>artCache.set(k,v));renderCatalog();renderNowPlaying();}
      });
    }
  }

  function renderNowPlaying(){
    const np=state.now_playing;
    $('npTitle').textContent=np?.title||'Nothing playing yet';
    $('npArtist').textContent=np?.artist||'Host will start the music shortly';
    $('npStatusBadge').textContent=np?(state.is_playing?'Playing':'Paused'):'Waiting';
    const art=artOf(np);
    if(art){$('npArtBox').innerHTML='<img src="'+esc(art)+'" alt=""/>';$('bgBlur').style.backgroundImage='url("'+art.replace(/"/g,'')+'")';}
    else{$('npArtBox').textContent='🎵';$('bgBlur').style.backgroundImage='none';}
    if(liveOn&&np){
      const ensureLive=async()=>{
        let yid=np.youtube_id||'';
        if(!yid){const r=await rpc('resolve_yt_stream',{title:np.title,artist:np.artist||''});yid=r?.youtube_id||'';}
        if(!yid){$('liveSyncHint').textContent='No stream found';return;}
        const pos=Math.floor(livePos());
        if(yid!==activeYtId){
          activeYtId=yid;$('ytWrap').classList.remove('hide');
          $('ytFrame').src='https://www.youtube-nocookie.com/embed/'+encodeURIComponent(yid)+'?enablejsapi=1&autoplay=1&playsinline=1&controls=1&rel=0&start='+pos;
          $('unlockAudioBtn').classList.remove('hide');
          $('liveSyncHint').textContent='Synced at '+fmt(pos);
        }else{
          syncYt(state.is_playing?'playVideo':'pauseVideo');
          if(Math.abs(pos)>0)syncYt('seekTo',[pos,true]);
        }
      };
      ensureLive();
    }
  }

  function renderPeople(){
    const guests=state.guests||[];
    $('guestCount').textContent=guests.length+' online';
    $('peopleList').innerHTML=guests.length?guests.map(g=>'<div class="guest-pill"><div class="av">'+esc((g.guest_name||'?')[0].toUpperCase())+'</div><span class="trunc" style="flex:1;font-weight:600">'+esc(g.guest_name||'Guest')+'</span>'+(g.role==='co_dj'?'<span class="badge codj">Co-DJ</span>':'')+'</div>').join(''):'<div class="mut">No guests connected yet</div>';
  }

  function renderQueue(){
    const reqs=state.requests||[];
    $('queueList').innerHTML=reqs.length?reqs.map(r=>{
      const s=r.song||r;const art=artOf(s);
      return '<div class="item"><div class="thumb-sm">'+(art?'<img src="'+esc(art)+'" alt=""/>':'🎵')+'</div><div style="min-width:0;flex:1"><div class="trunc" style="font-size:13px;font-weight:700">'+esc(r.title||s.title||'')+'</div><div class="mut trunc">'+esc(r.artist||s.artist||'')+' · '+esc(r.guest_name||'Guest')+(r.match_status==='local_offline'?' · Offline Match':'')+'</div></div><button class="btn btn-sm" data-vote="'+esc(r.id||'')+'">▲ '+(r.votes||1)+'</button></div>';
    }).join(''):'<div class="mut">Queue is empty — request a song from Room Library or Search!</div>';
    $('queueList').querySelectorAll('[data-vote]').forEach(b=>b.onclick=()=>sendEnv({op:'vote',req_id:b.dataset.vote,guest_id:guestId,guest_name:$('nameInput').value.trim()||'Guest'}));
    const mine=reqs.filter(r=>r.guest_id===guestId);
    $('myReqList').innerHTML=mine.length?mine.map(r=>'<div class="item"><div style="min-width:0;flex:1"><div class="trunc" style="font-size:13px;font-weight:700">'+esc(r.title||'')+'</div><div class="mut">'+esc(r.artist||'')+' · '+esc(r.status||'pending')+'</div></div><button class="btn btn-sm" data-del="'+esc(r.id||'')+'">Withdraw</button></div>').join(''):'<div class="mut">You haven\\x27t requested any songs yet.</div>';
    $('myReqList').querySelectorAll('[data-del]').forEach(b=>b.onclick=()=>sendEnv({op:'withdraw_request',req_id:b.dataset.del,guest_id:guestId}));
  }

  function renderCatalog(){
    const libs=state.user_libraries||{};
    $('memberChips').innerHTML=Object.entries(libs).map(([id,info])=>'<button class="chip'+(ownerId===id?' active':'')+'" data-own="'+esc(id)+'" type="button">'+esc(info.owner_name||id)+' ('+(info.track_count||0)+')</button>').join('');
    $('memberChips').querySelectorAll('[data-own]').forEach(b=>b.onclick=()=>{ownerId=b.dataset.own;libOffset=0;searchMode=false;loadCatalog(false);});
    const pls=state.shared_playlists||[];
    $('playlistsRow').innerHTML=pls.slice(0,12).map(p=>'<span class="chip" style="cursor:default">📋 '+esc(p.playlist_name||'Playlist')+' ('+(p.song_count||0)+')</span>').join('');
    $('catalogGrid').innerHTML=catalog.length?catalog.map((t,i)=>{
      const art=artOf(t);
      return '<div class="tcard"><div class="thumb">'+(art?'<img src="'+esc(art)+'" alt=""/>':'🎵')+'</div><div class="trunc" style="font-size:12px;font-weight:700">'+esc(t.title||'Untitled')+'</div><div class="mut trunc" style="font-size:11px">'+esc(t.artist||'')+'</div><button class="btn btn-sm btn-pri" data-add="'+i+'">+ Request</button></div>';
    }).join(''):'<div class="mut">No tracks found</div>';
    $('catalogGrid').querySelectorAll('[data-add]').forEach(b=>b.onclick=()=>{const t=catalog[+b.dataset.add];if(!t)return;requestTrack(t,b);});
    $('loadMoreBtn').classList.toggle('hide',!libHasMore||searchMode);
  }

  async function requestTrack(t,btn){
    if(btn){btn.textContent='Sent ✓';btn.disabled=true;}
    await sendEnv({op:'request_song',guest_id:guestId,session_token:sessionToken,guest_name:$('nameInput').value.trim()||'Guest',song:{song_uid:t.song_uid||'',title:t.title||'',artist:t.artist||t.channel||'',youtube_id:t.videoId||t.video_id||t.youtube_id||'',artwork_url:artOf(t),duration:Number(t.duration_sec||t.duration||0),source:t.source||'local'}});
  }

  async function loadCatalog(append){
    if(!joined)return;
    if(!append){libOffset=0;$('catalogGrid').innerHTML='<div class="mut">Loading library...</div>';}
    const res=await rpc('get_user_library',{owner_id:ownerId,offset:libOffset,limit:30,q:$('libSearchInput').value.trim()});
    const tracks=res?.tracks||[];
    catalog=append?[...catalog,...tracks]:tracks;
    libOffset=append?libOffset+tracks.length:tracks.length;
    libHasMore=Boolean(res?.has_more);
    renderCatalog();
    fetchMissingArt(tracks);
  }

  async function runSearch(q,target){
    q=String(q||'').trim();if(!q)return;
    const res=await rpc('browse_songs',{q,source:target==='quick'?'all':srcFilter,limit:20,offset:0});
    const tracks=res?.songs||res?.results||[];
    if(target==='quick'){
      $('quickSearchResults').classList.remove('hide');
      $('quickSearchResults').innerHTML=tracks.length?tracks.map((t,i)=>{const a=artOf(t);return '<div class="item"><div class="thumb-sm">'+(a?'<img src="'+esc(a)+'" alt=""/>':'🎵')+'</div><div style="min-width:0;flex:1"><div class="trunc" style="font-size:13px;font-weight:700">'+esc(t.title||'')+'</div><div class="mut trunc">'+esc(t.artist||'')+' · '+(t.source==='ytm'?'YouTube Music':'Host Local')+'</div></div><button class="btn btn-sm btn-pri" data-qadd="'+i+'">+ Request</button></div>';}).join(''):'<div class="mut">No results found</div>';
      $('quickSearchResults').querySelectorAll('[data-qadd]').forEach(b=>b.onclick=()=>requestTrack(tracks[+b.dataset.qadd],b));
    }else{
      searchMode=true;catalog=tracks;libHasMore=false;renderCatalog();fetchMissingArt(tracks);
    }
  }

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
  $('toggleLiveBtn').onclick=()=>{liveOn=!liveOn;$('toggleLiveBtn').classList.toggle('btn-live-on',liveOn);$('toggleLiveBtn').textContent=liveOn?'🎧 Live: On':'🎧 Listen Live';if(!liveOn){activeYtId='';$('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('unlockAudioBtn').classList.add('hide');}else renderNowPlaying();};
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
    key=await deriveKey(code,secret);
    const chan=await hashChan(code,secret);
    ws=new WebSocket(relayWs+'/relay/'+chan);
    let pingT=null;
    ws.onopen=()=>{
      $('statusBadge').textContent='Live · '+code;$('statusBadge').classList.remove('closed');
      pingT=setInterval(()=>{if(ws&&ws.readyState===1)try{ws.send('ping');}catch{}},45000);
      sendEnv({op:'join_request',guest_id:guestId,guest_name:name,pin});
      sendEnv({op:'state_pull'});
    };
    ws.onmessage=async ev=>{
      if(typeof ev.data!=='string'||ev.data==='pong')return;
      try{
        const env=JSON.parse(ev.data);if(!env?.iv||!env?.ct)return;
        const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:fromB64(env.iv)},key,fromB64(env.ct));
        const m=JSON.parse(new TextDecoder().decode(pt));
        if(m.op==='art_batch'&&m.art){Object.entries(m.art).forEach(([k,v])=>artCache.set(k,v));renderCatalog();renderNowPlaying();return;}
        if(m.op==='rpc_response'&&m.rpc_id&&pending.has(m.rpc_id)){pending.get(m.rpc_id)(m.data??null);pending.delete(m.rpc_id);return;}
        if(m.op==='reaction'&&m.emoji){burst(m.emoji);return;}
        if(m.op==='join_result'&&String(m.guest_id||'')===guestId){
          if(m.status==='ok'){if(m.session_token)sessionToken=m.session_token;joined=true;$('closedBanner').classList.add('hide');$('joinCard').classList.add('hide');$('roomArea').classList.remove('hide');$('toggleLiveBtn').classList.remove('hide');sendEnv({op:'state_pull'});}
          else if(m.status==='pending_approval'){$('joinErr').textContent='Waiting for host approval...';$('joinErr').classList.remove('hide');}
          else{$('joinErr').textContent=m.error||'Invalid or missing room PIN';$('joinErr').classList.remove('hide');$('joinBtn').textContent='Join Room';$('joinBtn').disabled=false;}
          return;
        }
        if(m.op==='room_closed'){
          joined=false;liveOn=false;activeYtId='';$('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('toggleLiveBtn').classList.add('hide');
          state={is_enabled:false,now_playing:null,requests:[],guests:[],shared_playlists:[],user_libraries:{},is_playing:false,position_sec:0,pos_ts:0};
          catalog=[];renderNowPlaying();renderPeople();renderQueue();renderCatalog();
          $('statusBadge').textContent='Closed';$('statusBadge').classList.add('closed');
          $('closedText').textContent=m.reason||'Host ended this Listen Hub session.';$('closedBanner').classList.remove('hide');
          return;
        }
        if(m.op==='state_sync'&&m.state){
          if(m.state.is_enabled===false){state={...state,is_enabled:false,now_playing:null,requests:[],guests:[]};$('closedBanner').classList.remove('hide');}
          else{state={...state,...m.state,is_playing:Boolean(m.state.now_playing?.is_playing),position_sec:Number(m.state.now_playing?.position||0),pos_ts:Number(m.state.now_playing?.position_ts||Date.now())};}
          renderNowPlaying();renderPeople();renderQueue();if(catalog.length)renderCatalog();
          return;
        }
        if(m.op==='playback_tick'){
          state.is_playing=Boolean(m.is_playing);
          if(typeof m.position==='number')state.position_sec=m.position;
          state.pos_ts=Number(m.position_ts||Date.now());
          if(m.title&&!state.now_playing)state.now_playing={title:m.title,artist:m.artist||'',youtube_id:m.youtube_id||'',duration:Number(m.duration||0)};
          if(m.youtube_id&&state.now_playing)state.now_playing.youtube_id=m.youtube_id;
          renderNowPlaying();
        }
      }catch{}
    };
    ws.onclose=()=>{if(pingT)clearInterval(pingT);if(joined)$('statusBadge').textContent='Reconnecting';$('joinBtn').textContent='Reconnect';$('joinBtn').disabled=false;};
    ws.onerror=()=>{$('joinErr').textContent='Could not connect to relay room.';$('joinErr').classList.remove('hide');$('joinBtn').textContent='Join Room';$('joinBtn').disabled=false;};
  };
})();
</script>
</body>
</html>`;

export default {
    async fetch(request, env) {
        if (request.method === 'OPTIONS') {
            return new Response(null, { status: 204, headers: CORS_HEADERS });
        }
        const url = new URL(request.url);
        const accept = request.headers.get('Accept') || '';
        // Serve self-contained E2EE Browser Guest App on /join or browser visits to /
        if (url.pathname === '/join' || (url.pathname === '/' && accept.includes('text/html'))) {
            return new Response(GUEST_HTML, {
                status: 200,
                headers: {
                    ...CORS_HEADERS,
                    'Content-Type': 'text/html; charset=utf-8',
                    'Cache-Control': 'no-store',
                },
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
