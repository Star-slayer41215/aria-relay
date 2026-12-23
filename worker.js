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
  :root{color-scheme:dark;--bg:#070a10;--card:rgba(18,23,34,.78);--line:rgba(255,255,255,.11);--fg:#f8fafc;--mut:#94a3b8;--pri:#2ee96b;}
  *{box-sizing:border-box}html,body{margin:0;height:100%;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(circle at 18% -10%,rgba(46,233,107,.16),transparent 45%),radial-gradient(circle at 85% 0%,rgba(56,189,248,.12),transparent 45%),var(--bg);color:var(--fg)}
  .wrap{max-width:520px;margin:0 auto;padding:18px 16px 96px;display:flex;flex-direction:column;gap:14px}
  .card{background:var(--card);backdrop-filter:blur(18px) saturate(150%);-webkit-backdrop-filter:blur(18px) saturate(150%);border:1px solid var(--line);border-radius:20px;padding:16px;box-shadow:inset 0 1px 0 rgba(255,255,255,.1),0 18px 42px -14px rgba(0,0,0,.65)}
  .row{display:flex;align-items:center;gap:12px}.between{justify-content:space-between}.col{display:flex;flex-direction:column;gap:8px}
  .badge{font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;padding:4px 9px;border-radius:999px;background:rgba(46,233,107,.14);color:var(--pri);border:1px solid rgba(46,233,107,.32)}
  .mut{color:var(--mut);font-size:12px}.err{color:#fda4af;font-size:12px}
  h1{font-size:20px;margin:0;font-weight:800;letter-spacing:-.02em}h2{font-size:14px;margin:0;font-weight:700}
  input{width:100%;padding:11px 13px;border-radius:12px;border:1px solid var(--line);background:rgba(0,0,0,.35);color:var(--fg);font-size:14px;outline:none}
  input:focus{border-color:rgba(46,233,107,.55)}
  .btn{border:1px solid var(--line);background:rgba(255,255,255,.07);color:var(--fg);border-radius:12px;padding:10px 14px;font-size:13px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px}
  .btn-pri{background:var(--pri);color:#041108;border-color:transparent}.btn-sm{padding:6px 10px;font-size:12px;border-radius:10px}
  .art{width:64px;height:64px;border-radius:14px;object-fit:cover;background:rgba(255,255,255,.06);flex-shrink:0;border:1px solid var(--line)}
  .prog{height:4px;border-radius:999px;background:rgba(255,255,255,.1);overflow:hidden;margin-top:8px}.prog>div{height:100%;background:var(--pri);width:0%;transition:width .25s linear}
  .list{display:flex;flex-direction:column;gap:8px;max-height:280px;overflow-y:auto}
  .item{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:12px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.06)}
  .rx{display:flex;gap:6px;flex-wrap:wrap}.rx button{font-size:16px;padding:6px 10px;border-radius:999px;border:1px solid var(--line);background:rgba(255,255,255,.05);cursor:pointer}
  .burst{position:fixed;bottom:84px;left:50%;font-size:26px;pointer-events:none;animation:rise 1.5s ease-out forwards;z-index:99}
  @keyframes rise{0%{opacity:0;transform:translate(-50%,0) scale(.7)}18%{opacity:1;transform:translate(-50%,-18px) scale(1.15)}100%{opacity:0;transform:translate(-50%,-130px) scale(.9)}}
  .hide{display:none!important}
</style>
</head>
<body>
<div class="wrap">
  <div class="card col">
    <div class="row between">
      <h1>Aria Listen Hub</h1>
      <span id="statusBadge" class="badge">Connecting</span>
    </div>
    <div id="roomMeta" class="mut">Zero-knowledge E2EE room</div>
    <div class="row" style="flex-wrap:wrap">
      <a id="openAppBtn" class="btn btn-pri" href="#">Open in Aria App</a>
      <button id="toggleLiveBtn" class="btn hide" type="button">Listen Live: Off</button>
    </div>
  </div>

  <div id="joinCard" class="card col">
    <h2>Join in Browser (No App Needed)</h2>
    <input id="nameInput" placeholder="Your display name" maxlength="32"/>
    <input id="roomInput" placeholder="Room code (e.g. 9SN2SU)" maxlength="12"/>
    <input id="pinInput" placeholder="Room PIN (if required)" inputmode="numeric" maxlength="10"/>
    <div id="joinErr" class="err hide"></div>
    <button id="joinBtn" class="btn btn-pri" type="button">Join Room</button>
  </div>

  <div id="roomArea" class="col hide">
    <div class="card col">
      <div class="row">
        <img id="npArt" class="art hide" alt=""/>
        <div style="min-width:0;flex:1">
          <div id="npTitle" style="font-weight:800;font-size:15px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">Nothing playing yet</div>
          <div id="npArtist" class="mut" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">Waiting for host...</div>
          <div class="prog"><div id="npBar"></div></div>
        </div>
      </div>
      <div id="ytWrap" class="hide" style="position:relative;border-radius:12px;overflow:hidden;background:#000;aspect-ratio:16/9">
        <iframe id="ytFrame" allow="autoplay; encrypted-media" style="width:100%;height:100%;border:0"></iframe>
      </div>
      <div class="row between">
        <span id="guestCount" class="mut">0 online</span>
        <button id="unlockAudioBtn" class="btn btn-sm hide" type="button">Tap to Unlock Audio</button>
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
      <h2>Search &amp; Request a Song</h2>
      <div class="row">
        <input id="searchInput" placeholder="Search YouTube Music or Host Library..."/>
        <button id="searchBtn" class="btn btn-pri" type="button">Search</button>
      </div>
      <div id="searchResults" class="list"></div>
    </div>

    <div class="card col">
      <h2>Up Next &amp; Requests</h2>
      <div id="queueList" class="list"><div class="mut">Queue is empty</div></div>
    </div>
  </div>
</div>
<script>
(async()=>{
  const $=id=>document.getElementById(id);
  const qp=new URLSearchParams(location.search);
  const fp=new URLSearchParams((location.hash||'').replace(/^#/,''));
  let code=(qp.get('room')||qp.get('code')||'').toUpperCase().replace(/[^A-Z0-9]/g,'').slice(0,12);
  let secret=fp.get('k')||'';
  let pin=fp.get('p')||qp.get('pin')||'';
  const relayWs=(qp.get('relay')||location.origin.replace(/^https:/i,'wss:').replace(/^http:/i,'ws:')).replace(/\\/+$/,'');
  $('roomInput').value=code;
  $('pinInput').value=pin;
  $('nameInput').value=sessionStorage.getItem('aria_guest_name')||'';
  const makeAppUrl=()=>{
    const s=new URLSearchParams({relay:relayWs});
    const f=[];if(secret)f.push('k='+encodeURIComponent(secret));if(pin)f.push('p='+encodeURIComponent(pin));
    return code?'aria://together/'+encodeURIComponent(code)+'?'+s.toString()+(f.length?'#'+f.join('&'):''):'aria://';
  };
  $('openAppBtn').href=makeAppUrl();
  if(!code||!secret){$('statusBadge').textContent='Paste Invite Link';$('roomMeta').textContent='Open the full Aria invite link containing #k= secret key to join securely.';}
  else{$('statusBadge').textContent=code;$('roomMeta').textContent='End-to-end encrypted relay guest mode';}

  let key=null,ws=null,joined=false,guestId='web_'+Math.random().toString(36).slice(2,10),sessionToken='',liveOn=false,activeYtId='',state={now_playing:null,requests:[],guests:[],is_playing:false,position_sec:0,pos_ts:0};
  const pending=new Map();
  const toB64=u8=>btoa(String.fromCharCode(...u8)).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/g,'');
  const fromB64=s=>{const p=s.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((s.length+3)%4);const b=atob(p);const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
  async function deriveKey(c,s){const e=new TextEncoder();const ikm=await crypto.subtle.importKey('raw',e.encode(c.toUpperCase()+':'+s),'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:e.encode('aria-listen-hub-e2ee-v1'),info:e.encode('room-envelope')},ikm,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
  async function hashChan(c,s){const buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode('aria-relay-channel-v1:'+c.toUpperCase()+':'+s));return Array.from(new Uint8Array(buf)).slice(0,16).map(b=>b.toString(16).padStart(2,'0')).join('');}
  async function sendEnv(obj){if(!ws||ws.readyState!==1||!key)return false;const iv=new Uint8Array(12);crypto.getRandomValues(iv);const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify({...obj,ts:Date.now()}))));ws.send(JSON.stringify({v:1,iv:toB64(iv),ct:toB64(ct)}));return true;}
  function rpc(op,payload){return new Promise(res=>{const id='r_'+Math.random().toString(36).slice(2,9);const t=setTimeout(()=>{pending.delete(id);res(null);},8000);pending.set(id,v=>{clearTimeout(t);res(v);});sendEnv({op,rpc_id:id,guest_id:guestId,session_token:sessionToken,...(payload||{})});});}
  function burst(em){const el=document.createElement('div');el.className='burst';el.textContent=em;el.style.left=(40+Math.random()*20)+'%';document.body.appendChild(el);setTimeout(()=>el.remove(),1550);}
  function syncYt(cmd,args){const fr=$('ytFrame');if(!fr||!fr.contentWindow||!activeYtId)return;try{fr.contentWindow.postMessage(JSON.stringify({event:'command',func:cmd,args:args||[]}),'*');}catch{}}
  function render(){
    const np=state.now_playing;
    $('npTitle').textContent=np?.title||'Nothing playing yet';
    $('npArtist').textContent=np?.artist||'Waiting for host...';
    const art=np?.youtube_id?'https://i.ytimg.com/vi/'+encodeURIComponent(np.youtube_id)+'/hqdefault.jpg':(np?.artwork_url||np?.art_url||'');
    if(art){$('npArt').src=art;$('npArt').classList.remove('hide');}else{$('npArt').classList.add('hide');}
    $('guestCount').textContent=((state.guests||[]).length||1)+' online';
    const q=(state.requests||[]);
    $('queueList').innerHTML=q.length?q.map(r=>'<div class="item"><div style="min-width:0;flex:1"><div style="font-size:13px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+esc(r.title||'')+'</div><div class="mut">'+esc(r.artist||'')+' · '+esc(r.guest_name||r.requested_by||'Guest')+'</div></div><button class="btn btn-sm" data-vote="'+esc(r.id||'')+'">▲ '+(r.votes||1)+'</button></div>').join(''):'<div class="mut">Queue is empty</div>';
    $('queueList').querySelectorAll('[data-vote]').forEach(b=>b.onclick=()=>sendEnv({op:'vote',req_id:b.dataset.vote,guest_id:guestId,guest_name:$('nameInput').value.trim()||'Guest'}));
    if(liveOn&&np?.youtube_id&&np.youtube_id!==activeYtId){activeYtId=np.youtube_id;$('ytWrap').classList.remove('hide');$('ytFrame').src='https://www.youtube-nocookie.com/embed/'+encodeURIComponent(activeYtId)+'?enablejsapi=1&autoplay=1&playsinline=1&controls=1&rel=0';$('unlockAudioBtn').classList.remove('hide');}
    else if(liveOn&&activeYtId){syncYt(state.is_playing?'playVideo':'pauseVideo');}
  }
  function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
  setInterval(()=>{const np=state.now_playing;const dur=Number(np?.duration_ms?np.duration_ms/1000:np?.duration||0);if(!dur)return;const elapsed=state.is_playing?Math.max(0,(Date.now()-(state.pos_ts||Date.now()))/1000):0;const pct=Math.min(100,Math.max(0,(((state.position_sec||0)+elapsed)/dur)*100));$('npBar').style.width=pct+'%';},500);
  $('toggleLiveBtn').onclick=()=>{liveOn=!liveOn;$('toggleLiveBtn').textContent='Listen Live: '+(liveOn?'On':'Off');if(!liveOn){activeYtId='';$('ytFrame').src='about:blank';$('ytWrap').classList.add('hide');$('unlockAudioBtn').classList.add('hide');}else{render();}};
  $('unlockAudioBtn').onclick=()=>{syncYt('unMute');syncYt('playVideo');$('unlockAudioBtn').classList.add('hide');};
  $('rxBar').querySelectorAll('[data-e]').forEach(b=>b.onclick=()=>{burst(b.dataset.e);sendEnv({op:'reaction',emoji:b.dataset.e,guest_name:$('nameInput').value.trim()||'Guest',combo:1});});
  $('searchBtn').onclick=async()=>{
    const q=$('searchInput').value.trim();if(!q)return;$('searchResults').innerHTML='<div class="mut">Searching...</div>';
    const res=await rpc('browse_songs',{q,source:'all',limit:16,offset:0});
    const list=(res?.songs||res?.results||[]).slice(0,16);
    $('searchResults').innerHTML=list.length?list.map((t,i)=>'<div class="item"><div style="min-width:0;flex:1"><div style="font-size:13px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+esc(t.title||'')+'</div><div class="mut">'+esc(t.artist||t.channel||'')+'</div></div><button class="btn btn-sm btn-pri" data-req="'+i+'">Request</button></div>').join(''):'<div class="mut">No results found</div>';
    $('searchResults').querySelectorAll('[data-req]').forEach(b=>b.onclick=async()=>{const t=list[+b.dataset.req];if(!t)return;b.textContent='Sent';b.disabled=true;await sendEnv({op:'request_song',guest_id:guestId,session_token:sessionToken,guest_name:$('nameInput').value.trim()||'Guest',song:{song_uid:t.song_uid||'',title:t.title,artist:t.artist||t.channel||'',youtube_id:t.videoId||t.video_id||t.youtube_id||'',duration:Number(t.duration_sec||t.duration||0),source:t.source||'ytm'}});});
  };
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
      $('statusBadge').textContent='Live · '+code;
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
        if(m.op==='rpc_response'&&m.rpc_id&&pending.has(m.rpc_id)){pending.get(m.rpc_id)(m.data??null);pending.delete(m.rpc_id);return;}
        if(m.op==='reaction'&&m.emoji){burst(m.emoji);return;}
        if(m.op==='join_result'&&String(m.guest_id||'')===guestId){
          if(m.status==='ok'){if(m.session_token)sessionToken=m.session_token;joined=true;$('joinCard').classList.add('hide');$('roomArea').classList.remove('hide');$('toggleLiveBtn').classList.remove('hide');}
          else if(m.status==='pending_approval'){$('joinErr').textContent='Waiting for host approval...';$('joinErr').classList.remove('hide');}
          else{$('joinErr').textContent=m.error||'Invalid or missing room PIN';$('joinErr').classList.remove('hide');$('joinBtn').textContent='Join Room';$('joinBtn').disabled=false;}
          return;
        }
        if(m.op==='request_ack'&&String(m.guest_id||'')===guestId){$('roomMeta').textContent='Requested: '+(m.title||'Track');return;}
        if(m.op==='room_closed'){state.now_playing=null;$('statusBadge').textContent='Room Closed';$('roomMeta').textContent='Host ended this Listen Hub session.';return;}
        if(m.op==='state_sync'&&m.state){state={...state,...m.state,is_playing:Boolean(m.state.now_playing?.is_playing),position_sec:Number(m.state.now_playing?.position||0),pos_ts:Date.now()};render();}
        if(m.op==='playback_tick'){state.is_playing=Boolean(m.is_playing);if(typeof m.position==='number')state.position_sec=m.position;state.pos_ts=Date.now();if(m.youtube_id&&state.now_playing)state.now_playing.youtube_id=m.youtube_id;render();}
      }catch{}
    };
    ws.onclose=()=>{if(pingT)clearInterval(pingT);$('statusBadge').textContent='Disconnected';$('joinBtn').textContent='Reconnect';$('joinBtn').disabled=false;};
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
