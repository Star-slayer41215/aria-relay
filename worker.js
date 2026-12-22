/**
 * Aria Control-Plane Relay — Cloudflare Worker + Durable Object (MIT / Apache-2.0).
 *
 * Clean-room, zero-knowledge relay for standalone phone-to-phone Listen Hub (R775).
 * - Relays ONLY opaque E2E-encrypted envelopes (AES-256-GCM; key derived client-side
 *   from room_code + #k= fragment secret — this Worker NEVER sees track titles, chat,
 *   or usernames!).
 * - Zero audio bytes traverse this relay: each phone streams independently (local copy
 *   or YouTube Music auto-fallback).
 * - Supports WebSocket hibernation for $0/month Cloudflare free-tier operation.
 */

export class AriaRelayRoom {
    constructor(state) {
        this.state = state;
        this.preview = null;
        this.createdAt = 0;
        this.expiresAt = 0;
    }

    async fetch(request) {
        const url = new URL(request.url);
        const now = Date.now();

        if (url.pathname.endsWith('/preview') && request.method === 'GET') {
            if (!this.expiresAt || now > this.expiresAt) {
                return Response.json({ status: 'error', code: 'ROOM_NOT_FOUND' }, { status: 404 });
            }
            const sockets = this.state.getWebSockets();
            return Response.json({
                status: 'ok',
                memberCount: sockets.length,
                maxMembers: 16,
                expiresAt: this.expiresAt,
                preview: this.preview,
            });
        }

        if (request.headers.get('Upgrade') !== 'websocket') {
            return new Response('Expected WebSocket Upgrade', { status: 426 });
        }

        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        if (!this.createdAt || now > this.expiresAt) {
            this.createdAt = now;
        }
        this.expiresAt = now + 6 * 3600 * 1000; // 6-hour rolling TTL

        this.state.acceptWebSocket(server);
        return new Response(null, { status: 101, webSocket: client });
    }

    async webSocketMessage(ws, message) {
        if (typeof message !== 'string' || message.length > 65536) return;
        this.expiresAt = Date.now() + 6 * 3600 * 1000;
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

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const m = url.pathname.match(/^\/relay\/([A-Za-z0-9_-]{8,64})(\/preview)?$/);
        if (!m) {
            return Response.json(
                { status: 'ok', service: 'aria-relay', protocol: 'e2ee-v1' },
                { status: 200 }
            );
        }
        const roomHash = m[1];
        const id = env.ARIA_ROOMS.idFromName(roomHash);
        const stub = env.ARIA_ROOMS.get(id);
        return stub.fetch(request);
    },
};
