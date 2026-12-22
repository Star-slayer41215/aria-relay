# Deploy Your Own Aria Relay (Free Tier)

`aria-relay` is a tiny, zero-knowledge WebSocket relay for **remote Listen Hub rooms** (phone-to-phone across different networks with no Desktop PC required). It runs on Cloudflare Workers + SQLite Durable Objects free tier (`100,000` requests/day free, WebSocket hibernation, zero audio bytes, AES-256-GCM E2E-encrypted envelopes only).

> **Important — Use a Free Account With NO Billing Method:**
> Always deploy using a **Cloudflare Free** account with **no credit card or billing info attached**. On the Free plan (`100,000` requests/day, `13,000` GB-s/day, SQLite Durable Objects), going over the limit simply **pauses requests until midnight UTC** with **zero possibility of surprise charges**. Do not attach a payment method or upgrade to Workers Paid unless you intentionally want paid overage billing.

> **How the template repo is used:**
> The public `aria-relay` GitHub repo (`worker.js` + `wrangler.toml`) is referenced **only once** as a read-only template when creating your own copy on Cloudflare. After deployment, all rooms and traffic run exclusively on **your own** Cloudflare account and quota — nothing touches the template maintainer's account or limits.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Star-slayer41215/aria-relay)

## Prerequisites
- A **free** [Cloudflare account](https://dash.cloudflare.com/sign-up/workers-and-pages) (**do NOT add billing/card details** — Workers Free + SQLite Durable Objects need no payment method).
- [Node.js](https://nodejs.org/) installed locally *(only needed for Option A CLI)*.

## Option A — CLI Deploy (Recommended, ~60 seconds)
```powershell
cd aria-relay
npx wrangler@latest login
npx wrangler@latest deploy
```

Wrangler prints your personal Worker URL:
```text
https://aria-relay.<your-subdomain>.workers.dev
```

Verify it responds:
```powershell
curl https://aria-relay.<your-subdomain>.workers.dev
```
Expected JSON:
```json
{"status":"ok","service":"aria-relay","protocol":"e2ee-v1"}
```

## Option B — Mobile-Only / Zero CLI (Recommended for Phone Users)
Cloudflare requires parsing `wrangler.toml` during deployment to create the free-tier SQLite Durable Object (`AriaRelayRoom`) — pasting `worker.js` alone in **Edit code** will not register a brand-new SQLite Durable Object class.

Instead, host just `aria-relay/worker.js` + `aria-relay/wrangler.toml` in a tiny public GitHub repo (`https://github.com/Star-slayer41215/aria-relay`), then any phone user can deploy in ~60 seconds with **no PC and no CLI**:

### One-Tap "Deploy to Cloudflare" Link
Open this URL in your phone browser:
```text
https://deploy.workers.cloudflare.com/?url=https://github.com/Star-slayer41215/aria-relay
```
1. Sign in to your **free** Cloudflare account (**no credit card / billing info**).
2. Connect your **GitHub** account and turn **ON** **`Create private Git repository`** so your copy stays private (you don't need a public repo).
3. Tap **Create and Deploy** — Cloudflare automatically reads `wrangler.toml`, provisions the free SQLite `AriaRelayRoom` Durable Object, and deploys the Worker.
4. Copy your printed `https://aria-relay.<your-subdomain>.workers.dev` URL.

### Or Dashboard Git Import (Phone Browser)
1. Open **https://dash.cloudflare.com/** → **Build → Compute → Workers & Pages** → **Create application**.
2. Choose **Import a repository**, connect GitHub, and select your `aria-relay` repo (or set Root directory to `aria-relay`).
3. Tap **Deploy** — Cloudflare parses `wrangler.toml` and registers `ARIA_ROOMS` / `AriaRelayRoom` automatically.
4. Copy the Worker URL from the top of the project page.

> **Deploy badge:** You can embed the official badge in a README:
> ```markdown
> [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Star-slayer41215/aria-relay)
> ```

## Connect in Aria
1. Replace `https://` with **`wss://`** (e.g. `wss://aria-relay.<your-subdomain>.workers.dev`).
2. Open **Listen Hub → Settings → Show Advanced: Self-Hosted Sync Relay**.
3. Paste your `wss://` URL (it saves automatically).

> **Privacy note:** Room secrets always stay inside the `#k=` URL fragment on client devices and are never transmitted to or stored by the relay.
