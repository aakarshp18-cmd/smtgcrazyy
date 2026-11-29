# SMTG Crazy — Showcase, Mobile PWA & Co-Founder POS

Interactive showcase landing page and protected two-co-founder Point of Sale (POS), recipe costing, stock tracker, expense log, and profit-split app for **SomethingCrazy (Indiranagar)**.

Built with zero external npm runtime dependencies using a hardened Node.js HTTP server (`server.js`), an interactive video showcase + responsive Tailwind frontend (`index.html`), and an installable Mobile PWA (`manifest.webmanifest` + `sw.js`).

---

## Features

- **Interactive Showcase Landing Page**:
  - Continuous looping showcase video ([`WhatsApp_Video_2026-11-29_at_7.54.47_PM.mp4`](WhatsApp_Video_2026-11-29_at_7.54.47_PM.mp4)) synced to all 6 iced signature drinks (`Iced Vanilla Latte`, `Iced Americano`, `Sugar-Free Vanilla Latte`, `Vietnamese Iced Coffee`, `Iced Mocha Latte`, `Iced Biscoff Latte`).
  - Tap, swipe (vertical or horizontal on mobile), mouse-wheel scroll, click right-edge dots, or use the mobile drink pill bar to jump directly to any drink.
  - Responsive layout: full-frame fit on mobile portrait (`< 768px`) and full-bleed cover on desktop (`md+`), with no front-page pricing and taste-only descriptions.
- **Protected Co-Founder Backend (Two-User Access)**:
  - Server-side scrypt-hashed 4-digit PIN authentication for **Eshaan** and **Aakarsh** with per-IP brute-force rate limiting and signed `HttpOnly` HMAC-SHA256 cookies (`smtc_session`).
  - One-tap **Back** buttons on both the PIN lock screen and POS header to return to the showcase anytime.
- **Real-Time Multi-Device Sync**:
  - Server-Sent Events (`/api/events`) broadcast shift updates live across devices on Wi-Fi or over deployed HTTPS.
  - Optional hidden server-side Firebase RTDB backup (`FIREBASE_RTDB_URL` / `FIREBASE_AUTH_SECRET`) — credentials stay strictly in `server.js` / `data/secrets.json` and are never exposed to browsers.
- **POS, Recipes, Stock, Spend & Profit Split**:
  - Tap `+`/`−` on active drinks to record sales per payment method (Eshaan UPI, Aakarsh UPI, Cash) and automatically deduct exact recipe ingredients.
  - Manage menu recipes, restock/inventory counts with low-stock alerts, log ad-hoc expenses, and calculate exact co-founder profit splits (`50/50`, `70/30`, or `30/70`) + settlement balances.
- **Installable Mobile App (PWA)**:
  - Works smoothly in phone browsers and installs cleanly to the home screen on Android (`Add to Home Screen` / **App** button) and iPhone Safari (*Share → Add to Home Screen*).

---

## Project Structure

```text
.
├── server.js                              # Zero-dependency Node.js HTTP server, auth, SSE sync & Range video streaming
├── index.html                             # Landing video showcase, PIN lock screen & full POS workspace UI
├── sw.js                                  # Service Worker (bypasses API & MP4 Range streams cleanly)
├── manifest.webmanifest                   # PWA manifest
├── icon-192.png / icon-512.png / icon.svg # App icons
├── WhatsApp_Video_2026-11-29_at_7.54.47_PM.mp4 # Active showcase video
├── package.json                           # Node >=18 entry (`npm start`)
├── render.yaml                            # Render Blueprint configuration
├── Dockerfile                             # Container image definition (port 3456)
└── .gitignore                             # Keeps local data/, .env, node_modules/, and *.log private
```

---

## Run Locally

Requires **Node.js >= 18**.

```bash
npm start
```

The server starts on `0.0.0.0:3456` and prints both your local URL and LAN URL for phone testing on the same Wi-Fi:

- **Laptop**: `http://127.0.0.1:3456/`
- **Phone (same Wi-Fi)**: `http://<your-lan-ip>:3456/`
- **Health check**: `GET /healthz`

> Default initial PINs if environment variables aren't set: `1111` (Eshaan) and `2222` (Aakarsh). Change them immediately in **Settings** inside the app or via environment variables.

---

## Environment Variables

| Variable | Description | Default |
| --- | --- | --- |
| `PORT` | HTTP server listen port | `3456` |
| `DATA_DIR` | Directory where `secrets.json` and `store.json` persist | `./data` |
| `SESSION_SECRET` | Secret key used to sign HMAC session cookies | Auto-generated random hex |
| `ESHAAN_PIN` | Initial 4-digit PIN for Co-Founder 1 | `1111` |
| `AAKARSH_PIN` | Initial 4-digit PIN for Co-Founder 2 | `2222` |
| `FIREBASE_RTDB_URL` | Optional hidden Firebase RTDB URL for backup mirror | `""` |
| `FIREBASE_AUTH_SECRET` | Optional Firebase database auth secret/token | `""` |

---

## Deploy Online (For Use Anywhere)

### Render (Blueprint)
This repository includes [`render.yaml`](render.yaml) configured for a Node web service (`startCommand: node server.js`, `healthCheckPath: /healthz`).
1. Connect your GitHub repository (`aakarshp18-cmd/smtgcrazyy`) in Render.
2. Set `ESHAAN_PIN`, `AAKARSH_PIN`, and optionally `FIREBASE_RTDB_URL` / `FIREBASE_AUTH_SECRET` in Render environment variables.
3. Open your deployed `https://<app>.onrender.com` URL on both co-founder phones and install as a mobile app.

### Docker
```bash
docker build -t smtgcrazy .
docker run -d -p 3456:3456 -v smtgcrazy_data:/app/data smtgcrazy
```
