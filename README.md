# Personal Browsing Proxy

A best-effort website preview proxy designed for a private Render deployment.

## What it does

- Accepts an HTTP or HTTPS URL.
- Fetches the page through the Render server.
- Rewrites common HTML links, images, scripts, stylesheets, forms, `srcset`, and CSS `url(...)` references back through the proxy.
- Blocks non-public IP destinations and common local hostnames.
- Requires a private access key.
- Limits fetched resources to 8 MB and requests to 15 seconds.

## Important limitations

This is not a full browser engine or a universal proxy. Complex sites may fail due to JavaScript-generated URLs, WebSockets, service workers, cross-origin policies, authentication flows, streaming, anti-bot checks, or sites that depend on cookies. Some links and dynamic navigation may not be rewritten. Do not use it for sensitive accounts or private browsing.

The preview is sandboxed in an iframe, but this is still experimental software. Keep the service private, use a strong secret, and only access sites you are authorized to use.

## Deploy to Render

1. Create a GitHub repository and upload all files while preserving the folder structure.
2. In Render, choose **New → Web Service** and connect the repository.
3. Use:
   - Runtime: Node
   - Build command: `npm install`
   - Start command: `npm start`
4. Add environment variable `PROXY_KEY` with a long random value (at least 20 characters).
5. Deploy.

Render supplies `PORT` automatically.

## Run locally

Requires Node.js 20 or newer.

```bash
npm install
```

Set `PROXY_KEY` to a long random secret, then run:

```bash
npm start
```

Open http://localhost:3000.

## Health check

`/health` returns `{"ok":true}`. It does not expose the proxy.
