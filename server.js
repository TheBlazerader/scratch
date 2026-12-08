const express = require("express");
const crypto = require("node:crypto");
const dns = require("node:dns").promises;
const net = require("node:net");
const http = require("node:http");
const https = require("node:https");
const tls = require("node:tls");
const { Readable } = require("node:stream");
const { WispEndpointManager } = require("./wisp");
const ipaddr = require("ipaddr.js");
const cheerio = require("cheerio");

const app = express();
const PORT = process.env.PORT || 3000;
const ACCESS_KEY = process.env.PROXY_KEY;
const MAX_BYTES = 8 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 15000;
const SESSION_TTL_MS = 60 * 60 * 1000;
const sessions = new Map();
const WISP_AUTH_TOKEN = process.env.WISP_AUTH_TOKEN || "";
const wispManager = new WispEndpointManager((process.env.WISP_ENDPOINTS || "").split(/[\r\n,;]+/).filter(Boolean), WISP_AUTH_TOKEN);
const transportMode = ["auto", "direct", "wisp"].includes(process.env.PROXY_TRANSPORT) ? process.env.PROXY_TRANSPORT : "auto";

if (!ACCESS_KEY || ACCESS_KEY.length < 20) {
  console.error("Set PROXY_KEY to a random secret of at least 20 characters.");
  process.exit(1);
}

app.disable("x-powered-by");
app.set("trust proxy", 1);

// The static frontend may be hosted separately (for example, on GitHub Pages).
// No cookies or credentialed CORS are used; access is controlled by short-lived sessions.
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "x-proxy-key");
  res.setHeader("Access-Control-Expose-Headers", "X-Proxy-Transport");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
app.use(express.static("public", { index: "index.html" }));

function isPublicAddress(address) {
  if (!ipaddr.isValid(address)) return false;
  const parsed = ipaddr.parse(address);
  // Only globally routable unicast addresses are allowed.
  return parsed.range() === "unicast";
}

async function validateTarget(input) {
  let url;
  try { url = new URL(input); } catch { throw new Error("Enter a valid URL."); }

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }
  if (url.username || url.password) {
    throw new Error("URLs containing credentials are not supported.");
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!hostname || hostname === "localhost" || hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") || hostname.endsWith(".internal")) {
    throw new Error("Local and private network destinations are blocked.");
  }

  let records;
  if (net.isIP(hostname)) {
    records = [{ address: hostname }];
  } else {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  }

  if (!records.length || records.some(r => !isPublicAddress(r.address))) {
    throw new Error("Private or non-public network destinations are blocked.");
  }
  return { url, address: records[0].address };
}

function proxyPath(target, backendBase, session) {
  const encoded = Buffer.from(target.href).toString("base64url");
  return `${backendBase}/browse/${encoded}?session=${encodeURIComponent(session)}`;
}

function decodeProxyPath(token) {
  let target;
  try {
    target = Buffer.from(token, "base64url").toString("utf8");
    if (!target || Buffer.from(target).toString("base64url") !== token) {
      throw new Error("Invalid address.");
    }
  } catch {
    throw new Error("Invalid proxy address.");
  }
  return target;
}

function rewriteUrl(value, baseUrl, backendBase, session) {
  if (!value) return value;
  const trimmed = value.trim();
  if (!trimmed || trimmed.startsWith("#") ||
      /^(data:|blob:|javascript:|mailto:|tel:)/i.test(trimmed)) return value;
  try {
    const absolute = new URL(trimmed, baseUrl);
    if (!["http:", "https:"].includes(absolute.protocol)) return value;
    return proxyPath(absolute, backendBase, session);
  } catch {
    return value;
  }
}

function rewriteCss(css, baseUrl, backendBase, session) {
  // Rewrite common CSS url(...) and @import "..." references.
  return css
    .replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (match, quote, url) =>
      `url("${rewriteUrl(url, baseUrl, backendBase, session).replace(/"/g, "%22")}")`)
    .replace(/@import\s+(['"])(.*?)\1/gi, (match, quote, url) =>
      `@import "${rewriteUrl(url, baseUrl, backendBase, session)}"`);
}

function rewriteHtml(html, baseUrl, backendBase, session) {
  const $ = cheerio.load(html, { decodeEntities: false });

  // Remove active elements that could escape the isolated preview context.
  $("base").remove();
  $("meta[http-equiv='refresh' i]").remove();

  const attributes = [
    "href", "src", "poster", "action", "formaction",
    "data", "cite", "background"
  ];
  $("*").each((_, element) => {
    for (const attr of attributes) {
      const value = $(element).attr(attr);
      if (value) $(element).attr(attr, rewriteUrl(value, baseUrl, backendBase, session));
    }
    for (const attr of ["srcset", "imagesrcset"]) {
      const value = $(element).attr(attr);
      if (value) {
        const rewritten = value.split(",").map(part => {
          const bits = part.trim().split(/\s+/);
          bits[0] = rewriteUrl(bits[0], baseUrl, backendBase, session);
          return bits.join(" ");
        }).join(", ");
        $(element).attr(attr, rewritten);
      }
    }
    if ($(element).is("[style]")) {
      $(element).attr("style", rewriteCss($(element).attr("style"), baseUrl, backendBase, session));
    }
  });

  $("style").each((_, el) => {
    $(el).text(rewriteCss($(el).text(), baseUrl, backendBase, session));
  });

  // Preserve real destinations so the parent can navigate without exposing
  // the Render URL in the browser's top-level address bar.
  $("a[href]").each((_, el) => {
    const original = $(el).attr("href");
    if (original) {
      try {
        const destination = new URL(original, baseUrl);
        if (["http:", "https:"].includes(destination.protocol)) {
          $(el).attr("data-proxy-destination", destination.href);
        }
      } catch {}
    }
    $(el).attr("referrerpolicy", "no-referrer");
  });

  // The sandboxed iframe can ask its parent to load a link in the preview.
  $("body").append(`<script>
    (() => {
      document.addEventListener("click", event => {
        const link = event.target && event.target.closest
          ? event.target.closest("a[data-proxy-destination]") : null;
        if (!link || event.defaultPrevented || event.button !== 0 ||
            event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        parent.postMessage({ type: "proxy-navigate", destination: link.getAttribute("data-proxy-destination") }, "*");
      }, true);
    })();
  <\/script>`);

  return $.html();
}

function requestOverWisp(url, req, manager, validatedAddress) {
  return new Promise(async (resolve, reject) => {
    const protocol = url.protocol === "https:" ? https : http;
    const port = Number(url.port || (url.protocol === "https:" ? 443 : 80));
    let agent;
    if (url.protocol === "https:") {
      agent = new https.Agent({ keepAlive: false });
      agent.createConnection = (options, callback) => {
        manager.openTunnel(validatedAddress || url.hostname.replace(/^\[|\]$/g, ""), port).then(tunnel => {
          const secure = tls.connect({
            socket: tunnel,
            servername: net.isIP(url.hostname) ? undefined : url.hostname,
            ALPNProtocols: ["http/1.1"]
          });
          secure.once("secureConnect", () => callback(null, secure));
          secure.once("error", callback);
        }).catch(callback);
        return undefined;
      };
    } else {
      agent = new http.Agent({ keepAlive: false });
      agent.createConnection = (_options, callback) => {
        manager.openTunnel(validatedAddress || url.hostname.replace(/^\[|\]$/g, ""), port).then(tunnel => callback(null, tunnel)).catch(callback);
        return undefined;
      };
    }

    const headers = {
      "user-agent": "PersonalTestingProxy/1.0",
      "accept": req.get("accept") || "*/*",
      "accept-language": req.get("accept-language") || "en-US,en;q=0.8",
      "connection": "close",
      "accept-encoding": "identity"
    };
    if (req.get("range")) headers.range = req.get("range");
    const request = protocol.request(url, { method: req.method === "HEAD" ? "HEAD" : "GET", headers, agent }, incoming => {
      const responseHeaders = new Headers();
      for (const [name, value] of Object.entries(incoming.headers)) {
        if (value !== undefined) responseHeaders.set(name, Array.isArray(value) ? value.join(", ") : String(value));
      }
      const body = incoming.statusCode === 204 || incoming.statusCode === 304 || req.method === "HEAD"
        ? null : Readable.toWeb(incoming);
      incoming.once("end", () => agent.destroy());
      resolve(new Response(body, { status: incoming.statusCode || 502, statusText: incoming.statusMessage, headers: responseHeaders }));
    });
    const timer = setTimeout(() => request.destroy(new Error("Wisp request timed out.")), FETCH_TIMEOUT_MS);
    request.once("close", () => clearTimeout(timer));
    request.once("error", error => { clearTimeout(timer); agent.destroy(); reject(error); });
    request.end();
  });
}

async function fetchTarget(startUrl, req) {
  let current = startUrl;
  for (let hop = 0; hop <= 5; hop++) {
    const validated = await validateTarget(current);
    const safeUrl = validated.url;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

    try {
      const headers = {
        "user-agent": "PersonalTestingProxy/1.0",
        "accept": req.get("accept") || "*/*",
        "accept-language": req.get("accept-language") || "en-US,en;q=0.8"
      };
      // Forward only a small allowlist; do not forward host, cookies or auth.
      if (req.get("range")) headers.range = req.get("range");

      let response;
      let usedTransport = "direct";
      if (transportMode !== "direct" && wispManager.configured) {
        try {
          response = await requestOverWisp(safeUrl, req, wispManager, validated.address);
          usedTransport = "wisp";
        } catch (wispError) {
          if (transportMode === "wisp") throw wispError;
          console.warn("Wisp transport failed; using direct backend fetch:", wispError.message);
          response = await fetch(safeUrl, {
            method: req.method === "HEAD" ? "HEAD" : "GET",
            headers,
            redirect: "manual",
            signal: controller.signal
          });
          usedTransport = "direct-fallback";
        }
      } else {
        if (transportMode === "wisp") throw new Error("Wisp transport is selected but WISP_ENDPOINTS is not configured.");
        response = await fetch(safeUrl, {
          method: req.method === "HEAD" ? "HEAD" : "GET",
          headers,
          redirect: "manual",
          signal: controller.signal
        });
      }

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");
        await response.body?.cancel();
        if (!location || hop === 5) throw new Error("Redirect limit reached.");
        current = new URL(location, safeUrl).href;
        continue;
      }
      return { response, safeUrl, transport: usedTransport };
    } finally {
      clearTimeout(timeout);
    }
  }
  throw new Error("Unable to follow destination.");
}

app.post("/session", (req, res) => {
  if (req.get("x-proxy-key") !== ACCESS_KEY) {
    return res.status(401).send("Incorrect proxy access key.");
  }
  const session = crypto.randomBytes(32).toString("base64url");
  sessions.set(session, Date.now() + SESSION_TTL_MS);
  res.setHeader("Cache-Control", "no-store");
  res.json({ session, expiresInSeconds: Math.floor(SESSION_TTL_MS / 1000) });
});

app.get("/browse/:token", async (req, res) => {
  const session = req.query.session;
  const expiresAt = typeof session === "string" ? sessions.get(session) : undefined;
  if (!expiresAt || expiresAt < Date.now()) {
    if (session) sessions.delete(session);
    return res.status(401).send("Session expired. Return to the proxy page and try again.");
  }

  try {
    const target = decodeProxyPath(req.params.token);
    const { response, safeUrl, transport } = await fetchTarget(target, req);
    const backendBase = `${req.protocol}://${req.get("host")}`;

    const type = response.headers.get("content-type") || "application/octet-stream";
    const declaredLength = Number(response.headers.get("content-length") || 0);
    if (declaredLength > MAX_BYTES) {
      await response.body?.cancel();
      return res.status(413).send("This resource exceeds the 8 MB testing limit.");
    }

    res.status(response.status);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    // This is a personal testing proxy: the preview is isolated in a sandboxed iframe.
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Proxy-Transport", transport);

    if (/text\/html/i.test(type)) {
      const text = await response.text();
      if (Buffer.byteLength(text) > MAX_BYTES) {
        return res.status(413).send("This page exceeds the 8 MB testing limit.");
      }
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Content-Security-Policy",
        "default-src * data: blob: 'unsafe-inline' 'unsafe-eval'; " +
        "img-src * data: blob:; media-src * data: blob:; " +
        "connect-src * data: blob:; frame-src *; object-src 'none';");
      return res.send(rewriteHtml(text, safeUrl.href, backendBase, session));
    }

    if (/text\/css/i.test(type)) {
      const text = await response.text();
      if (Buffer.byteLength(text) > MAX_BYTES) {
        return res.status(413).send("This stylesheet exceeds the 8 MB testing limit.");
      }
      res.setHeader("Content-Type", type);
      return res.send(rewriteCss(text, safeUrl.href, backendBase, session));
    }

    // Stream other assets with a hard byte cap.
    res.setHeader("Content-Type", type);
    if (!response.body) return res.end();
    const reader = response.body.getReader();
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BYTES) {
        await reader.cancel();
        if (!res.headersSent) res.status(413);
        return res.end("Resource exceeds the 8 MB testing limit.");
      }
      if (!res.write(Buffer.from(value))) {
        await new Promise(resolve => res.once("drain", resolve));
      }
    }
    res.end();
  } catch (error) {
    console.error("Proxy request failed:", error.message);
    if (!res.headersSent) res.status(502).send("Could not load this resource: " + error.message);
    else res.end();
  }
});

app.get("/health", (_req, res) => res.json({ ok: true }));
app.get("/transport", (req, res) => {
  if (req.get("x-proxy-key") !== ACCESS_KEY) return res.sendStatus(401);
  res.json({ mode: transportMode, wisp: wispManager.status(), fallback: transportMode === "auto" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Personal browsing proxy listening on ${PORT}`);
});