const express = require("express");
const dns = require("node:dns").promises;
const net = require("node:net");
const ipaddr = require("ipaddr.js");
const cheerio = require("cheerio");

const app = express();
const PORT = process.env.PORT || 3000;
const ACCESS_KEY = process.env.PROXY_KEY;
const MAX_BYTES = 8 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 15000;

if (!ACCESS_KEY || ACCESS_KEY.length < 20) {
  console.error("Set PROXY_KEY to a random secret of at least 20 characters.");
  process.exit(1);
}

app.disable("x-powered-by");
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
  return url;
}

function proxyPath(target) {
  return "/browse/" + Buffer.from(target.href).toString("base64url");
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

function rewriteUrl(value, baseUrl) {
  if (!value) return value;
  const trimmed = value.trim();
  if (!trimmed || trimmed.startsWith("#") ||
      /^(data:|blob:|javascript:|mailto:|tel:)/i.test(trimmed)) return value;
  try {
    const absolute = new URL(trimmed, baseUrl);
    if (!["http:", "https:"].includes(absolute.protocol)) return value;
    return proxyPath(absolute);
  } catch {
    return value;
  }
}

function rewriteCss(css, baseUrl) {
  // Rewrite common CSS url(...) and @import "..." references.
  return css
    .replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (match, quote, url) =>
      `url("${rewriteUrl(url, baseUrl).replace(/"/g, "%22")}")`)
    .replace(/@import\s+(['"])(.*?)\1/gi, (match, quote, url) =>
      `@import "${rewriteUrl(url, baseUrl)}"`);
}

function rewriteHtml(html, baseUrl) {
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
      if (value) $(element).attr(attr, rewriteUrl(value, baseUrl));
    }
    for (const attr of ["srcset", "imagesrcset"]) {
      const value = $(element).attr(attr);
      if (value) {
        const rewritten = value.split(",").map(part => {
          const bits = part.trim().split(/\s+/);
          bits[0] = rewriteUrl(bits[0], baseUrl);
          return bits.join(" ");
        }).join(", ");
        $(element).attr(attr, rewritten);
      }
    }
    if ($(element).is("[style]")) {
      $(element).attr("style", rewriteCss($(element).attr("style"), baseUrl));
    }
  });

  $("style").each((_, el) => {
    $(el).text(rewriteCss($(el).text(), baseUrl));
  });

  // Make ordinary links and forms stay inside the proxy.
  $("a[href]").attr("referrerpolicy", "no-referrer");
  return $.html();
}

async function fetchTarget(startUrl, req) {
  let current = startUrl;
  for (let hop = 0; hop <= 5; hop++) {
    const safeUrl = await validateTarget(current);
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

      const response = await fetch(safeUrl, {
        method: req.method === "HEAD" ? "HEAD" : "GET",
        headers,
        redirect: "manual",
        signal: controller.signal
      });

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");
        await response.body?.cancel();
        if (!location || hop === 5) throw new Error("Redirect limit reached.");
        current = new URL(location, safeUrl).href;
        continue;
      }
      return { response, safeUrl };
    } finally {
      clearTimeout(timeout);
    }
  }
  throw new Error("Unable to follow destination.");
}

app.get("/browse/:token", async (req, res) => {
  if (req.get("x-proxy-key") !== ACCESS_KEY) {
    return res.status(401).send("Unauthorized. Return to the proxy home page.");
  }

  try {
    const target = decodeProxyPath(req.params.token);
    const { response, safeUrl } = await fetchTarget(target, req);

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
      return res.send(rewriteHtml(text, safeUrl.href));
    }

    if (/text\/css/i.test(type)) {
      const text = await response.text();
      if (Buffer.byteLength(text) > MAX_BYTES) {
        return res.status(413).send("This stylesheet exceeds the 8 MB testing limit.");
      }
      res.setHeader("Content-Type", type);
      return res.send(rewriteCss(text, safeUrl.href));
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

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Personal browsing proxy listening on ${PORT}`);
});