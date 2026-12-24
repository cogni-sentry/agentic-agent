import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const port = Number(process.env.MOCK_GUARD_DASHBOARD_PORT || 18092);
const apiPort = Number(process.env.MOCK_GUARD_PORT || 18091);
const token = "e2e-local-token";
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const webRoot = path.join(root, "internal", "ui", "desktopweb");
const assetRoot = path.join(webRoot, "assets");
const mime = {
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
};

function proxyAPI(request, response) {
  const upstream = http.request({
    hostname: "127.0.0.1",
    port: apiPort,
    path: request.url,
    method: request.method,
    headers: { ...request.headers, host: `127.0.0.1:${apiPort}` },
  }, source => {
    response.writeHead(source.statusCode || 502, source.headers);
    source.pipe(response);
  });
  upstream.on("error", () => {
    response.writeHead(502, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("mock Guard unavailable");
  });
  request.pipe(upstream);
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url || "/", `http://127.0.0.1:${port}`);
  if (url.pathname.startsWith("/api/")) {
    proxyAPI(request, response);
    return;
  }
  try {
    if (url.pathname.startsWith("/assets/")) {
      const relative = path.normalize(decodeURIComponent(url.pathname.slice("/assets/".length)));
      if (relative.startsWith("..") || path.isAbsolute(relative)) {
        response.writeHead(400).end("invalid asset path");
        return;
      }
      const file = path.join(assetRoot, relative);
      const content = await fs.readFile(file);
      response.writeHead(200, {
        "Content-Type": mime[path.extname(file)] || "application/octet-stream",
        "Cache-Control": "public, max-age=31536000, immutable",
      });
      response.end(content);
      return;
    }
    const index = await fs.readFile(path.join(webRoot, "index.html"), "utf8");
    response.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    });
    response.end(index.replaceAll("__UI_TOKEN__", token));
  } catch {
    response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("not found");
  }
});

server.listen(port, "127.0.0.1");
