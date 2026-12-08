import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { routeRequest } from "./src/router.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3403);

const server = http.createServer(async (req, res) => {
  const urlPath = new URL(req.url, `http://localhost:${PORT}`).pathname;
  if (urlPath === "/" || urlPath === "/index.html") {
    const html = fs.readFileSync(path.join(__dirname, "public", "index.html"), "utf8");
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
    return;
  }
  if (urlPath === "/icon.svg") {
    const svg = fs.readFileSync(path.join(__dirname, "public", "icon.svg"), "utf8");
    res.writeHead(200, { "Content-Type": "image/svg+xml" });
    res.end(svg);
    return;
  }
  return routeRequest(req, res);
});

server.listen(PORT, () => {
  console.log(`AgentRead x402 listening on http://localhost:${PORT}`);
});
