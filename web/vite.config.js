// Vite configuration for the snag dashboard.
//
// The production build goes straight into internal/webui/dist, which the
// snag binary embeds. The output must run under the control API's strict
// Content-Security-Policy (script-src 'self'; style-src 'self'), so
// index.html gets no inline scripts or styles: CSS is extracted to files
// and the module preload polyfill (an inline helper) is disabled.
import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { fileURLToPath } from 'node:url';

const outDir = fileURLToPath(new URL('../internal/webui/dist', import.meta.url));
const devAPI = process.env.SNAG_DEV_API || 'http://127.0.0.1:8475';
const devOrigin = new URL(devAPI).origin;

// The API only accepts mutations and WebSocket upgrades whose Origin is
// its own address. The dev proxy presents a request as same-origin only
// when it comes from the dev server's own page: its Origin must be
// http://<Host> and Host a loopback name with the port the dev server
// accepted the connection on. Any other Origin (for example a page on
// another 127.0.0.1 port, which is same-site and so gets the session
// cookie) is passed through unchanged and the API refuses it with 403.
const loopbackNames = ['127.0.0.1', 'localhost', '[::1]'];
function fromDevServer(req) {
  const origin = req.headers.origin;
  const host = req.headers.host;
  const port = req.socket && req.socket.localPort;
  if (!origin || !host || !port) return false;
  const own = loopbackNames.map((name) => `http://${name}:${port}`);
  return origin === `http://${host}` && own.includes(origin);
}
function sameOrigin(proxy) {
  const rewrite = (proxyReq, req) => {
    if (proxyReq.getHeader('origin') && fromDevServer(req)) proxyReq.setHeader('origin', devOrigin);
  };
  proxy.on('proxyReq', rewrite);
  proxy.on('proxyReqWs', rewrite);
}
const target = { target: devAPI, changeOrigin: true, configure: sameOrigin };

// Svelte's runtime error messages end with a documentation link. The
// dashboard ships no external URLs at all, so the links are reduced to
// the error code (for example "... svelte error: effect_orphan").
const stripDocLinks = {
  name: 'snag-strip-doc-links',
  renderChunk(code) {
    if (!code.includes('https://svelte.dev/e/')) return null;
    return { code: code.replaceAll('https://svelte.dev/e/', 'svelte error: '), map: null };
  },
};

export default defineConfig({
  base: '/',
  plugins: [svelte({ compilerOptions: { css: 'external' } }), stripDocLinks],
  build: {
    outDir,
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    target: 'es2022',
    cssCodeSplit: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    reportCompressedSize: false,
  },
  server: {
    host: '127.0.0.1',
    // The dev server proxies the API so the session cookie stays
    // same-origin. Open http://127.0.0.1:5173/auth?t=<token> once.
    proxy: {
      '/v1/events': { ...target, ws: true },
      '/v1': target,
      '/auth': target,
      '/metrics': target,
    },
  },
});
