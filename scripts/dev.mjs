// Loopback-only preview. Every local caller shares one fictional owner.
import http from 'node:http';
import {localDB} from './store.mjs';
import app from '../worker/index.js';

const host = '127.0.0.1';
const args = process.argv.slice(2);
if (args.length && (args.length !== 2 || args[0] !== '--port' || !/^\d{4,5}$/.test(args[1]))) {
  throw Error('Only --port <1024-65535> is supported');
}
const port = Number(args[1] ?? 4173);
if (port < 1024 || port > 65535) throw Error('Invalid local port');
const authority = host + ':' + port;
const origin = 'http://' + authority;
const DB = localDB();
const server = http.createServer(async (req, res) => {
  const reject = status => { res.writeHead(status, {'cache-control':'no-store'}); res.end(); };
  try {
    if (req.headers.host !== authority || !req.url.startsWith('/') || req.url.startsWith('//'))
      return reject(403);
    const url = new URL(req.url, origin);
    if (url.origin !== origin || url.pathname === '/api/standby-host') return reject(403);
    if (!['GET','POST'].includes(req.method)) return reject(405);
    if ((req.headers.origin !== undefined || req.method === 'POST') && req.headers.origin !== origin)
      return reject(403);
    if (req.headers['sec-fetch-site'] && !['none','same-origin'].includes(req.headers['sec-fetch-site']))
      return reject(403);
    const headers = new Headers(req.headers);
    headers.set('oai-authenticated-user-id', 'local-test-only');
    const max = url.pathname === '/api/vault-sync' ? 2410000 :
      url.pathname === '/api/task-reviews' ? 18000 : 4096;
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > max) return reject(413);
      chunks.push(chunk);
    }
    const request = new Request(url, {
      method:req.method, headers, ...(total ? {body:Buffer.concat(chunks)} : {})
    });
    const result = await app.fetch(request, {DB});
    const data = Buffer.from(await result.arrayBuffer());
    res.writeHead(result.status, Object.fromEntries(result.headers));
    res.end(data);
  } catch { reject(400); }
});
server.on('close', () => DB.close());
server.listen(port, host, () => {
  console.log('Creator Vault preview at ' + origin + '/');
  console.log('Use fictional logins in a temporary browser profile. Local browser storage persists.');
});
