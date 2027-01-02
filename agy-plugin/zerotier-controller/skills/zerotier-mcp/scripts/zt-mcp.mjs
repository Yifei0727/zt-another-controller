#!/usr/bin/env node
/**
 * ZeroTier Console MCP bridge & CLI (zero external dependencies).
 *
 * Supports:
 *   - CLI mode: list-tools | tools | call <tool_name> [json_args] | status | revoke
 *   - MCP Stdio bridge mode: serve-stdio
 *
 * Env vars:
 *   ZT_MCP_BASE_URL   Base URL of the console (required, e.g. https://<your-host>/lan/console)
 *   ZT_MCP_AK         MCP client Access Key (required)
 *   ZT_MCP_SK         MCP client Secret Key (required)
 *   ZT_MCP_CACHE_DIR  Optional token cache directory (defaults to PLUGIN_DATA or ~/.cache/zt-mcp)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const REFRESH_SKEW_SECS = 60;
const LOCK_STALE_MS = 15_000;
const LOCK_TIMEOUT_MS = 12_000;
const REQUEST_TIMEOUT_MS = 30_000;

function normalizeBaseUrl(raw) {
  let u = String(raw || '').trim();
  if (!u) return '';
  while (u.endsWith('/')) u = u.slice(0, -1);
  if (u.endsWith('/mcp')) u = u.slice(0, -4);
  while (u.endsWith('/')) u = u.slice(0, -1);
  return u;
}

function getConfig() {
  const baseUrl = normalizeBaseUrl(process.env.ZT_MCP_BASE_URL);
  const ak = String(process.env.ZT_MCP_AK || '').trim();
  const sk = String(process.env.ZT_MCP_SK || '').trim();
  const cacheDir =
    String(process.env.ZT_MCP_CACHE_DIR || '').trim() ||
    String(process.env.PLUGIN_DATA || '').trim() ||
    path.join(os.homedir(), '.cache', 'zt-mcp');
  return { baseUrl, ak, sk, cacheDir };
}

function ensureCredentials(cfg) {
  const missing = [];
  if (!cfg.baseUrl) missing.push('ZT_MCP_BASE_URL');
  if (!cfg.ak) missing.push('ZT_MCP_AK');
  if (!cfg.sk) missing.push('ZT_MCP_SK');
  if (missing.length > 0) {
    throw new Error(
      `Missing required environment variable(s): ${missing.join(', ')}. Configure ZT_MCP_BASE_URL (e.g. https://<your-host>/lan/console) and issue AK/SK in the ZeroTier console under 授权与安全 -> MCP 智能体.`,
    );
  }
}

function resolveCacheFile(cfg) {
  const key = crypto
    .createHash('sha256')
    .update(`${cfg.baseUrl}|${cfg.ak}`)
    .digest('hex')
    .slice(0, 12);
  let dir = cfg.cacheDir;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.accessSync(dir, fs.constants.W_OK);
  } catch {
    dir = path.join(os.tmpdir(), 'zt-mcp-cache');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  return path.join(dir, `token-${key}.json`);
}

function readCache(cacheFile) {
  try {
    const raw = fs.readFileSync(cacheFile, 'utf8');
    const obj = JSON.parse(raw);
    if (obj && typeof obj === 'object') return obj;
  } catch {
    /* cache missing or corrupt */
  }
  return null;
}

function writeCacheAtomic(cacheFile, data) {
  const dir = path.dirname(cacheFile);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${cacheFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  try {
    fs.chmodSync(tmp, 0o600);
  } catch {
    /* ignore chmod failure on non-POSIX */
  }
  fs.renameSync(tmp, cacheFile);
  try {
    fs.chmodSync(cacheFile, 0o600);
  } catch {
    /* ignore */
  }
}

function removeCache(cacheFile) {
  try {
    fs.unlinkSync(cacheFile);
  } catch {
    /* ignore */
  }
}

function nowSecs() {
  return Math.floor(Date.now() / 1000);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withFileLock(lockPath, fn) {
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd = null;
  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeFileSync(fd, String(process.pid));
    } catch (err) {
      if (err && err.code === 'EEXIST') {
        try {
          const st = fs.statSync(lockPath);
          if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
            fs.unlinkSync(lockPath);
            continue;
          }
        } catch {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error('Timed out waiting for token refresh lock');
        }
        await sleep(40 + Math.floor(Math.random() * 60));
        continue;
      }
      throw err;
    }
  }
  try {
    return await fn();
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      /* ignore */
    }
    try {
      fs.unlinkSync(lockPath);
    } catch {
      /* ignore */
    }
  }
}

async function fetchWithTimeout(url, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function exchangeAkSk(cfg) {
  const resp = await fetchWithTimeout(`${cfg.baseUrl}/api/mcp/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'client_credentials',
      ak: cfg.ak,
      sk: cfg.sk,
    }),
  });
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`AK/SK token exchange failed (HTTP ${resp.status}): ${safeErrorSnippet(text)}`);
  }
  const pair = JSON.parse(text);
  if (!pair.access_token || !pair.expires_at) {
    throw new Error('Token endpoint returned incomplete token pair');
  }
  return pair;
}

async function refreshWithToken(cfg, refreshToken) {
  const resp = await fetchWithTimeout(`${cfg.baseUrl}/api/mcp/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      refresh_token: refreshToken,
      ak: cfg.ak,
    }),
  });
  if (resp.status === 400 || resp.status === 401) {
    return null;
  }
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`Refresh token request failed (HTTP ${resp.status}): ${safeErrorSnippet(text)}`);
  }
  const pair = JSON.parse(text);
  if (!pair.access_token || !pair.expires_at) {
    return null;
  }
  return pair;
}

function safeErrorSnippet(text) {
  try {
    const obj = JSON.parse(text);
    const msg = obj.error_description || obj.message || obj.error;
    if (msg) return String(msg).slice(0, 240);
  } catch {
    /* ignore */
  }
  return String(text || '').replace(/\s+/g, ' ').slice(0, 240);
}

let inFlightAuth = null;
let negotiatedProtocolVersion = null;
let rpcCounter = 1;

async function getValidAccessToken(cfg, { forceRefresh = false } = {}) {
  ensureCredentials(cfg);
  if (inFlightAuth) {
    return inFlightAuth;
  }

  const run = async () => {
    const cacheFile = resolveCacheFile(cfg);
    const lockPath = `${cacheFile}.lock`;
    return withFileLock(lockPath, async () => {
      const cached = readCache(cacheFile);
      const now = nowSecs();
      const stillValid =
        !forceRefresh &&
        cached &&
        typeof cached.access_token === 'string' &&
        cached.access_token.length > 0 &&
        Number(cached.expires_at) - REFRESH_SKEW_SECS > now;
      if (stillValid) {
        return cached.access_token;
      }

      // If another process refreshed while we waited for the lock and forced refresh
      // was triggered by a token that is now replaced, reuse the newer token directly.
      if (
        forceRefresh &&
        cached &&
        typeof cached.access_token === 'string' &&
        Number(cached.expires_at) - REFRESH_SKEW_SECS > now &&
        Number(cached.updated_at || 0) >= now - 2
      ) {
        return cached.access_token;
      }

      let nextPair = null;
      const canRefresh =
        cached &&
        typeof cached.refresh_token === 'string' &&
        cached.refresh_token.length > 0 &&
        Number(cached.refresh_expires_at || 0) - 10 > now;

      if (canRefresh) {
        nextPair = await refreshWithToken(cfg, cached.refresh_token);
      }
      if (!nextPair) {
        nextPair = await exchangeAkSk(cfg);
      }

      const saved = {
        access_token: nextPair.access_token,
        expires_at: Number(nextPair.expires_at),
        refresh_token: nextPair.refresh_token || '',
        refresh_expires_at: Number(nextPair.refresh_expires_at || 0),
        scope: nextPair.scope || '',
        updated_at: nowSecs(),
      };
      writeCacheAtomic(cacheFile, saved);
      return saved.access_token;
    });
  };

  inFlightAuth = run().finally(() => {
    inFlightAuth = null;
  });
  return inFlightAuth;
}

function parseSseOrJson(text, contentType) {
  const ct = String(contentType || '').toLowerCase();
  if (ct.includes('text/event-stream')) {
    const dataLines = text
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trim())
      .filter((line) => line && line !== '[DONE]');
    if (dataLines.length === 0) return null;
    return JSON.parse(dataLines[dataLines.length - 1]);
  }
  if (!text.trim()) return null;
  return JSON.parse(text);
}

async function mcpRequest(cfg, payload, allowRetry = true) {
  const token = await getValidAccessToken(cfg);
  const headers = {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  if (negotiatedProtocolVersion) {
    headers['MCP-Protocol-Version'] = negotiatedProtocolVersion;
  }

  const resp = await fetchWithTimeout(`${cfg.baseUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  });

  if (resp.status === 401 && allowRetry) {
    await getValidAccessToken(cfg, { forceRefresh: true });
    return mcpRequest(cfg, payload, false);
  }

  if (resp.status === 202) {
    return null;
  }

  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`MCP endpoint returned HTTP ${resp.status}: ${safeErrorSnippet(text)}`);
  }

  const parsed = parseSseOrJson(text, resp.headers.get('content-type'));
  if (
    payload &&
    payload.method === 'initialize' &&
    parsed &&
    parsed.result &&
    typeof parsed.result.protocolVersion === 'string'
  ) {
    negotiatedProtocolVersion = parsed.result.protocolVersion;
  }
  return parsed;
}

function makeRpcRequest(method, params = {}) {
  return {
    jsonrpc: '2.0',
    id: rpcCounter++,
    method,
    params,
  };
}

function writeJsonOut(obj) {
  process.stdout.write(`${JSON.stringify(obj, null, 2)}\n`);
}

function writeRpcLine(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function extractToolPayload(rpcResp) {
  if (!rpcResp) return { ok: true };
  if (rpcResp.error) {
    const err = new Error(rpcResp.error.message || `JSON-RPC error ${rpcResp.error.code}`);
    err.rpcError = rpcResp.error;
    throw err;
  }
  return rpcResp.result;
}

async function cmdListTools(cfg) {
  const result = extractToolPayload(await mcpRequest(cfg, makeRpcRequest('tools/list', {})));
  const tools = Array.isArray(result?.tools) ? result.tools : [];
  writeJsonOut({ count: tools.length, tools });
}

async function cmdCall(cfg, toolName, argsRaw) {
  if (!toolName) {
    throw new Error('Usage: zt-mcp.mjs call <tool_name> [json_args]');
  }
  let args = {};
  if (argsRaw !== undefined && argsRaw !== '') {
    try {
      args = JSON.parse(argsRaw);
    } catch (e) {
      throw new Error(`Invalid JSON arguments: ${e.message}`);
    }
    if (!args || typeof args !== 'object' || Array.isArray(args)) {
      throw new Error('Tool arguments must be a JSON object');
    }
  }
  const result = extractToolPayload(
    await mcpRequest(cfg, makeRpcRequest('tools/call', { name: toolName, arguments: args })),
  );
  writeJsonOut(result);
  if (result && result.isError) {
    process.exitCode = 1;
  }
}

async function cmdStatus(cfg) {
  const initResp = extractToolPayload(
    await mcpRequest(
      cfg,
      makeRpcRequest('initialize', {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'zt-mcp-cli', version: '1.0.0' },
      }),
    ),
  );
  const out = {
    baseUrl: cfg.baseUrl,
    serverInfo: initResp?.serverInfo || null,
    protocolVersion: initResp?.protocolVersion || null,
    instructions: initResp?.instructions || null,
  };
  for (const name of ['zt_controller_status', 'zt_node_status']) {
    try {
      const res = extractToolPayload(
        await mcpRequest(cfg, makeRpcRequest('tools/call', { name, arguments: {} })),
      );
      out[name] = res?.structuredContent ?? res;
    } catch (e) {
      out[name] = { error: e.message };
    }
  }
  writeJsonOut(out);
}

async function cmdRevoke(cfg) {
  ensureCredentials(cfg);
  const cacheFile = resolveCacheFile(cfg);
  const cached = readCache(cacheFile);
  let revoked = false;
  if (cached && cached.refresh_token) {
    try {
      const resp = await fetchWithTimeout(`${cfg.baseUrl}/api/mcp/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: cached.refresh_token }),
      });
      revoked = resp.ok;
    } catch {
      revoked = false;
    }
  }
  removeCache(cacheFile);
  writeJsonOut({ ok: true, remoteRevoked: revoked, cacheRemoved: true });
}

async function cmdServeStdio(cfg) {
  ensureCredentials(cfg);
  let buffer = '';
  let chain = Promise.resolve();

  const handleLine = async (rawLine) => {
    const line = rawLine.trim();
    if (!line) return;

    let msg;
    try {
      msg = JSON.parse(line);
    } catch (err) {
      process.stderr.write(`zt-mcp: invalid JSON on stdin: ${err.message}\n`);
      writeRpcLine({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      });
      return;
    }

    const isNotification =
      msg &&
      typeof msg === 'object' &&
      !Array.isArray(msg) &&
      !Object.prototype.hasOwnProperty.call(msg, 'id');

    try {
      const resp = await mcpRequest(cfg, msg);
      if (!isNotification && resp !== null && resp !== undefined) {
        writeRpcLine(resp);
      }
    } catch (err) {
      process.stderr.write(`zt-mcp: bridge error: ${err.message}\n`);
      if (!isNotification) {
        writeRpcLine({
          jsonrpc: '2.0',
          id: msg && typeof msg === 'object' && 'id' in msg ? msg.id : null,
          error: { code: -32000, message: err.message },
        });
      }
    }
  };

  await new Promise((resolve) => {
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      buffer += chunk;
      let nl = buffer.indexOf('\n');
      while (nl !== -1) {
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        chain = chain.then(() => handleLine(line));
        nl = buffer.indexOf('\n');
      }
    });
    process.stdin.on('end', () => {
      if (buffer.trim()) {
        const tail = buffer;
        buffer = '';
        chain = chain.then(() => handleLine(tail));
      }
      chain.then(resolve, resolve);
    });
    process.stdin.on('error', () => {
      chain.then(resolve, resolve);
    });
    process.stdin.resume();
  });
}

function printHelp() {
  process.stdout.write(`Usage: zt-mcp.mjs <command> [args]

Commands:
  list-tools | tools               List MCP tools authorized for the active AK/SK
  call <tool_name> [json_args]     Invoke an MCP tool with optional JSON object arguments
  status                           Initialize MCP and fetch controller/node status
  revoke                           Revoke cached refresh token and remove local cache
  serve-stdio                      Run stdio MCP bridge forwarding JSON-RPC to remote /mcp

Environment:
  ZT_MCP_BASE_URL   Console URL (required, e.g. https://<your-host>/lan/console)
  ZT_MCP_AK         Access Key (required)
  ZT_MCP_SK         Secret Key (required)
  ZT_MCP_CACHE_DIR  Optional token cache directory
`);
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printHelp();
    return;
  }

  const cfg = getConfig();
  switch (cmd) {
    case 'list-tools':
    case 'tools':
      await cmdListTools(cfg);
      break;
    case 'call':
      await cmdCall(cfg, argv[1], argv[2]);
      break;
    case 'status':
      await cmdStatus(cfg);
      break;
    case 'revoke':
      await cmdRevoke(cfg);
      break;
    case 'serve-stdio':
      await cmdServeStdio(cfg);
      break;
    default:
      throw new Error(`Unknown command: ${cmd}. Run with --help for usage.`);
  }
}

main().catch((err) => {
  process.stderr.write(`zt-mcp error: ${err.message}\n`);
  process.exit(1);
});
