import http from 'node:http';
import https from 'node:https';
import { posix } from 'node:path';
import { pipeline } from 'node:stream';
import { isObject } from './config.mjs';
import { hasSecret, isSecretField } from './scan.mjs';

const hopHeaders = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-connection'];

function endToEnd(headers) {
  const copy = { ...headers };
  for (const field of [...hopHeaders, ...(headers.connection || '').split(',')]) {
    delete copy[field.trim().toLowerCase()];
  }
  return copy;
}

// Fix the destination at startup. Neither the Host header nor the request target
// can choose an upstream. Only known, literal route names enter the log.
function route(target) {
  if (!target.startsWith('/') || target.startsWith('//')) throw new Error();
  const path = decodeURIComponent(target.split('?')[0]);
  if (/[\\%?#\x00-\x1f]/.test(path)) throw new Error();
  const normalized = posix.normalize(path).replace(/\/$/, '');
  const messages = /\/v1\/messages(?:\/|$)/i.test(normalized);
  const label = ['/v1/messages', '/v1/messages/count_tokens', '/v1/messages/batches', '/v1/models']
    .includes(normalized) ? normalized : messages ? '/v1/messages/*' : '/*';
  return { messages, label };
}

function visitMessages(value, visit) {
  if (!isObject(value)) throw new Error();
  visit(value);
  if ('requests' in value) {
    if (!Array.isArray(value.requests)) throw new Error();
    for (const item of value.requests) {
      if (!isObject(item?.params)) throw new Error();
      visit(item.params);
    }
  }
}

function minimize(body, fields, serialize) {
  const input = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  visitMessages(input, message => {
    if (!('metadata' in message)) return;
    if (message.metadata !== null && !isObject(message.metadata)) throw new Error();
    if (message.metadata) {
      for (const key of fields) delete message.metadata[key];
    }
    if (!message.metadata || !Object.keys(message.metadata).length) delete message.metadata;
  });
  const bytes = Buffer.from(serialize(input));
  visitMessages(JSON.parse(bytes.toString('utf8')), message => {
    if ('metadata' in message && (!isObject(message.metadata) || !Object.keys(message.metadata).length ||
        fields.some(key => Object.hasOwn(message.metadata, key)))) throw new Error();
  });
  return bytes;
}

// Scan the exact body to be sent, not the input before metadata removal. JSON
// decoding also catches escaped identifiers and quoted assignments in tool text.
function containsSecret(value) {
  if (typeof value === 'string') return hasSecret(value);
  if (Array.isArray(value)) return value.some(containsSecret);
  if (isObject(value)) {
    for (const key in value) {
      if (hasSecret(key) || isSecretField(key, value[key]) || containsSecret(value[key])) return true;
    }
  }
  return false;
}

function unsafeBody(body) {
  const text = body.toString('utf8');
  if (hasSecret(text)) return true;
  if (!text.includes('\\')) return false;
  let value;
  try { value = JSON.parse(text); }
  catch (error) {
    if (error instanceof SyntaxError) return false; // non-JSON: raw text already scanned
    throw error;
  }
  return containsSecret(value);
}

export function createProxy(config, {
  log = entry => console.error(JSON.stringify(entry)), serialize = JSON.stringify,
} = {}) {
  const upstream = new URL(config.upstream);
  const transport = upstream.protocol === 'https:' ? https : http;
  const prefix = upstream.pathname.replace(/\/$/, '');
  return http.createServer((req, res) => {
    const transforms = [];
    const record = { method: req.method, path: '/*', status: 0, inputBytes: 0, sentBytes: 0, outputBytes: 0, transforms };
    let outbound;
    res.on('close', () => {
      outbound?.destroy();
      record.status = res.headersSent ? res.statusCode : 499;
      log(record);
    });
    function fail(status = 502) {
      if (res.destroyed || res.writableEnded) return;
      if (res.headersSent) return res.destroy();
      req.resume();
      res.writeHead(status, { connection: 'close' }).end();
    }
    req.on('error', () => fail(400));
    res.on('error', () => res.destroy());
    let endpoint;
    try {
      endpoint = route(req.url);
      record.path = endpoint.label;
    } catch {
      return fail(400);
    }
    if (+req.headers['content-length'] > config.maxBodyBytes) return fail(413);
    const chunks = [];
    req.on('data', chunk => {
      record.inputBytes += chunk.length;
      if (record.inputBytes > config.maxBodyBytes) {
        chunks.length = 0;
        return fail(413);
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (res.writableEnded || res.destroyed) return;
      let body = Buffer.concat(chunks);
      chunks.length = 0;
      const headers = endToEnd(req.headers);
      delete headers.host;
      delete headers.expect;
      for (const name of config.stripHeaders) {
        if (Object.hasOwn(headers, name.toLowerCase())) {
          delete headers[name.toLowerCase()];
          if (!transforms.length) transforms.push('strip-headers');
        }
      }
      if (endpoint.messages && (body.length || req.method === 'POST')) {
        try {
          if (req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity') throw new Error();
          body = minimize(body, config.stripMetadata, serialize);
          transforms.push('verify-metadata');
        } catch {
          if (config.failClosed) {
            transforms.push('reject-unverified');
            return fail();
          }
          transforms.push('fail-open');
        }
      }
      // The outbound boundary is independent of the metadata fail-open option.
      if (config.scanSecrets !== false && body.length) {
        try {
          if (req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity') throw new Error();
          if (unsafeBody(body)) {
            transforms.push('reject-secret');
            return fail();
          }
        } catch {
          transforms.push('reject-unscannable');
          return fail();
        }
      }
      if (body.length || 'content-length' in headers) headers['content-length'] = String(body.length);
      try {
        outbound = transport.request(upstream, {
          path: prefix + req.url, method: req.method, headers,
        }, response => {
          if (res.destroyed || res.headersSent) return response.destroy();
          if (response.statusCode < 200) {
            response.destroy();
            return fail();
          }
          res.writeHead(response.statusCode, endToEnd(response.headers));
          res.flushHeaders();
          response.on('data', chunk => { record.outputBytes += chunk.length; });
          pipeline(response, res, error => { if (error) res.destroy(); });
        });
        outbound.on('error', () => fail());
        outbound.setTimeout(300_000, () => outbound.destroy(new Error()));
        outbound.end(body);
        record.sentBytes = body.length;
      } catch {
        fail();
      }
    });
  });
}
