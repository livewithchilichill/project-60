// Real workerd + D1 smoke test for the standalone project-60 Worker bundle.
// Loads api/dist/worker.js (built by `npm run build`), applies the clean
// identity baseline migration directly to a local D1 binding, and checks the
// public/passport face, unsigned internal rejection, and HMAC-signed
// IDENTITY_SERVICE read/snapshot queries end to end.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import {
  INTERNAL_SERVICE_VERSION, INTERNAL_SERVICES,
  callInternalService, createSignedInternalRequest, encodeInternalJson,
} from '@lwcc/identity-protocol/internal-service';

const apiRoot = fileURLToPath(new URL('..', import.meta.url));
const workerBundle = path.join(apiRoot, 'dist', 'worker.js');
const migrationPath = path.join(apiRoot, 'migrations', '0001_identity_baseline.sql');
const INTERNAL_SECRET = 'TEST ONLY project-60 workerd smoke internal service secret 0123456789';
const STEP_UP_SECRET = 'TEST ONLY project-60 workerd smoke step-up assertion secret 0123456789';
const ORIGINS = {
  LOCAL_ONLY: 'true',
  PUBLIC_ORIGIN: 'http://we.localhost:8787',
  MAP_ORIGIN: 'http://map.localhost:8787',
  API_ORIGIN: 'http://api.localhost:8787',
  ADMIN_ORIGIN: 'http://dashboard.localhost:8787',
  PASSPORT_ORIGIN: 'http://passport.localhost:8787',
  MEDIA_PUBLIC_BASE_URL: 'http://media.localhost:8787',
};

// Split a migration file into complete SQLite statements (including trigger
// bodies with nested semicolons) without relying on another workspace package.
function hasUsefulSql(text) {
  return text.replace(/--[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '').trim().length > 0;
}

const SQL_WORD = /^[A-Za-z0-9_$\u0080-\uffff]$/;

function findStatementEnd(sql, start) {
  let state = 'INVALID';
  for (let index = start; index < sql.length; index++) {
    const char = sql[index];
    let token;
    if (char === ';') token = 'tkSEMI';
    else if (char === ' ' || char === '\r' || char === '\t' || char === '\n' || char === '\f') token = 'tkWS';
    else if (char === '/' && sql[index + 1] === '*') {
      const end = sql.indexOf('*/', index + 2);
      if (end === -1) return undefined;
      index = end + 1;
      token = 'tkWS';
    } else if (char === '-' && sql[index + 1] === '-') {
      const end = sql.indexOf('\n', index + 2);
      if (end === -1) return undefined;
      index = end;
      token = 'tkWS';
    } else if (char === '[') {
      const end = sql.indexOf(']', index + 1);
      if (end === -1) return undefined;
      index = end;
      token = 'tkOTHER';
    } else if (char === "'" || char === '"' || char === '`') {
      let end = index + 1;
      for (;;) {
        end = sql.indexOf(char, end);
        if (end === -1) return undefined;
        if (sql[end + 1] === char) { end += 2; continue; }
        break;
      }
      index = end;
      token = 'tkOTHER';
    } else if (SQL_WORD.test(char)) {
      let end = index + 1;
      while (end < sql.length && SQL_WORD.test(sql[end])) end++;
      const word = sql.slice(index, end).toLowerCase();
      index = end - 1;
      token = word === 'create' ? 'tkCREATE'
        : word === 'temp' || word === 'temporary' ? 'tkTEMP'
          : word === 'trigger' ? 'tkTRIGGER'
            : word === 'end' ? 'tkEND'
              : word === 'explain' ? 'tkEXPLAIN' : 'tkOTHER';
    } else token = 'tkOTHER';
    const transitions = {
      INVALID: { tkSEMI: 'START', tkWS: 'INVALID', tkOTHER: 'NORMAL', tkEXPLAIN: 'EXPLAIN', tkCREATE: 'CREATE', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
      START: { tkSEMI: 'START', tkWS: 'START', tkOTHER: 'NORMAL', tkEXPLAIN: 'EXPLAIN', tkCREATE: 'CREATE', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
      NORMAL: { tkSEMI: 'START', tkWS: 'NORMAL', tkOTHER: 'NORMAL', tkEXPLAIN: 'NORMAL', tkCREATE: 'NORMAL', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
      EXPLAIN: { tkSEMI: 'START', tkWS: 'EXPLAIN', tkOTHER: 'EXPLAIN', tkEXPLAIN: 'NORMAL', tkCREATE: 'CREATE', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
      CREATE: { tkSEMI: 'START', tkWS: 'CREATE', tkOTHER: 'NORMAL', tkEXPLAIN: 'NORMAL', tkCREATE: 'NORMAL', tkTEMP: 'CREATE', tkTRIGGER: 'TRIGGER', tkEND: 'NORMAL' },
      TRIGGER: { tkSEMI: 'SEMI', tkWS: 'TRIGGER', tkOTHER: 'TRIGGER', tkEXPLAIN: 'TRIGGER', tkCREATE: 'TRIGGER', tkTEMP: 'TRIGGER', tkTRIGGER: 'TRIGGER', tkEND: 'TRIGGER' },
      SEMI: { tkSEMI: 'SEMI', tkWS: 'SEMI', tkOTHER: 'TRIGGER', tkEXPLAIN: 'TRIGGER', tkCREATE: 'TRIGGER', tkTEMP: 'TRIGGER', tkTRIGGER: 'TRIGGER', tkEND: 'END' },
      END: { tkSEMI: 'START', tkWS: 'END', tkOTHER: 'TRIGGER', tkEXPLAIN: 'TRIGGER', tkCREATE: 'TRIGGER', tkTEMP: 'TRIGGER', tkTRIGGER: 'TRIGGER', tkEND: 'TRIGGER' },
    };
    state = transitions[state][token];
    if (state === 'START') return index + 1;
  }
  return undefined;
}

function splitSqlStatements(sql) {
  const statements = [];
  let start = 0;
  while (start < sql.length) {
    const end = findStatementEnd(sql, start);
    if (end === undefined) {
      const tail = sql.slice(start).trim();
      if (hasUsefulSql(tail)) statements.push(tail);
      break;
    }
    const statement = sql.slice(start, end - 1).trim();
    if (hasUsefulSql(statement)) statements.push(statement);
    start = end;
  }
  return statements;
}

async function readWorkerBundle() {
  try {
    return await readFile(workerBundle, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') {
      throw new Error(`Missing built Worker bundle ${workerBundle}. Run \`npm run build\` before the workerd smoke test.`);
    }
    throw error;
  }
}

function json(text) {
  return JSON.parse(text);
}

test('project-60 standalone Worker runs real workerd + D1 identity baseline', { timeout: 60_000 }, async t => {
  const [bundle, migrationSql] = await Promise.all([
    readWorkerBundle(),
    readFile(migrationPath, 'utf8'),
  ]);
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: [{ type: 'ESModule', path: workerBundle, contents: bundle }],
    modulesRoot: path.dirname(workerBundle),
    compatibilityDate: '2026-10-06',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: { IDENTITY_DB: '00000000-0000-0000-0000-000000000001' },
    bindings: {
      ...ORIGINS,
      INTERNAL_SERVICE_SECRET: INTERNAL_SECRET,
      STEP_UP_ASSERTION_SECRET: STEP_UP_SECRET,
    },
  }));
  t.after(async () => { await mf.dispose(); });

  // Apply the real baseline migration directly to the local D1 binding.
  const db = await mf.getD1Database('IDENTITY_DB');
  const statements = splitSqlStatements(migrationSql);
  assert.ok(statements.length > 150, `expected the full identity baseline, got ${statements.length} statements`);
  const applied = await db.batch(statements.map(statement => db.prepare(statement)));
  assert.equal(applied.some(result => result.success === false), false);
  const schema = await db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table'
    AND name IN ('user', 'community_step_up_bindings', 'community_step_up_consumptions', 'identity_provider_config')
    ORDER BY name`).all();
  assert.deepEqual((schema.results ?? []).map(row => row.name), [
    'community_step_up_bindings', 'community_step_up_consumptions', 'identity_provider_config', 'user',
  ]);

  // a) Public Passport face and dashboard health run on the real schema.
  const passportResponse = await mf.dispatchFetch('http://passport.localhost:8787/api/passport/health');
  const passportText = await passportResponse.text();
  assert.equal(passportResponse.status, 200, passportText);
  assert.match(passportResponse.headers.get('Content-Type') ?? '', /^application\/json\b/);
  const passport = json(passportText);
  assert.equal(passport.engine, 'not_ready');
  assert.equal(passport.registration, true);
  assert.equal(passport.resetDelivery, 'not_ready');
  assert.ok(Array.isArray(passport.providers) && passport.providers.some(provider => provider.id === 'google'));

  const adminHealthResponse = await mf.dispatchFetch('http://dashboard.localhost:8787/api/admin/health');
  const adminHealthText = await adminHealthResponse.text();
  assert.equal(adminHealthResponse.status, 200, adminHealthText);
  assert.deepEqual(json(adminHealthText), {
    control: false, batch: false, stepUp: true, identity: 'unavailable',
  });

  // b) Unsigned internal IDENTITY_SERVICE access is rejected.
  const unsignedResponse = await mf.dispatchFetch('http://dashboard.localhost:8787/internal/identity-service/session/authorize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ contractVersion: INTERNAL_SERVICE_VERSION }),
  });
  const unsignedText = await unsignedResponse.text();
  assert.equal(unsignedResponse.status, 401, unsignedText);
  assert.deepEqual(json(unsignedText), {
    error: { code: 'service_unavailable', message: 'Internal service authentication failed.' },
  });

  // c) Properly HMAC-signed read/snapshot queries succeed and are verified by
  // the protocol client (request and response signatures both checked).
  const fetcher = {
    fetch: (input, init) => mf.dispatchFetch(typeof input === 'string' ? input : input.url, init),
  };
  const client = { service: INTERNAL_SERVICES.identity, secret: INTERNAL_SECRET, fetcher };

  const readiness = await callInternalService(client, {
    method: 'POST',
    path: '/internal/identity-service/step-up/readiness',
    headers: { 'Content-Type': 'application/json' },
    body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
  });
  assert.equal(readiness.status, 200);
  assert.match(readiness.headers.get('x-lwcc-internal-response-signature') ?? '', /^[0-9a-f]{64}$/);
  assert.deepEqual(json(new TextDecoder().decode(readiness.body)), {
    contractVersion: INTERNAL_SERVICE_VERSION, ready: true, reasons: [],
  });

  const binding = await callInternalService(client, {
    method: 'POST',
    path: '/internal/identity-service/step-up/binding',
    headers: { 'Content-Type': 'application/json' },
    body: encodeInternalJson({
      contractVersion: INTERNAL_SERVICE_VERSION, userId: 'smoke-user', key: 'smoke-key-0001',
    }),
  });
  assert.equal(binding.status, 200);
  assert.match(binding.headers.get('x-lwcc-internal-response-signature') ?? '', /^[0-9a-f]{64}$/);
  assert.deepEqual(json(new TextDecoder().decode(binding.body)), {
    contractVersion: INTERNAL_SERVICE_VERSION, binding: null,
  });

  // A valid envelope signed with the wrong secret must still be rejected.
  const wrongRequest = await createSignedInternalRequest({
    service: INTERNAL_SERVICES.identity,
    secret: `${INTERNAL_SECRET}-wrong`,
    method: 'POST',
    path: '/internal/identity-service/step-up/readiness',
    headers: { 'Content-Type': 'application/json' },
    body: encodeInternalJson({ contractVersion: INTERNAL_SERVICE_VERSION }),
  });
  const wrongResponse = await mf.dispatchFetch(wrongRequest.url, {
    method: wrongRequest.method,
    headers: wrongRequest.headers,
    body: await wrongRequest.arrayBuffer(),
  });
  assert.equal(wrongResponse.status, 401, await wrongResponse.text());
});
