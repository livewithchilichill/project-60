// BA-4 E-2: engine-only control-plane adapter (docs/development/s6/BA4_CUTOVER_CONTRACT_FREEZE.md
// §9). Implements the existing IamControlAdapter port over the Better Auth D1 facts
// so the admin control chain runs without the Node IAM bridge (production retires
// the bridge; server/** stays local for continuity tests).
//
// - list/detail: projection over the engine user table mirrors server/iam-control.mjs
//   readIamDirectoryList/Detail (iamDisplayName NFC + 64 code points, ISO timestamps,
//   role/status/q filters, sort + id tiebreak in the query direction, one snapshot
//   page). The frozen parseIamDirectoryList/Detail parsers re-validate every DTO.
// - apply: applyIdentityControlCommand (the L1 §2.2 single-command-entry carve-out)
//   with the identity_control_receipts insert appended to the SAME db.batch. The
//   receipt ledger is the IAM-side generation authority: max(generation) over all
//   receipts advances once per ban/unban/role command exactly like Node's
//   iam_user_controls, and max(generation) over applied receipts is the revocation
//   fence (freeze §9: revocationGeneration = most recent applied receipt generation).
//   Idempotent replays return the stored receipt; a drifted digest/user conflicts.
// - receipt/current: the historical receipt and the terminal current snapshot
//   coexist in one immutable row per command (0026); current reads the requested
//   receipt plus the latest receipt row and the live user facts, then passes the
//   frozen matchIamControlCurrentResponse with a fresh challenge and local interval
//   so db/control-commands.ts settle consumes only fully bound confirmations.
//
// The E6 outbox/deny/grants/epoch triggers (0007/0011) stay untouched: Edge owns
// community_* ledgers, this adapter owns identity_control_receipts and the
// sanctioned user/session control writes. No dual write (L1 §2.2).

import { createHash } from 'node:crypto';
import {
  IAM_CONTROL_WIRE_VERSION, canonicalIamControlDispatch, matchIamControlCurrentResponse,
  parseIamControlApplyRequest, parseIamControlCurrentRequest, parseIamControlReceipt,
  parseIamControlReceiptRequest, parseIamDirectoryDetail, parseIamDirectoryList,
  parseIamUserDetailRequest, parseIamUserListRequest,
} from '@lwcc/contracts/iam-control-v1';
import type {
  IamControlApplyRequest, IamControlCurrentConfirmation, IamControlReceipt, IamDirectoryDetail, IamDirectoryList, IamDirectoryUser,
} from '@lwcc/contracts/iam-control-v1';
import type { AdminUserQuery } from '@lwcc/contracts/admin-control-v2';
import type { AdminPasskeyResetCommand } from '@lwcc/contracts/admin-step-up-v2';
import { applyIdentityControlCommand } from './identity-runtime.ts';
import type { IdentityControlOutcome } from './identity-runtime.ts';
import type { IamControlAdapter } from './iam-control-bridge.ts';
import { ApiFailure, fail, unavailable } from '@lwcc/edge-core/errors';

const iso = (value: number) => new Date(value).toISOString();

function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

// server/security.mjs iamDisplayName mirror: the v2 wire is limited to 64 code
// points; stored profiles stay untouched.
function directoryDisplayName(value: string): string {
  return [...value.normalize('NFC')].slice(0, 64).join('');
}

// IAM_CONTROL_CHALLENGE_PATTERN: 32 random bytes in unpadded base64url always end
// in the two-bit class the frozen pattern pins.
function challenge(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

interface DirectoryRow {
  id: string; name: string; role: string; status: string; auth_revision: number; createdAt: string; updatedAt: string;
}
interface ReceiptRow {
  command_id: string; user_id: string; generation: number; dispatch_digest: string;
  receipt_json: string; current_json: string; revocation_generation: number; terminal_at_ms: number;
}

const DIRECTORY_COLUMNS = 'id,name,role,status,auth_revision,createdAt,updatedAt';
const RECEIPT_COLUMNS = 'command_id,user_id,generation,dispatch_digest,receipt_json,current_json,revocation_generation,terminal_at_ms';

export const ENGINE_CONTROL_GUARDS = ['identity_control_receipt_no_update', 'identity_control_receipt_no_delete'] as const;
export const ENGINE_CONTROL_READY_SQL = `(SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN
    (${ENGINE_CONTROL_GUARDS.map(() => '?').join(',')}))=${ENGINE_CONTROL_GUARDS.length}
  AND (SELECT count(*) FROM (SELECT ${RECEIPT_COLUMNS} FROM identity_control_receipts LIMIT 0))=0`;

function project(row: DirectoryRow): IamDirectoryUser {
  return {
    id: row.id,
    displayName: directoryDisplayName(row.name),
    role: row.role as IamDirectoryUser['role'],
    status: row.status as IamDirectoryUser['status'],
    iamRevision: row.auth_revision,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export function createEngineControlAdapter(db: D1Database, now: () => number = Date.now): IamControlAdapter {
  // Schema-guarded access (house pattern): a lost 0026 guard rejects every call.
  async function ready(): Promise<void> {
    let row: { ready: number } | null = null;
    try {
      row = await db.prepare(`SELECT (${ENGINE_CONTROL_READY_SQL}) AS ready`).bind(...ENGINE_CONTROL_GUARDS).first<{ ready: number }>();
    } catch { unavailable('schema_missing_or_incompatible'); }
    if (row?.ready !== 1) unavailable('schema_missing_or_incompatible');
  }
  function decoded<T>(value: T | null): T {
    if (value === null) unavailable('identity_bridge_not_ready');
    return value;
  }
  function dispatchDigest(apply: IamControlApplyRequest): string {
    return sha256Hex(decoded(canonicalIamControlDispatch(apply)));
  }
  async function receiptRow(commandId: string): Promise<ReceiptRow | null> {
    return db.prepare(`SELECT ${RECEIPT_COLUMNS} FROM identity_control_receipts WHERE command_id = ?`)
      .bind(commandId).first<ReceiptRow>();
  }
  // server/iam-control.mjs storedReceipt parity: the stored JSON must still bind
  // the row's own command/user/generation/digest facts.
  async function storedReceipt(commandId: string, userId: string): Promise<IamControlReceipt | null> {
    const row = await receiptRow(commandId);
    if (!row || row.user_id !== userId) return null;
    const receipt = parseIamControlReceipt(JSON.parse(row.receipt_json));
    if (!receipt || receipt.commandId !== row.command_id || receipt.userId !== row.user_id
      || receipt.generation !== row.generation || receipt.dispatchDigest !== row.dispatch_digest) {
      unavailable('identity_bridge_not_ready');
    }
    return receipt;
  }
  // The receipt ledger is the IAM-side generation authority (Node iam_user_controls
  // parity): every ban/unban/role command advances max(generation) by one, applied
  // or rejected; only applied commands advance the revocation fence.
  async function ledger(userId: string): Promise<{ generation: number; fence: number }> {
    const row = await db.prepare(`SELECT coalesce(max(generation),0) AS generation,
      coalesce(max(CASE WHEN json_extract(receipt_json,'$.outcome')='applied' THEN generation END),0) AS fence
      FROM identity_control_receipts WHERE user_id = ?`).bind(userId).first<{ generation: number; fence: number }>();
    if (!row || !Number.isSafeInteger(row.generation) || !Number.isSafeInteger(row.fence)
      || row.generation < 0 || row.fence < 0 || row.fence > row.generation) unavailable('identity_bridge_not_ready');
    return { generation: row.generation, fence: row.fence };
  }
  function receiptStatement(apply: IamControlApplyRequest, hash: string, fence: number, time: number,
    result: IdentityControlOutcome): D1PreparedStatement[] {
    const { command } = apply;
    const rejected = result.outcome === 'rejected';
    const receipt = decoded(parseIamControlReceipt({
      wireVersion: IAM_CONTROL_WIRE_VERSION,
      commandId: command.commandId, userId: command.userId, generation: command.generation, dispatchDigest: hash,
      requested: command.desired,
      observed: rejected
        ? { role: result.observed!.role, status: result.observed!.status, iamRevision: result.iamRevision }
        : { role: command.desired.role, status: command.desired.status, iamRevision: result.iamRevision },
      revocationGeneration: rejected ? fence : command.generation,
      outcome: result.outcome,
      appliedAt: rejected ? null : iso(time),
      rejectedAt: rejected ? iso(time) : null,
      rejectionCode: rejected ? result.rejectionCode : null,
    }));
    const current = {
      generation: receipt.generation, commandId: receipt.commandId, dispatchDigest: receipt.dispatchDigest,
      role: receipt.observed.role, status: receipt.observed.status, iamRevision: receipt.observed.iamRevision,
      revocationGeneration: receipt.revocationGeneration, outcome: receipt.outcome,
    };
    return [db.prepare(`INSERT INTO identity_control_receipts(${RECEIPT_COLUMNS}) VALUES(?,?,?,?,?,?,?,?)`)
      .bind(receipt.commandId, receipt.userId, receipt.generation, receipt.dispatchDigest,
        JSON.stringify(receipt), JSON.stringify(current), receipt.revocationGeneration, time)];
  }

  return Object.freeze({
    async list(query: AdminUserQuery): Promise<IamDirectoryList> {
      await ready();
      const request = decoded(parseIamUserListRequest({ wireVersion: IAM_CONTROL_WIRE_VERSION, query }));
      const clauses: string[] = [], bindings: (string | number)[] = [];
      if (request.query.role !== null) { clauses.push('role = ?'); bindings.push(request.query.role); }
      if (request.query.status !== null) { clauses.push('status = ?'); bindings.push(request.query.status); }
      const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
      const dir = request.query.order === 'asc' ? 'ASC' : 'DESC';
      const orderBy = request.query.sort === 'createdAt' ? `createdAt ${dir}, id ${dir}` : `id ${dir}`;
      const offset = (request.query.page - 1) * request.query.pageSize;
      let total: number;
      let data: IamDirectoryUser[];
      if (request.query.q === null) {
        // No text search: push the complete filtered count and page into D1.
        const [countResult, rowsResult] = await db.batch([
          db.prepare(`SELECT count(*) AS total FROM user ${where}`).bind(...bindings),
          db.prepare(`SELECT ${DIRECTORY_COLUMNS} FROM user ${where} ORDER BY ${orderBy} LIMIT ? OFFSET ?`)
            .bind(...bindings, request.query.pageSize, offset),
        ]);
        total = Number((countResult.results?.[0] as { total?: unknown } | undefined)?.total ?? 0);
        data = ((rowsResult.results ?? []) as DirectoryRow[]).map(project);
      } else {
        // directoryDisplayName applies NFC before the 64-code-point wire limit.
        // D1 has no equivalent SQLite normalization function, so a literal
        // instr() prefilter would drop canonically equivalent legacy names.
        // Role/status and ordering remain pushed down; q is applied exactly to
        // the projected NFC value before count/page slicing.
        const rowsResult = await db.prepare(
          `SELECT ${DIRECTORY_COLUMNS} FROM user ${where} ORDER BY ${orderBy}`,
        ).bind(...bindings).all<DirectoryRow>();
        const filtered = ((rowsResult.results ?? []) as DirectoryRow[]).map(project)
          .filter(user => user.id.includes(request.query.q!) || user.displayName.includes(request.query.q!));
        total = filtered.length;
        data = filtered.slice(offset, offset + request.query.pageSize);
      }
      return decoded(parseIamDirectoryList({
        wireVersion: IAM_CONTROL_WIRE_VERSION,
        data,
        total,
        snapshotAt: iso(now()),
      }, request.query));
    },

    async detail(userId: string): Promise<IamDirectoryDetail | null> {
      await ready();
      const request = decoded(parseIamUserDetailRequest({ wireVersion: IAM_CONTROL_WIRE_VERSION, userId }));
      const row = await db.prepare(`SELECT ${DIRECTORY_COLUMNS} FROM user WHERE id = ?`).bind(request.userId).first<DirectoryRow>();
      if (!row) return null;
      return decoded(parseIamDirectoryDetail({ wireVersion: IAM_CONTROL_WIRE_VERSION, user: project(row), snapshotAt: iso(now()) }, request.userId));
    },

    async apply(value: IamControlApplyRequest): Promise<IamControlReceipt> {
      await ready();
      const apply = decoded(parseIamControlApplyRequest(value));
      const { command } = apply;
      const hash = dispatchDigest(apply);
      const prior = await receiptRow(command.commandId);
      if (prior) {
        if (prior.user_id !== command.userId || prior.dispatch_digest !== hash) fail('conflict');
        return decoded(await storedReceipt(command.commandId, command.userId));
      }
      const user = await db.prepare('SELECT id FROM user WHERE id = ?').bind(command.userId).first();
      if (!user) fail('not_found');
      const { generation, fence } = await ledger(command.userId);
      if (command.generation !== generation + 1) fail('conflict');
      const time = now();
      try {
        await applyIdentityControlCommand(db, {
          actorId: apply.authorization.actorUserId,
          userId: command.userId,
          kind: command.kind,
          desired: command.desired,
          expectedIamRevision: command.expectedIamRevision,
        }, now, outcome => receiptStatement(apply, hash, fence, time, outcome));
      } catch (error) {
        if (error instanceof ApiFailure) throw error;
        // Concurrent same-command apply: the winner's receipt is returned only
        // when it binds the identical dispatch (Node prior-check parity).
        if (/UNIQUE constraint failed/i.test(String(error))) {
          const raced = await receiptRow(command.commandId);
          if (raced && raced.user_id === command.userId && raced.dispatch_digest === hash) {
            return decoded(await storedReceipt(command.commandId, command.userId));
          }
          fail('conflict');
        }
        // IdentityFailure (actor not an active admin, invalid revision) and read
        // failures stay deny-first; reconcile retries from the durable outbox.
        unavailable('identity_bridge_not_ready');
      }
      return decoded(await storedReceipt(command.commandId, command.userId));
    },

    async receipt(commandId: string, userId: string): Promise<IamControlReceipt> {
      await ready();
      const request = decoded(parseIamControlReceiptRequest({ wireVersion: IAM_CONTROL_WIRE_VERSION, commandId, userId }));
      const receipt = await storedReceipt(request.commandId, request.userId);
      if (!receipt) fail('not_found');
      return receipt;
    },

    async current(value: IamControlApplyRequest): Promise<IamControlCurrentConfirmation> {
      await ready();
      const apply = decoded(parseIamControlApplyRequest(value));
      const hash = dispatchDigest(apply);
      const fresh = challenge();
      const request = decoded(parseIamControlCurrentRequest({
        wireVersion: IAM_CONTROL_WIRE_VERSION,
        commandId: apply.command.commandId, userId: apply.command.userId, generation: apply.command.generation,
        dispatchDigest: hash, challenge: fresh,
      }));
      const startedAt = now();
      const receipt = await storedReceipt(request.commandId, request.userId);
      if (!receipt) fail('not_found');
      if (receipt.generation !== request.generation || receipt.dispatchDigest !== request.dispatchDigest) fail('conflict');
      // The latest receipt row IS the terminal current snapshot (Node
      // iam_e6_control_state parity); role/status/iamRevision are live user facts.
      const latest = await db.prepare(`SELECT ${RECEIPT_COLUMNS} FROM identity_control_receipts WHERE user_id = ? ORDER BY generation DESC LIMIT 1`)
        .bind(request.userId).first<ReceiptRow>();
      const user = await db.prepare('SELECT role, status, auth_revision FROM user WHERE id = ?')
        .bind(request.userId).first<{ role: string; status: string; auth_revision: number }>();
      if (!latest || !user) unavailable('identity_bridge_not_ready');
      const latestReceipt = decoded(parseIamControlReceipt(JSON.parse(latest.receipt_json)));
      const response = {
        wireVersion: IAM_CONTROL_WIRE_VERSION, challenge: fresh, observedAt: iso(now()), receipt,
        current: {
          generation: latest.generation, commandId: latest.command_id, dispatchDigest: latest.dispatch_digest,
          role: user.role, status: user.status, iamRevision: user.auth_revision,
          revocationGeneration: latest.revocation_generation, outcome: latestReceipt.outcome,
        },
      };
      return decoded(matchIamControlCurrentResponse(apply, hash, fresh, response, startedAt, now()));
    },
  });
}

// P3 (addendum R7, L1 §2.2 sanctioned carve-out): admin passkey recovery. The
// passkey table is owned by the official passkey plugin (authentication writer);
// clearing a lost-device user's rows is a management operation through the single
// identity:system:update command entry, NOT a second authentication writer — the
// same carve-out that lets applyIdentityControlCommand write role/status/revision.
// The delete, the step-up consumption and the audit row commit in ONE D1 batch:
// an unconsumable proof rolls the deletion back, and a deletion never lands
// without its audit. role/status are untouched and no outbox row is emitted.
const PASSKEY_RESET_AUDIT_INSERT = `INSERT INTO identity_admin_audit
  (audit_id, actor_id, actor_role, action, target_kind, target_id, reason, metadata_json, created_at)
  VALUES (?, ?, 'admin', 'identity:system:update', 'identity_system', ?, ?, ?, ?)`;

export async function adminPasskeyReset(
  db: D1Database,
  actorId: string,
  command: AdminPasskeyResetCommand,
  now: () => number = Date.now,
  consumption?: D1PreparedStatement,
): Promise<{ ok: true; userId: string; deletedCount: number; updatedAt: string }> {
  const target = await db.prepare('SELECT id FROM user WHERE id = ?').bind(command.userId).first<{ id: string }>();
  if (!target) fail('not_found');
  const at = now();
  const auditId = `ipr-${at}-${command.userId.slice(0, 8)}-${actorId.slice(0, 8)}`;
  const results = await db.batch([
    db.prepare('UPDATE user_security_preferences SET passkey_single_factor = 0, updated_at = ? WHERE user_id = ? AND passkey_single_factor = 1')
      .bind(new Date(at).toISOString(), command.userId),
    db.prepare('DELETE FROM passkey WHERE userId = ?').bind(command.userId),
    ...(consumption ? [consumption] : []),
    db.prepare(PASSKEY_RESET_AUDIT_INSERT).bind(auditId, actorId, command.userId, command.reason,
      JSON.stringify({ passkeyReset: true, userId: command.userId, reason: command.reason }), at),
  ]);
  // The DELETE's own meta.changes is the authoritative cleared count (atomic with
  // the batch); the audit metadata above binds the command, not a racy pre-count.
  const deletedCount = Number(results[1]?.meta.changes ?? 0);
  return { ok: true, userId: command.userId, deletedCount, updatedAt: new Date(at).toISOString() };
}
