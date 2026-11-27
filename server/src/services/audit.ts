import { AuditLog } from '../models';
import { sha256 } from '../utils/crypto';

const ZERO_HASH = '0'.repeat(64);
let writeTail: Promise<unknown> = Promise.resolve();

export interface AuditInput {
  actorId: string | null;
  action: string;
  entityType: string;
  entityId: string;
  ip?: string;
  userAgent?: string;
  result?: 'success' | 'failure';
  meta?: Record<string, unknown>;
}

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).sort().map(key => `${JSON.stringify(key)}:${canonicalize(object[key])}`).join(',')}}`;
}

async function appendSerialized(input: AuditInput): Promise<void> {
  const last = await AuditLog.findOne().sort({ seq: -1 }).lean();
  const seq = (last?.seq ?? 0) + 1;
  const timestamp = new Date();
  const base = {
    seq,
    actorId: input.actorId,
    action: input.action,
    entityType: input.entityType,
    entityId: input.entityId,
    ip: input.ip ?? '',
    userAgent: input.userAgent ?? '',
    result: input.result ?? 'success',
    meta: input.meta ?? {},
    timestamp: timestamp.toISOString(),
    prevHash: last?.entryHash ?? ZERO_HASH
  };
  const entryHash = sha256(`${base.prevHash}${canonicalize(base)}`);
  await AuditLog.create({ ...base, timestamp, entryHash });
}

/** P0 audit writer: serializes writes in this single API process. Do not run multiple API replicas yet. */
export function appendAudit(input: AuditInput): Promise<void> {
  const task = writeTail.then(() => appendSerialized(input));
  writeTail = task.catch(() => undefined);
  return task;
}

export async function verifyAuditChain(): Promise<{ valid: boolean; checked: number; failedSeq: number | null; expectedHash?: string; actualHash?: string }> {
  const entries = await AuditLog.find().sort({ seq: 1 }).lean();
  let previous = ZERO_HASH;
  let expectedSeq = 1;
  for (const entry of entries) {
    if (entry.seq !== expectedSeq || entry.prevHash !== previous) {
      return { valid: false, checked: expectedSeq - 1, failedSeq: entry.seq, expectedHash: previous, actualHash: entry.prevHash };
    }
    const base = {
      seq: entry.seq,
      actorId: entry.actorId?.toString() ?? null,
      action: entry.action,
      entityType: entry.entityType,
      entityId: entry.entityId,
      ip: entry.ip,
      userAgent: entry.userAgent,
      result: entry.result,
      meta: entry.meta ?? {},
      timestamp: new Date(entry.timestamp).toISOString(),
      prevHash: entry.prevHash
    };
    const computed = sha256(`${entry.prevHash}${canonicalize(base)}`);
    if (computed !== entry.entryHash) {
      return { valid: false, checked: expectedSeq - 1, failedSeq: entry.seq, expectedHash: computed, actualHash: entry.entryHash };
    }
    previous = entry.entryHash;
    expectedSeq += 1;
  }
  return { valid: true, checked: entries.length, failedSeq: null };
}

export function resetAuditQueueForTests(): void {
  writeTail = Promise.resolve();
}
