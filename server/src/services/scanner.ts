import { DocumentModel, DocumentVersion } from '../models';
import { decryptFile } from '../utils/crypto';
import { getObjectBuffer } from './storage';
import type { EncryptionMetadata } from '../utils/crypto';

export interface FraudScanResult {
  status: 'clean' | 'suspicious';
  score: number;
  summary: string;
  provider: string;
}

export interface FraudDetectionProvider {
  scan(input: { bytes: Buffer; filename: string; mimeType: string; attemptKey: string }): Promise<FraudScanResult>;
}

/** Deterministic local mock only. It is never presented as a real forensic assessment. */
export class MockFraudProvider implements FraudDetectionProvider {
  private readonly failures = new Set<string>();

  async scan(input: { bytes: Buffer; filename: string; mimeType: string; attemptKey: string }): Promise<FraudScanResult> {
    await new Promise(resolve => setTimeout(resolve, 350));
    const filename = input.filename.toLowerCase();
    // Deterministic transient failure: the first scan fails, while an Admin's manual
    // retry succeeds. This lets the P0 demo prove both the failure and recovery path.
    if (filename.includes('scan-fail') && !this.failures.has(input.attemptKey)) {
      this.failures.add(input.attemptKey);
      throw new Error('Simulated transient provider failure');
    }
    const suspicious = /suspicious|forged|edited/i.test(input.filename);
    return {
      status: suspicious ? 'suspicious' : 'clean',
      score: suspicious ? 0.91 : 0.08,
      summary: suspicious
        ? 'Mock rule matched a suspicious filename. This is a simulated result, not forensic evidence.'
        : 'No mock rules were triggered. This is a simulated result, not proof of authenticity.',
      provider: 'mock'
    };
  }
}

const provider = new MockFraudProvider();

export function scheduleScan(versionId: string, documentId: string): void {
  setImmediate(() => {
    void runScan(versionId, documentId).catch(() => undefined);
  });
}

export async function runScan(versionId: string, documentId: string): Promise<void> {
  const version = await DocumentVersion.findById(versionId);
  const document = await DocumentModel.findById(documentId);
  if (!version || !document || version.status !== 'stored') return;
  if (['confidential', 'top_secret'].includes(document.confidentiality)) {
    version.scanStatus = 'not_scanned_policy';
    version.scanSummary = 'Not scanned (policy). Confidential and Top Secret documents are excluded from external scanning by default.';
    await version.save();
    return;
  }

  version.scanStatus = 'scanning';
  await version.save();
  try {
    const ciphertext = await getObjectBuffer(version.objectKey);
    const plaintext = decryptFile(ciphertext, version.encryptionMeta as unknown as EncryptionMetadata);
    const result = await provider.scan({ bytes: plaintext, filename: version.originalName, mimeType: version.mimeType, attemptKey: version.id });
    version.scanStatus = result.status;
    version.scanFailed = false;
    version.scanProvider = result.provider;
    version.scanLabel = 'Simulated';
    version.scanSummary = result.summary;
    version.scanScore = result.score;
    version.scannedAt = new Date();
    await version.save();
    if (result.status === 'suspicious') {
      document.status = 'under_review';
      await document.save();
    }
  } catch {
    // P0 deliberately leaves the state pending and offers an audited Admin retry; no automatic retry.
    version.scanStatus = 'pending';
    version.scanFailed = true;
    version.scanSummary = 'Scan failed. An Admin can manually retry. The document remains usable.';
    version.scanLabel = 'Simulated';
    await version.save();
  }
}
