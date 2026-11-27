import { Router } from 'express';
import multer from 'multer';
import path from 'node:path';
import { z } from 'zod';
import { Types } from 'mongoose';
import { CaseModel, DocumentModel, DocumentVersion, Share, User } from '../models';
import { requireAuth } from '../middleware/auth';
import { HttpError } from '../middleware/errors';
import { appendAudit } from '../services/audit';
import { activeMembership, requireCaseAccess, requireDocumentAccess } from '../services/authorization';
import { decryptFile, encryptFile, sha256, constantTimeHexEqual } from '../utils/crypto';
import { detectAllowedFile } from '../utils/files';
import { getObjectBuffer, putEncryptedObject, removeObject, tamperObject } from '../services/storage';
import { scheduleScan } from '../services/scanner';
import type { EncryptionMetadata } from '../utils/crypto';
import { config } from '../config';
import { buildDateRangeFilter } from '../utils/dates';

const router = Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024, files: 1 } });
router.use(requireAuth);

const metadataSchema = z.object({
  title: z.string().trim().min(2).max(180),
  firNumber: z.string().trim().max(80).optional().default(''),
  type: z.enum(['fir', 'witness_statement', 'court_filing', 'evidence_photo', 'other']),
  confidentiality: z.preprocess(val => (val === '' ? undefined : val), z.enum(['public', 'restricted', 'confidential', 'top_secret']).optional()),
  tags: z.union([z.string(), z.array(z.string())]).optional(),
  note: z.string().max(1000).optional().default('')
});

function parseTags(value: string | string[] | undefined): string[] {
  const raw = Array.isArray(value) ? value : (value ?? '').split(',');
  return [...new Set(raw.map(tag => tag.trim().toLowerCase()).filter(Boolean))].slice(0, 20);
}

function confidentialityRank(value: string): number {
  return ({ public: 0, restricted: 1, confidential: 2, top_secret: 3 } as Record<string, number>)[value] ?? 1;
}

async function persistVersion(args: {
  documentId: string;
  caseId: string;
  userId: string;
  buffer: Buffer;
  originalName: string;
  note: string;
  ip: string;
  userAgent: string;
  isNewDocument: boolean;
}) {
  const detected = detectAllowedFile(args.buffer, args.originalName);
  const updatedDocument = await DocumentModel.findOneAndUpdate(
    { _id: args.documentId }, { $inc: { latestVersionNo: 1 } }, { new: true }
  );
  if (!updatedDocument) throw new HttpError(404, 'Document not found.');
  const versionNo = updatedDocument.latestVersionNo;
  const encrypted = encryptFile(args.buffer);
  const safeName = path.basename(args.originalName).replace(/[\r\n\0]/g, '_').slice(0, 180);
  const objectKey = `cases/${args.caseId}/documents/${args.documentId}/v${versionNo}-${new Types.ObjectId().toString()}.bin`;
  let objectUploaded = false;
  let versionId = '';
  try {
    const version = await DocumentVersion.create({
      documentId: args.documentId,
      versionNo,
      uploaderId: args.userId,
      note: args.note,
      originalName: safeName,
      mimeType: detected.mimeType,
      sizeBytes: args.buffer.length,
      sha256: encrypted.sha256,
      objectKey,
      status: 'uploading',
      encryptionMeta: encrypted.metadata,
      scanStatus: ['confidential', 'top_secret'].includes(updatedDocument.confidentiality) ? 'not_scanned_policy' : 'pending',
      scanLabel: 'Simulated'
    });
    versionId = version.id;
    await putEncryptedObject(objectKey, encrypted.ciphertext);
    objectUploaded = true;
    version.status = 'stored';
    await version.save();

    await appendAudit({
      actorId: args.userId,
      action: args.isNewDocument ? 'document.uploaded' : 'document.version_uploaded',
      entityType: 'document',
      entityId: args.documentId,
      ip: args.ip,
      userAgent: args.userAgent,
      meta: { versionNo, sha256: encrypted.sha256, originalName: safeName, sizeBytes: args.buffer.length }
    });

    await DocumentModel.updateOne(
      { _id: updatedDocument._id, currentVersionNo: { $lt: versionNo } },
      { $set: { currentVersionId: version._id, currentVersionNo: versionNo, status: 'active', integrityStatus: 'unknown' } }
    );

    if (!['confidential', 'top_secret'].includes(updatedDocument.confidentiality)) scheduleScan(version.id, updatedDocument.id);
    return version;
  } catch (error) {
    if (objectUploaded) await removeObject(objectKey).catch(() => undefined);
    if (versionId) await DocumentVersion.findByIdAndUpdate(versionId, { status: 'failed' }).catch(() => undefined);
    if (args.isNewDocument) await DocumentModel.findByIdAndUpdate(args.documentId, { status: 'failed' }).catch(() => undefined);
    throw error;
  }
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

router.get('/', async (req, res, next) => {
  try {
    if (req.auth!.role === 'auditor') throw new HttpError(403, 'Auditors cannot search document contents or metadata.');
    const now = new Date();
    const caseFilter = req.auth!.role === 'admin' ? {} : { members: { $elemMatch: { userId: req.auth!.userId, $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] } } };
    const assignedCases = await CaseModel.find(caseFilter).select('_id caseNumber firNumber').lean();
    const caseIds = assignedCases.map(item => item._id);
    const shares = await Share.find({ targetUserId: req.auth!.userId, revokedAt: null, $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] }).select('documentId').lean();
    const sharedIds = shares.map(item => item.documentId);
    const query: Record<string, unknown> = { status: { $nin: ['failed', 'uploading'] }, $or: [{ caseId: { $in: caseIds } }, { _id: { $in: sharedIds } }] };
    if (typeof req.query.caseId === 'string') query.caseId = req.query.caseId;
    const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 120) : '';
    if (q) {
      const regex = new RegExp(escapeRegex(q), 'i');
      const matchingCases = assignedCases.filter(item => regex.test(item.caseNumber) || regex.test(item.firNumber ?? '')).map(item => item._id);
      query.$and = [{ $or: [
        { title: regex }, { firNumber: regex }, { tags: regex }, { caseId: { $in: matchingCases } }
      ] }];
    }
    if (typeof req.query.type === 'string') query.type = req.query.type;
    if (typeof req.query.confidentiality === 'string') query.confidentiality = req.query.confidentiality;
    if (typeof req.query.uploaderId === 'string') {
      const versionDocs = await DocumentVersion.find({ uploaderId: req.query.uploaderId }).distinct('documentId');
      query._id = { $in: versionDocs };
    }
    const createdAt = buildDateRangeFilter(req.query.from, req.query.to);
    if (createdAt) query.createdAt = createdAt;
    const candidates = await DocumentModel.find(query).populate('caseId', 'caseNumber firNumber title').populate('currentVersionId', 'versionNo originalName mimeType sizeBytes sha256 scanStatus scanLabel scanSummary scanScore createdAt').sort({ updatedAt: -1 }).limit(500).lean();
    const visible: any[] = [];
    for (const candidate of candidates) {
      try {
        await requireDocumentAccess(String(candidate._id), req.auth!.userId, req.auth!.role, 'view');
        visible.push(candidate);
        if (visible.length >= 100) break;
      } catch { /* deny-by-default: omit inaccessible entries and snippets */ }
    }
    res.json({ documents: visible });
  } catch (error) { next(error); }
});

router.post('/cases/:caseId', upload.single('file'), async (req, res, next) => {
  let createdDocumentId: string | undefined;
  try {
    if (!['investigating_officer', 'legal_officer'].includes(req.auth!.role)) throw new HttpError(403, 'Only Investigating Officers and Legal Officers can upload documents.');
    const caseId = req.params.caseId ?? '';
    const { caseDoc } = await requireCaseAccess(caseId, req.auth!.userId, req.auth!.role, 'contribute');
    if (!req.file) throw new HttpError(400, 'Attach a file using the "file" field.');
    detectAllowedFile(req.file.buffer, req.file.originalname);
    const body = metadataSchema.parse(req.body);
    if (req.auth!.role === 'legal_officer' && body.type !== 'court_filing') throw new HttpError(403, 'Legal Officers may upload court filings only.');
    const confidentiality = body.confidentiality ?? caseDoc.confidentiality;
    if (confidentialityRank(confidentiality) < confidentialityRank(caseDoc.confidentiality)) throw new HttpError(400, 'Document confidentiality cannot be lower than its case confidentiality.');
    const document = await DocumentModel.create({
      caseId: caseDoc._id, title: body.title, firNumber: body.firNumber || caseDoc.firNumber,
      type: body.type, tags: parseTags(body.tags), confidentiality,
      createdBy: req.auth!.userId, status: 'uploading'
    });
    createdDocumentId = document.id;
    const version = await persistVersion({ documentId: document.id, caseId: caseDoc.id, userId: req.auth!.userId, buffer: req.file.buffer, originalName: req.file.originalname, note: body.note, ip: req.ip ?? '', userAgent: req.get('user-agent') ?? '', isNewDocument: true });
    res.status(201).json({ document: await DocumentModel.findById(document.id).populate('currentVersionId', 'versionNo sha256 scanStatus scanLabel scanSummary').lean(), version: { id: version.id, versionNo: version.versionNo, sha256: version.sha256 } });
  } catch (error) { if (createdDocumentId) await DocumentModel.findByIdAndUpdate(createdDocumentId, { status: 'failed' }).catch(() => undefined); next(error); }
});

router.get('/flagged', async (req, res, next) => {
  try {
    if (req.auth!.role !== 'admin') throw new HttpError(403, 'Admin role required.');
    const failedVersions = await DocumentVersion.find({ scanStatus: 'pending', $or: [{ scanFailed: true }, { scanSummary: /^Scan failed/ }] }).distinct('documentId');
    const suspiciousVersions = await DocumentVersion.find({ scanStatus: 'suspicious' }).distinct('documentId');
    const documents = await DocumentModel.find({ $or: [{ status: 'under_review' }, { _id: { $in: failedVersions } }, { _id: { $in: suspiciousVersions } }] }).populate('caseId', 'caseNumber title').populate('createdBy', 'name email').populate('currentVersionId', 'versionNo scanStatus scanFailed scanLabel scanSummary scanScore scannedAt originalName').sort({ updatedAt: -1 }).lean();
    res.json({ documents });
  } catch (error) { next(error); }
});

router.get('/:id', async (req, res, next) => {
  try {
    const { document, member, share } = await requireDocumentAccess(req.params.id, req.auth!.userId, req.auth!.role, 'view');
    await document.populate('caseId', 'caseNumber title');
    const [versions, shares] = await Promise.all([
      DocumentVersion.find({ documentId: document._id, status: 'stored' }).populate('uploaderId', 'name email').select('-objectKey -encryptionMeta').sort({ versionNo: -1 }).lean(),
      Share.find({ documentId: document._id, revokedAt: null, $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }] }).populate('targetUserId', 'name email role').populate('grantedBy', 'name email').lean()
    ]);
    const hasContributorMembership = !!member && ['contribute', 'manage'].includes(member.caseRole);
    const canContribute = ['investigating_officer', 'legal_officer'].includes(req.auth!.role)
      && (hasContributorMembership || share?.permission === 'contribute')
      && (req.auth!.role !== 'legal_officer' || document.type === 'court_filing');
    const canShare = req.auth!.role === 'investigating_officer' && hasContributorMembership;
    res.json({ document, versions, shares: req.auth!.role === 'investigating_officer' ? shares : [], permissions: { canContribute, canShare, canDemoTamper: req.auth!.role === 'admin' && config.enableDemoTamper } });
  } catch (error) { next(error); }
});

router.post('/:id/versions', upload.single('file'), async (req, res, next) => {
  try {
    if (!['investigating_officer', 'legal_officer'].includes(req.auth!.role)) throw new HttpError(403, 'Only Investigating Officers and Legal Officers can version documents.');
    const { document, caseDoc } = await requireDocumentAccess(req.params.id ?? '', req.auth!.userId, req.auth!.role, 'contribute');
    if (!req.file) throw new HttpError(400, 'Attach a file using the "file" field.');
    const body = z.object({ note: z.string().max(1000).optional().default('') }).parse(req.body);
    if (req.auth!.role === 'legal_officer' && document.type !== 'court_filing') throw new HttpError(403, 'Legal Officers may version court filings only.');
    const version = await persistVersion({ documentId: document.id, caseId: caseDoc.id, userId: req.auth!.userId, buffer: req.file.buffer, originalName: req.file.originalname, note: body.note, ip: req.ip ?? '', userAgent: req.get('user-agent') ?? '', isNewDocument: false });
    res.status(201).json({ version: { id: version.id, versionNo: version.versionNo, sha256: version.sha256, scanStatus: version.scanStatus } });
  } catch (error) { next(error); }
});

router.post('/:id/verify/:versionNo', async (req, res, next) => {
  try {
    const versionNo = Number(req.params.versionNo);
    if (!Number.isInteger(versionNo) || versionNo < 1) throw new HttpError(400, 'Invalid version number.');
    const { document } = await requireDocumentAccess(req.params.id ?? '', req.auth!.userId, req.auth!.role, 'view');
    const version = await DocumentVersion.findOne({ documentId: document._id, versionNo, status: 'stored' });
    if (!version) throw new HttpError(404, 'Stored version not found.');

    let ciphertext: Buffer;
    try {
      ciphertext = await getObjectBuffer(version.objectKey);
    } catch (error) {
      const code = (error as { code?: string })?.code;
      if (!['NoSuchKey', 'NoSuchObject', 'NotFound'].includes(code ?? '')) {
        throw new HttpError(503, 'Encrypted object storage is temporarily unavailable.');
      }
      ciphertext = Buffer.alloc(0);
    }

    let computedSha256: string | null = null;
    let gcmAuthenticated = false;
    try {
      if (ciphertext.length === 0) throw new Error('Missing object');
      const plaintext = decryptFile(ciphertext, version.encryptionMeta as unknown as EncryptionMetadata);
      gcmAuthenticated = true;
      computedSha256 = sha256(plaintext);
      if (!constantTimeHexEqual(computedSha256, version.sha256)) throw new Error('Hash mismatch');
    } catch {
      version.integrityStatus = 'mismatch';
      await version.save().catch(() => undefined);
      if (version.versionNo === document.currentVersionNo) {
        document.integrityStatus = 'mismatch';
        await document.save().catch(() => undefined);
      }
      await appendAudit({ actorId: req.auth!.userId, action: 'document.integrity_check', entityType: 'document', entityId: document.id, ip: req.ip ?? '', userAgent: req.get('user-agent'), result: 'failure', meta: { versionNo, outcome: 'mismatch_detected' } }).catch(() => undefined);
      return res.json({
        valid: false,
        status: 'Mismatch detected',
        versionNo,
        gcmAuthenticated,
        recordedSha256: version.sha256,
        computedSha256,
        message: gcmAuthenticated
          ? 'SHA-256 hash mismatch detected against recorded upload.'
          : 'AES-256-GCM authentication failed — ciphertext or key metadata was altered.'
      });
    }

    version.integrityStatus = 'matches';
    await version.save();
    if (version.versionNo === document.currentVersionNo) {
      document.integrityStatus = 'matches';
      await document.save();
    }
    await appendAudit({ actorId: req.auth!.userId, action: 'document.integrity_check', entityType: 'document', entityId: document.id, ip: req.ip ?? '', userAgent: req.get('user-agent'), result: 'success', meta: { versionNo, outcome: 'matches_recorded_upload' } });
    res.json({
      valid: true,
      status: 'Matches recorded upload',
      versionNo,
      gcmAuthenticated: true,
      recordedSha256: version.sha256,
      computedSha256,
      message: 'AES-256-GCM tag and SHA-256 digest match the recorded upload.'
    });
  } catch (error) { next(error); }
});

router.get('/:id/download/:versionNo', async (req, res, next) => {
  try {
    const versionNo = Number(req.params.versionNo);
    if (!Number.isInteger(versionNo) || versionNo < 1) throw new HttpError(400, 'Invalid version number.');
    const { document } = await requireDocumentAccess(req.params.id ?? '', req.auth!.userId, req.auth!.role, 'view');
    const version = await DocumentVersion.findOne({ documentId: document._id, versionNo, status: 'stored' });
    if (!version) throw new HttpError(404, 'Stored version not found.');
    let ciphertext: Buffer;
    try {
      ciphertext = await getObjectBuffer(version.objectKey);
    } catch (error) {
      const code = (error as { code?: string })?.code;
      if (!['NoSuchKey', 'NoSuchObject', 'NotFound'].includes(code ?? '')) {
        throw new HttpError(503, 'Encrypted object storage is temporarily unavailable. No integrity conclusion was made.');
      }
      ciphertext = Buffer.alloc(0);
    }

    let plaintext: Buffer;
    try {
      if (ciphertext.length === 0) throw new Error('Stored object is missing');
      plaintext = decryptFile(ciphertext, version.encryptionMeta as unknown as EncryptionMetadata);
      if (!constantTimeHexEqual(sha256(plaintext), version.sha256)) throw new Error('Plaintext hash mismatch');
    } catch {
      version.integrityStatus = 'mismatch';
      await version.save().catch(() => undefined);
      if (version.versionNo === document.currentVersionNo) {
        document.integrityStatus = 'mismatch';
        await document.save().catch(() => undefined);
      }
      await appendAudit({ actorId: req.auth!.userId, action: 'document.integrity_check', entityType: 'document', entityId: document.id, ip: req.ip ?? '', userAgent: req.get('user-agent'), result: 'failure', meta: { versionNo, outcome: 'mismatch_detected' } }).catch(() => undefined);
      throw new HttpError(409, 'Mismatch detected. The stored file failed its integrity check and was not delivered.');
    }
    await appendAudit({ actorId: req.auth!.userId, action: 'document.downloaded', entityType: 'document', entityId: document.id, ip: req.ip ?? '', userAgent: req.get('user-agent'), meta: { versionNo, outcome: 'matches_recorded_upload' } });
    version.integrityStatus = 'matches';
    await version.save();
    if (version.versionNo === document.currentVersionNo) {
      document.integrityStatus = 'matches';
      await document.save();
    }
    res.setHeader('Content-Type', version.mimeType);
    res.setHeader('Content-Length', String(plaintext.length));
    res.setHeader('Content-Disposition', `inline; filename*=UTF-8''${encodeURIComponent(version.originalName)}`);
    res.setHeader('X-LexVault-Integrity', 'Matches recorded upload');
    res.send(plaintext);
  } catch (error) { next(error); }
});

router.post('/:id/shares', async (req, res, next) => {
  try {
    if (req.auth!.role !== 'investigating_officer') throw new HttpError(403, 'Only Investigating Officers can create document shares.');
    const body = z.object({ targetUserId: z.string().regex(/^[a-f\d]{24}$/i), permission: z.enum(['view', 'contribute']), expiresAt: z.string().datetime().nullable().optional() }).parse(req.body);
    const { document, member } = await requireDocumentAccess(req.params.id, req.auth!.userId, req.auth!.role, 'contribute');
    if (!member || !['manage', 'contribute'].includes(member.caseRole)) throw new HttpError(403, 'Case contributor permission required to share documents.');
    const target = await User.findById(body.targetUserId);
    if (!target || !target.isActive) throw new HttpError(404, 'Active target user not found.');
    if (target.role === 'auditor') throw new HttpError(400, 'Auditors cannot receive document-content shares.');
    const expiresAt = body.expiresAt ? new Date(body.expiresAt) : null;
    if (expiresAt && expiresAt <= new Date()) throw new HttpError(400, 'Share expiry must be in the future.');
    const share = await Share.create({ documentId: document._id, targetUserId: target._id, permission: body.permission, expiresAt, grantedBy: req.auth!.userId });
    await appendAudit({ actorId: req.auth!.userId, action: 'document.shared', entityType: 'document', entityId: document.id, ip: req.ip, userAgent: req.get('user-agent'), meta: { shareId: share.id, targetUserId: target.id, permission: body.permission, expiresAt: expiresAt?.toISOString() ?? null } });
    res.status(201).json({ share: { id: share.id, targetUser: { id: target.id, name: target.name, email: target.email }, permission: share.permission, expiresAt: share.expiresAt } });
  } catch (error) { next(error); }
});

router.delete('/:id/shares/:shareId', async (req, res, next) => {
  try {
    if (req.auth!.role !== 'investigating_officer') throw new HttpError(403, 'Only Investigating Officers can revoke document shares.');
    const { document, member } = await requireDocumentAccess(req.params.id ?? '', req.auth!.userId, req.auth!.role, 'contribute');
    const share = await Share.findOne({ _id: req.params.shareId, documentId: document._id, revokedAt: null });
    if (!share) throw new HttpError(404, 'Active share not found.');
    const isCaseManager = member?.caseRole === 'manage';
    if (String(share.grantedBy) !== req.auth!.userId && !isCaseManager) throw new HttpError(403, 'Only the user who granted this share or a case manager can revoke it.');
    share.revokedAt = new Date();
    await share.save();
    await appendAudit({ actorId: req.auth!.userId, action: 'document.share_revoked', entityType: 'document', entityId: document.id, ip: req.ip, userAgent: req.get('user-agent'), meta: { shareId: share.id } });
    res.status(204).send();
  } catch (error) { next(error); }
});

router.post('/:id/retry-scan', async (req, res, next) => {
  try {
    if (req.auth!.role !== 'admin') throw new HttpError(403, 'Admin role required.');
    const document = await DocumentModel.findById(req.params.id);
    if (!document) throw new HttpError(404, 'Document not found.');
    if (['confidential', 'top_secret'].includes(document.confidentiality)) throw new HttpError(409, 'Scanning is disabled by confidentiality policy.');
    const version = await DocumentVersion.findOne({ _id: document.currentVersionId, status: 'stored' });
    if (!version) throw new HttpError(404, 'Stored document version not found.');
    if (version.scanStatus !== 'pending' || (!version.scanFailed && !version.scanSummary.startsWith('Scan failed'))) throw new HttpError(409, 'Only failed scans can be retried.');
    const previousSummary = version.scanSummary;
    const previousFailed = version.scanFailed;
    version.scanStatus = 'pending';
    version.scanFailed = false;
    version.scanSummary = 'Manual retry queued by Admin. Result is simulated.';
    await version.save();
    try {
      await appendAudit({ actorId: req.auth!.userId, action: 'document.scan_manual_retry', entityType: 'document', entityId: document.id, ip: req.ip ?? '', userAgent: req.get('user-agent'), meta: { versionNo: version.versionNo } });
    } catch (error) {
      version.scanSummary = previousSummary;
      version.scanFailed = previousFailed;
      await version.save().catch(() => undefined);
      throw error;
    }
    scheduleScan(version.id, document.id);
    res.json({ message: 'Manual scan retry queued.', scanStatus: 'pending' });
  } catch (error) { next(error); }
});

router.post('/:id/review', async (req, res, next) => {
  try {
    if (req.auth!.role !== 'admin') throw new HttpError(403, 'Admin role required.');
    const body = z.object({ note: z.string().trim().max(500).optional().default('') }).parse(req.body ?? {});
    const document = await DocumentModel.findById(req.params.id);
    if (!document) throw new HttpError(404, 'Document not found.');
    const version = await DocumentVersion.findOne({ _id: document.currentVersionId, status: 'stored' });
    if (!version) throw new HttpError(404, 'Stored document version not found.');
    if (document.status !== 'under_review' && version.scanStatus !== 'suspicious') {
      throw new HttpError(409, 'Only flagged or under-review documents can be marked reviewed.');
    }
    version.scanStatus = 'reviewed';
    version.scanSummary = body.note ? `Reviewed by Admin: ${body.note}` : 'Reviewed by Admin. Flag acknowledged.';
    await version.save();
    document.status = 'active';
    await document.save();
    await appendAudit({
      actorId: req.auth!.userId,
      action: 'document.flag_reviewed',
      entityType: 'document',
      entityId: document.id,
      ip: req.ip ?? '',
      userAgent: req.get('user-agent'),
      meta: { versionNo: version.versionNo, note: body.note || null }
    });
    res.json({ message: 'Document marked as reviewed.', scanStatus: 'reviewed', documentStatus: 'active' });
  } catch (error) { next(error); }
});

router.post('/:id/demo-tamper', async (req, res, next) => {
  try {
    if (req.auth!.role !== 'admin') throw new HttpError(403, 'Admin role required.');
    if (!config.enableDemoTamper) throw new HttpError(404, 'Demo tampering is disabled.');
    const document = await DocumentModel.findById(req.params.id);
    if (!document) throw new HttpError(404, 'Document not found.');
    const version = await DocumentVersion.findOne({ _id: document.currentVersionId, status: 'stored' });
    if (!version) throw new HttpError(404, 'Stored version not found.');
    await tamperObject(version.objectKey);
    await appendAudit({ actorId: req.auth!.userId, action: 'demo.storage_tampered', entityType: 'document', entityId: document.id, ip: req.ip, userAgent: req.get('user-agent'), result: 'success', meta: { versionNo: version.versionNo, note: 'Demo-only tampering action.' } });
    res.json({ message: 'Demo tamper applied. The next download or integrity check should fail.' });
  } catch (error) { next(error); }
});

export default router;
