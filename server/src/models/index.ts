import mongoose, { InferSchemaType, Types } from 'mongoose';

const { Schema, model } = mongoose;

export const ROLES = ['admin', 'investigating_officer', 'legal_officer', 'auditor'] as const;
export type UserRole = typeof ROLES[number];
export const CASE_ROLES = ['view', 'contribute', 'manage'] as const;
export type CaseRole = typeof CASE_ROLES[number];
export const CONFIDENTIALITY = ['public', 'restricted', 'confidential', 'top_secret'] as const;
export type Confidentiality = typeof CONFIDENTIALITY[number];
export const DOCUMENT_TYPES = ['fir', 'witness_statement', 'court_filing', 'evidence_photo', 'other'] as const;
export const ASSET_CATEGORIES = ['seized_evidence', 'firearm', 'bodycam', 'radio', 'vehicle', 'digital_device', 'other'] as const;
export const ASSET_STATUSES = ['registered', 'assigned', 'in_maintenance', 'returned', 'disposed'] as const;
export const ASSET_CONDITIONS = ['good', 'fair', 'damaged', 'needs_repair'] as const;

const userSchema = new Schema({
  name: { type: String, required: true, trim: true, maxlength: 120 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true, index: true },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ROLES, required: true },
  isActive: { type: Boolean, default: true },
  createdBy: { type: Schema.Types.ObjectId, ref: 'User', default: null }
}, { timestamps: true });

const sessionSchema = new Schema({
  userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  refreshTokenHash: { type: String, required: true, select: false },
  expiresAt: { type: Date, required: true, index: true },
  revokedAt: { type: Date, default: null },
  lastUsedAt: { type: Date, default: Date.now }
}, { timestamps: true });

const memberSchema = new Schema({
  userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  caseRole: { type: String, enum: CASE_ROLES, required: true },
  expiresAt: { type: Date, default: null },
  addedBy: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  addedAt: { type: Date, default: Date.now }
}, { _id: false });

const caseSchema = new Schema({
  title: { type: String, required: true, trim: true, maxlength: 180 },
  caseNumber: { type: String, required: true, unique: true, trim: true, index: true },
  firNumber: { type: String, default: '', trim: true, index: true },
  description: { type: String, default: '', maxlength: 3000 },
  status: { type: String, enum: ['open', 'closed', 'archived'], default: 'open' },
  confidentiality: { type: String, enum: CONFIDENTIALITY, default: 'restricted' },
  createdBy: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  members: { type: [memberSchema], default: [] }
}, { timestamps: true });
caseSchema.index({ 'members.userId': 1, 'members.expiresAt': 1 });

const documentSchema = new Schema({
  caseId: { type: Schema.Types.ObjectId, ref: 'Case', required: true, index: true },
  title: { type: String, required: true, trim: true, maxlength: 180 },
  firNumber: { type: String, default: '', trim: true, index: true },
  type: { type: String, enum: DOCUMENT_TYPES, required: true },
  tags: { type: [String], default: [] },
  confidentiality: { type: String, enum: CONFIDENTIALITY, required: true },
  createdBy: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  status: { type: String, enum: ['active', 'under_review', 'archived', 'uploading', 'failed'], default: 'uploading', index: true },
  currentVersionId: { type: Schema.Types.ObjectId, ref: 'DocumentVersion', default: null },
  currentVersionNo: { type: Number, default: 0 },
  latestVersionNo: { type: Number, default: 0 },
  integrityStatus: { type: String, enum: ['unknown', 'matches', 'mismatch'], default: 'unknown' }
}, { timestamps: true });
documentSchema.index({ caseId: 1, title: 1 });

const encryptionMetaSchema = new Schema({
  iv: { type: String, required: true },
  authTag: { type: String, required: true },
  wrappedKey: {
    iv: { type: String, required: true },
    authTag: { type: String, required: true },
    ciphertext: { type: String, required: true }
  },
  keyId: { type: String, required: true }
}, { _id: false });

const documentVersionSchema = new Schema({
  documentId: { type: Schema.Types.ObjectId, ref: 'Document', required: true, index: true },
  versionNo: { type: Number, required: true },
  uploaderId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  note: { type: String, default: '', maxlength: 1000 },
  originalName: { type: String, required: true },
  mimeType: { type: String, required: true },
  sizeBytes: { type: Number, required: true },
  sha256: { type: String, required: true },
  objectKey: { type: String, required: true, unique: true },
  status: { type: String, enum: ['uploading', 'stored', 'failed'], default: 'uploading', index: true },
  encryptionMeta: { type: encryptionMetaSchema, required: true },
  integrityStatus: { type: String, enum: ['unknown', 'matches', 'mismatch'], default: 'unknown' },
  scanStatus: { type: String, enum: ['pending', 'scanning', 'clean', 'suspicious', 'reviewed', 'not_scanned_policy'], default: 'pending', index: true },
  scanFailed: { type: Boolean, default: false },
  scanProvider: { type: String, default: 'mock' },
  scanLabel: { type: String, default: 'Simulated' },
  scanSummary: { type: String, default: '' },
  scanScore: { type: Number, default: null },
  scannedAt: { type: Date, default: null }
}, { timestamps: true });
documentVersionSchema.index({ documentId: 1, versionNo: 1 }, { unique: true });

const shareSchema = new Schema({
  documentId: { type: Schema.Types.ObjectId, ref: 'Document', required: true, index: true },
  targetUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  permission: { type: String, enum: ['view', 'contribute'], required: true },
  expiresAt: { type: Date, default: null },
  revokedAt: { type: Date, default: null },
  grantedBy: { type: Schema.Types.ObjectId, ref: 'User', required: true }
}, { timestamps: true });
shareSchema.index({ documentId: 1, targetUserId: 1, revokedAt: 1 });

const auditLogSchema = new Schema({
  seq: { type: Number, required: true, unique: true },
  actorId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
  action: { type: String, required: true },
  entityType: { type: String, required: true },
  entityId: { type: String, required: true },
  ip: { type: String, default: '' },
  userAgent: { type: String, default: '' },
  result: { type: String, enum: ['success', 'failure'], required: true },
  meta: { type: Schema.Types.Mixed, default: {} },
  timestamp: { type: Date, required: true },
  prevHash: { type: String, required: true },
  entryHash: { type: String, required: true }
}, { versionKey: false, timestamps: false });
auditLogSchema.index({ timestamp: -1 });

const assetCustodyEventSchema = new Schema({
  eventType: { type: String, enum: ['registered', 'transferred', 'inspection', 'maintenance', 'returned'], required: true },
  actorId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  fromOfficerId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
  toOfficerId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
  fromDepartment: { type: String, default: '' },
  toDepartment: { type: String, default: '' },
  location: { type: String, default: '' },
  condition: { type: String, enum: ASSET_CONDITIONS, default: 'good' },
  notes: { type: String, default: '', maxlength: 1000 },
  timestamp: { type: Date, default: Date.now }
}, { _id: true });

const assetSchema = new Schema({
  assetTag: { type: String, required: true, unique: true, trim: true, index: true },
  name: { type: String, required: true, trim: true, maxlength: 180 },
  category: { type: String, enum: ASSET_CATEGORIES, required: true },
  serialNumber: { type: String, default: '', trim: true, maxlength: 120 },
  caseId: { type: Schema.Types.ObjectId, ref: 'Case', default: null, index: true },
  qrToken: { type: String, required: true, unique: true, index: true },
  status: { type: String, enum: ASSET_STATUSES, default: 'registered', index: true },
  condition: { type: String, enum: ASSET_CONDITIONS, default: 'good' },
  currentCustodianId: { type: Schema.Types.ObjectId, ref: 'User', default: null, index: true },
  currentDepartment: { type: String, default: 'Central Evidence Locker', trim: true, maxlength: 120 },
  location: { type: String, default: '', trim: true, maxlength: 180 },
  notes: { type: String, default: '', maxlength: 2000 },
  createdBy: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  custodyHistory: { type: [assetCustodyEventSchema], default: [] }
}, { timestamps: true });

export const User = model('User', userSchema);
export const Session = model('Session', sessionSchema);
export const CaseModel = model('Case', caseSchema);
export const DocumentModel = model('Document', documentSchema);
export const DocumentVersion = model('DocumentVersion', documentVersionSchema);
export const Share = model('Share', shareSchema);
export const AuditLog = model('AuditLog', auditLogSchema);
export const AssetModel = model('Asset', assetSchema);

export type UserDoc = InferSchemaType<typeof userSchema> & { _id: Types.ObjectId };
export type CaseDoc = InferSchemaType<typeof caseSchema> & { _id: Types.ObjectId };
