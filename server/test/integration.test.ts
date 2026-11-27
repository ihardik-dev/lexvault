/**
 * Opt-in integration suite. Start MongoDB + MinIO, then run:
 * RUN_INTEGRATION_TESTS=true TEST_MONGO_URI=mongodb://127.0.0.1:27017/lexvault_test npm test
 * The test database is dropped/cleared; do not point TEST_MONGO_URI at a real project database.
 */
import request from 'supertest';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import app from '../src/app';
import { initializeStorage, getObjectBuffer } from '../src/services/storage';
import { User, Session, CaseModel, DocumentModel, DocumentVersion, Share, AuditLog, AssetModel } from '../src/models';
import { verifyAuditChain, resetAuditQueueForTests } from '../src/services/audit';

const enabled = process.env.RUN_INTEGRATION_TESTS === 'true';
const suite = enabled ? describe : describe.skip;

suite('LexVault P0 integration security checks', () => {
  let adminToken = '';
  let ioToken = '';
  let otherIoToken = '';
  let legalToken = '';
  let auditorToken = '';
  let adminId = '';
  let otherIoId = '';
  let legalId = '';
  let auditorId = '';
  let caseId = '';
  let documentId = '';

  async function login(email: string, password: string): Promise<string> {
    const response = await request(app).post('/api/auth/login').send({ email, password }).expect(200);
    return response.body.accessToken as string;
  }

  async function makeCase(token: string, caseNumber: string, confidentiality = 'restricted') {
    const response = await request(app).post('/api/cases').set('Authorization', `Bearer ${token}`).send({ title: `Integration ${caseNumber}`, caseNumber, confidentiality }).expect(201);
    return response.body.case._id as string;
  }

  function upload(token: string, targetCaseId: string, filename: string, title = `Doc ${filename}`, bytes = Buffer.from('%PDF-1.7 lexvault integration sample')) {
    return request(app).post(`/api/documents/cases/${targetCaseId}`)
      .set('Authorization', `Bearer ${token}`)
      .field('title', title)
      .field('type', 'fir')
      .attach('file', bytes, filename);
  }

  beforeAll(async () => {
    await mongoose.connect(process.env.TEST_MONGO_URI ?? 'mongodb://127.0.0.1:27017/lexvault_integration_test');
    await Promise.all([User, Session, CaseModel, DocumentModel, DocumentVersion, Share, AuditLog, AssetModel].map(Model => Model.init()));
    await Promise.all([User, Session, CaseModel, DocumentModel, DocumentVersion, Share, AuditLog, AssetModel].map(Model => (Model as any).deleteMany({})));
    await initializeStorage();
    resetAuditQueueForTests();
    const passwordHash = await bcrypt.hash('Integration@LexVault2026!', 4);
    const users = await User.create([
      { name: 'Test Admin', email: 'admin.integration@lexvault.local', passwordHash, role: 'admin' },
      { name: 'Test IO', email: 'io.integration@lexvault.local', passwordHash, role: 'investigating_officer' },
      { name: 'Other IO', email: 'other-io.integration@lexvault.local', passwordHash, role: 'investigating_officer' },
      { name: 'Test Legal', email: 'legal.integration@lexvault.local', passwordHash, role: 'legal_officer' },
      { name: 'Test Auditor', email: 'auditor.integration@lexvault.local', passwordHash, role: 'auditor' }
    ]);
    adminId = users[0]!.id;
    otherIoId = users[2]!.id;
    legalId = users[3]!.id;
    auditorId = users[4]!.id;
    [adminToken, ioToken, otherIoToken, legalToken, auditorToken] = await Promise.all([
      login('admin.integration@lexvault.local', 'Integration@LexVault2026!'),
      login('io.integration@lexvault.local', 'Integration@LexVault2026!'),
      login('other-io.integration@lexvault.local', 'Integration@LexVault2026!'),
      login('legal.integration@lexvault.local', 'Integration@LexVault2026!'),
      login('auditor.integration@lexvault.local', 'Integration@LexVault2026!')
    ]);
    caseId = await makeCase(ioToken, 'IT-CASE-001');
    const uploaded = await upload(ioToken, caseId, 'initial.pdf', 'Permission boundary report').expect(201);
    documentId = uploaded.body.document._id as string;
  }, 60000);

  afterAll(async () => {
    await mongoose.disconnect();
  });

  it('enforces global role boundaries and prevents Auditors from receiving case access', async () => {
    await request(app).get(`/api/documents/${documentId}`).set('Authorization', `Bearer ${auditorToken}`).expect(403);
    await request(app).get('/api/documents').set('Authorization', `Bearer ${auditorToken}`).expect(403);
    await request(app).get(`/api/documents/${documentId}`).set('Authorization', `Bearer ${adminToken}`).expect(403);
    await request(app).post(`/api/cases/${caseId}/members`).set('Authorization', `Bearer ${ioToken}`).send({ userId: auditorId, caseRole: 'view' }).expect(400);
    await request(app).post(`/api/documents/cases/${caseId}`)
      .set('Authorization', `Bearer ${adminToken}`)
      .field('title', 'Admin upload must be denied')
      .field('type', 'fir')
      .attach('file', Buffer.from('%PDF-1.7 sample'), 'admin-upload.pdf')
      .expect(403);
  });

  it('allows Legal Officers to upload court filings, but not other document types', async () => {
    const legalCaseId = await makeCase(ioToken, 'IT-LEGAL-CASE');
    await request(app).post(`/api/cases/${legalCaseId}/members`).set('Authorization', `Bearer ${ioToken}`).send({ userId: legalId, caseRole: 'contribute' }).expect(200);
    await request(app).post(`/api/documents/cases/${legalCaseId}`)
      .set('Authorization', `Bearer ${legalToken}`)
      .field('title', 'Legal filing')
      .field('type', 'court_filing')
      .attach('file', Buffer.from('%PDF-1.7 court filing'), 'filing.pdf')
      .expect(201);
    await request(app).post(`/api/documents/cases/${legalCaseId}`)
      .set('Authorization', `Bearer ${legalToken}`)
      .field('title', 'Legal officer cannot upload FIR')
      .field('type', 'fir')
      .attach('file', Buffer.from('%PDF-1.7 wrong type'), 'wrong-type.pdf')
      .expect(403);
  });

  it('denies IDOR reads and removes unauthorized documents from metadata search', async () => {
    await request(app).get(`/api/documents/${documentId}`).set('Authorization', `Bearer ${otherIoToken}`).expect(403);
    const search = await request(app).get('/api/documents?q=Permission%20boundary%20report').set('Authorization', `Bearer ${otherIoToken}`).expect(200);
    expect(search.body.documents).toHaveLength(0);
  });

  it('allows an explicit active document share and revokes it immediately', async () => {
    const share = await request(app).post(`/api/documents/${documentId}/shares`)
      .set('Authorization', `Bearer ${ioToken}`)
      .send({ targetUserId: legalId, permission: 'view', expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString() })
      .expect(201);
    await request(app).get(`/api/documents/${documentId}`).set('Authorization', `Bearer ${legalToken}`).expect(200);
    await request(app).delete(`/api/documents/${documentId}/shares/${share.body.share.id}`)
      .set('Authorization', `Bearer ${ioToken}`).expect(204);
    await request(app).get(`/api/documents/${documentId}`).set('Authorization', `Bearer ${legalToken}`).expect(403);
  });

  it('denies access through an expired document share', async () => {
    await Share.create({ documentId, targetUserId: otherIoId, permission: 'view', expiresAt: new Date(Date.now() - 60_000), grantedBy: adminId });
    await request(app).get(`/api/documents/${documentId}`).set('Authorization', `Bearer ${otherIoToken}`).expect(403);
  });

  it('keeps version numbers unique under concurrent uploads and never moves current pointer backwards', async () => {
    const uploadVersion = (filename: string) => request(app).post(`/api/documents/${documentId}/versions`)
      .set('Authorization', `Bearer ${ioToken}`)
      .field('note', `Concurrent ${filename}`)
      .attach('file', Buffer.from(`%PDF-1.7 ${filename}`), filename);
    const [first, second] = await Promise.all([
      uploadVersion('version-a.pdf').expect(201),
      uploadVersion('version-b.pdf').expect(201)
    ]);
    const document = await DocumentModel.findById(documentId);
    const versions = await DocumentVersion.find({ documentId }).sort({ versionNo: 1 });
    const numbers = versions.map(version => version.versionNo);
    expect(new Set(numbers).size).toBe(numbers.length);
    const maxStored = Math.max(...versions.filter(v => v.status === 'stored').map(v => v.versionNo));
    const current = await DocumentVersion.findById(document?.currentVersionId);
    expect(current?.versionNo).toBe(maxStored);
    expect([first.body.version.versionNo, second.body.version.versionNo]).toEqual(expect.arrayContaining([2, 3]));
  });

  it('keeps documents usable after mock scan failure and audits Admin manual retry', async () => {
    const response = await upload(ioToken, caseId, 'scan-fail.pdf', 'Retry integration document').expect(201);
    const failedDocumentId = response.body.document._id as string;
    await new Promise(resolve => setTimeout(resolve, 800));
    let version = await DocumentVersion.findById(response.body.version.id);
    expect(version?.scanStatus).toBe('pending');
    expect(version?.scanSummary).toMatch(/^Scan failed/);
    await request(app).post(`/api/documents/${failedDocumentId}/retry-scan`).set('Authorization', `Bearer ${adminToken}`).expect(200);
    await new Promise(resolve => setTimeout(resolve, 800));
    version = await DocumentVersion.findById(response.body.version.id);
    expect(version?.scanStatus).toBe('clean');
    expect(version?.scanSummary).toMatch(/simulated result/i);
    expect(await AuditLog.exists({ action: 'document.scan_manual_retry', entityId: failedDocumentId })).toBeTruthy();
    await request(app).get(`/api/documents/${failedDocumentId}/download/1`).set('Authorization', `Bearer ${ioToken}`).expect(200);
  });

  it('skips confidential scans under policy', async () => {
    const confidentialCase = await makeCase(ioToken, 'IT-CASE-SECRET', 'confidential');
    const response = await upload(ioToken, confidentialCase, 'confidential.pdf', 'Confidential evidence').expect(201);
    await new Promise(resolve => setTimeout(resolve, 100));
    const version = await DocumentVersion.findById(response.body.version.id);
    expect(version?.scanStatus).toBe('not_scanned_policy');
    await request(app).post(`/api/cases/${confidentialCase}/members`).set('Authorization', `Bearer ${ioToken}`).send({ userId: otherIoId, caseRole: 'view' }).expect(200);
    const confidentialDocumentId = response.body.document._id as string;
    await request(app).get(`/api/documents/${confidentialDocumentId}`).set('Authorization', `Bearer ${otherIoToken}`).expect(403);
    await request(app).post(`/api/documents/${confidentialDocumentId}/shares`).set('Authorization', `Bearer ${ioToken}`).send({ targetUserId: otherIoId, permission: 'view' }).expect(201);
    await request(app).get(`/api/documents/${confidentialDocumentId}`).set('Authorization', `Bearer ${otherIoToken}`).expect(200);
  });

  it('rejects files whose magic bytes do not match an allowed format', async () => {
    await upload(ioToken, caseId, 'not-a-pdf.pdf', 'Spoofed upload', Buffer.from('plain text')).expect(400);
  });

  it('removes the encrypted object when the upload audit write fails', async () => {
    const spy = jest.spyOn(AuditLog, 'create').mockRejectedValueOnce(new Error('simulated audit database failure'));
    const response = await upload(ioToken, caseId, 'audit-failure.pdf', 'Audit failure rollback');
    expect(response.status).toBe(500);
    spy.mockRestore();
    const failed = await DocumentVersion.findOne({ originalName: 'audit-failure.pdf', status: 'failed' });
    expect(failed).toBeTruthy();
    await expect(getObjectBuffer(failed!.objectKey)).rejects.toThrow();
  });

  it('detects stored-file tampering and returns 409 instead of 500', async () => {
    const document = await DocumentModel.findById(documentId);
    const currentVersion = await DocumentVersion.findById(document?.currentVersionId);
    expect(currentVersion).toBeTruthy();
    await request(app).post(`/api/documents/${documentId}/demo-tamper`).set('Authorization', `Bearer ${adminToken}`).expect(403);
    await request(app).post(`/api/cases/${caseId}/members`).set('Authorization', `Bearer ${ioToken}`).send({ userId: adminId, caseRole: 'view' }).expect(200);
    await request(app).post(`/api/documents/${documentId}/demo-tamper`).set('Authorization', `Bearer ${adminToken}`).expect(200);
    const response = await request(app).get(`/api/documents/${documentId}/download/${currentVersion!.versionNo}`).set('Authorization', `Bearer ${ioToken}`).expect(409);
    expect(response.body.message).toMatch(/Mismatch detected/);
    expect((await DocumentModel.findById(documentId))?.integrityStatus).toBe('mismatch');
  });

  it('registers police assets with QR codes, enforces case boundaries, and logs custody transfers/events', async () => {
    const created = await request(app).post('/api/assets')
      .set('Authorization', `Bearer ${ioToken}`)
      .send({ assetTag: 'AST-2026-001', name: 'Seized Laptop', category: 'digital_device', serialNumber: 'SN-9988', caseId, currentDepartment: 'Cyber Cell', location: 'Locker A1' })
      .expect(201);
    expect(created.body.qrCodeDataUrl).toMatch(/^data:image\/png;base64,/);
    const assetId = created.body.asset._id as string;
    const qrToken = created.body.asset.qrToken as string;

    await request(app).get(`/api/assets/qr/${qrToken}`).set('Authorization', `Bearer ${ioToken}`).expect(200);
    await request(app).get(`/api/assets/${assetId}`).set('Authorization', `Bearer ${otherIoToken}`).expect(403);
    await request(app).get(`/api/assets/${assetId}`).set('Authorization', `Bearer ${auditorToken}`).expect(403);

    const transferred = await request(app).post(`/api/assets/${assetId}/transfer`)
      .set('Authorization', `Bearer ${ioToken}`)
      .send({ toOfficerId: legalId, toDepartment: 'Prosecution Review', location: 'Room 204', notes: 'Handed over for court prep' })
      .expect(200);
    expect(transferred.body.asset.status).toBe('assigned');

    const inspected = await request(app).post(`/api/assets/${assetId}/events`)
      .set('Authorization', `Bearer ${ioToken}`)
      .send({ eventType: 'inspection', condition: 'good', notes: 'Tamper seal intact' })
      .expect(200);
    expect(inspected.body.asset.custodyHistory).toHaveLength(3);

    const returned = await request(app).post(`/api/assets/${assetId}/events`)
      .set('Authorization', `Bearer ${ioToken}`)
      .send({ eventType: 'return', condition: 'good', notes: 'Returned to central vault' })
      .expect(200);
    expect(returned.body.asset.status).toBe('returned');
  });

  it('verifies the audit chain and detects a modified entry', async () => {
    expect((await verifyAuditChain()).valid).toBe(true);
    const first = await AuditLog.findOne().sort({ seq: 1 });
    expect(first).toBeTruthy();
    await AuditLog.updateOne({ _id: first!._id }, { $set: { action: 'modified.outside.application' } });
    const response = await request(app).get('/api/audit/verify').set('Authorization', `Bearer ${auditorToken}`).expect(200);
    expect(response.body.valid).toBe(false);
    expect(response.body.failedSeq).toBe(first!.seq);
  });
});
