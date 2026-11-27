import bcrypt from 'bcryptjs';
import { connectDatabase } from './db';
import { AssetModel, AuditLog, CaseModel, DocumentModel, DocumentVersion, Share, User } from './models';
import { appendAudit, resetAuditQueueForTests } from './services/audit';
import { initializeStorage, putEncryptedObject } from './services/storage';
import { encryptFile, randomToken } from './utils/crypto';

/** Builds a valid, multi-line PDF document with automatic line wrapping and accurate xref offsets. */
function makeRichPdf(title: string, lines: string[]): Buffer {
  const esc = (s: string) => s.replace(/[^\x20-\x7e]/g, '-').replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
  const wrapped: string[] = [];
  for (const raw of lines) {
    if (raw.length <= 82) { wrapped.push(raw); continue; }
    const words = raw.split(' ');
    let cur = '';
    for (const w of words) {
      if ((cur + ' ' + w).trim().length > 82) { wrapped.push(cur.trim()); cur = w; }
      else cur = (cur + ' ' + w).trim();
    }
    if (cur) wrapped.push(cur);
  }

  const streamLines = [
    'BT',
    '/F1 14 Tf',
    '48 745 Td',
    `(${esc(title)}) Tj`,
    '/F1 9 Tf',
    '0 -16 Td',
    '(LEXVAULT EVIDENCE ARCHIVE - INTEGRITY & CHAIN-OF-CUSTODY RECORD) Tj',
    '/F1 10 Tf',
    '0 -22 Td',
    ...wrapped.flatMap(line => [`(${esc(line)}) Tj`, '0 -15 Td']),
    'ET'
  ].join('\n');

  const objs = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
    `4 0 obj\n<< /Length ${Buffer.byteLength(streamLines, 'utf8')} >>\nstream\n${streamLines}\nendstream\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n'
  ];

  let body = '%PDF-1.4\n';
  const offsets: number[] = [];
  for (const obj of objs) {
    offsets.push(Buffer.byteLength(body, 'utf8'));
    body += obj;
  }
  const xrefPos = Buffer.byteLength(body, 'utf8');
  let xref = `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) xref += `${String(off).padStart(10, '0')} 00000 n \n`;
  const trailer = `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(body + xref + trailer, 'utf8');
}

async function seedEncryptedDoc(args: {
  caseDoc: any;
  uploader: any;
  title: string;
  firNumber: string;
  type: 'fir' | 'witness_statement' | 'court_filing' | 'evidence_photo' | 'other';
  tags: string[];
  confidentiality: 'public' | 'restricted' | 'confidential' | 'top_secret';
  status?: 'active' | 'under_review';
  versions: Array<{ filename: string; note: string; lines: string[]; scanStatus: 'clean' | 'suspicious' | 'not_scanned_policy' }>;
}) {
  const doc = await DocumentModel.create({
    caseId: args.caseDoc._id,
    title: args.title,
    firNumber: args.firNumber,
    type: args.type,
    tags: args.tags,
    confidentiality: args.confidentiality,
    createdBy: args.uploader._id,
    status: args.status ?? 'active',
    currentVersionNo: args.versions.length,
    latestVersionNo: args.versions.length,
    integrityStatus: 'matches'
  });

  let latestVersionId: any = null;
  for (let i = 0; i < args.versions.length; i++) {
    const v = args.versions[i]!;
    const versionNo = i + 1;
    const pdf = makeRichPdf(`${args.title} — Version ${versionNo}`, v.lines);
    const enc = encryptFile(pdf);
    const key = `cases/${args.caseDoc.id}/documents/${doc.id}/v${versionNo}-seed.bin`;
    await putEncryptedObject(key, enc.ciphertext);

    const created = await DocumentVersion.create({
      documentId: doc._id,
      versionNo,
      uploaderId: args.uploader._id,
      note: v.note,
      originalName: v.filename,
      mimeType: 'application/pdf',
      sizeBytes: pdf.length,
      sha256: enc.sha256,
      objectKey: key,
      status: 'stored',
      integrityStatus: 'matches',
      encryptionMeta: enc.metadata,
      scanStatus: v.scanStatus,
      scanProvider: 'mock',
      scanLabel: 'Simulated',
      scanSummary: v.scanStatus === 'suspicious'
        ? 'Mock rule matched a suspicious filename. This is a simulated result, not forensic evidence.'
        : v.scanStatus === 'not_scanned_policy'
          ? 'Not scanned (policy). Confidential and Top Secret documents are excluded from external scanning by default.'
          : 'No mock rules were triggered. This is a simulated result, not proof of authenticity.',
      scanScore: v.scanStatus === 'suspicious' ? 0.91 : v.scanStatus === 'clean' ? 0.08 : null,
      scannedAt: v.scanStatus === 'not_scanned_policy' ? null : new Date()
    });
    latestVersionId = created._id;
    await appendAudit({
      actorId: args.uploader.id,
      action: versionNo === 1 ? 'document.uploaded' : 'document.version_uploaded',
      entityType: 'document',
      entityId: doc.id,
      meta: { versionNo, sha256: enc.sha256, originalName: v.filename }
    });
  }
  doc.currentVersionId = latestVersionId;
  await doc.save();
  return doc;
}

async function seed() {
  await connectDatabase();
  await initializeStorage();
  const reset = process.argv.includes('--reset');

  if (reset) {
    await Promise.all([CaseModel, DocumentModel, DocumentVersion, Share, AuditLog, AssetModel].map(M => (M as any).deleteMany({})));
    resetAuditQueueForTests();
    console.log('Cleared existing demo cases, documents, assets, and audit logs.');
  }

  const accounts = [
    { name: 'LexVault Admin', email: process.env.SEED_ADMIN_EMAIL ?? 'admin@lexvault.local', password: process.env.SEED_ADMIN_PASSWORD ?? 'Admin@LexVault2026!', role: 'admin' },
    { name: 'Investigating Officer', email: process.env.SEED_IO_EMAIL ?? 'io@lexvault.local', password: process.env.SEED_IO_PASSWORD ?? 'Officer@LexVault2026!', role: 'investigating_officer' },
    { name: 'Legal Officer', email: process.env.SEED_LEGAL_EMAIL ?? 'legal@lexvault.local', password: process.env.SEED_LEGAL_PASSWORD ?? 'Legal@LexVault2026!', role: 'legal_officer' },
    { name: 'Auditor', email: process.env.SEED_AUDITOR_EMAIL ?? 'auditor@lexvault.local', password: process.env.SEED_AUDITOR_PASSWORD ?? 'Audit@LexVault2026!', role: 'auditor' }
  ] as const;

  const userByRole: Record<string, any> = {};
  for (const account of accounts) {
    let user = await User.findOne({ email: account.email.toLowerCase() });
    if (!user) {
      user = await User.create({ name: account.name, email: account.email.toLowerCase(), passwordHash: await bcrypt.hash(account.password, 12), role: account.role, isActive: true });
      console.log(`Created ${account.role}: ${account.email}`);
    } else {
      console.log(`Kept existing account: ${account.email}`);
    }
    userByRole[account.role] = user;
  }

  if ((await CaseModel.countDocuments()) === 0) {
    const admin = userByRole.admin;
    const io = userByRole.investigating_officer;
    const legal = userByRole.legal_officer;

    const caseSpecs = [
      {
        title: 'Sector 12 Corporate Wire Fraud',
        caseNumber: 'LV-2026-001',
        firNumber: 'FIR/2026/0419',
        description: 'Multi-account corporate wire diversion and forged vendor invoice investigation.',
        confidentiality: 'restricted' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }, { userId: legal._id, caseRole: 'view', addedBy: io._id }, { userId: admin._id, caseRole: 'view', addedBy: io._id }]
      },
      {
        title: 'NH-48 Narcotics Interception',
        caseNumber: 'LV-2026-002',
        firNumber: 'FIR/2026/0512',
        description: 'Confidential highway seizure operation with protected informant records.',
        confidentiality: 'confidential' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }, { userId: admin._id, caseRole: 'view', addedBy: io._id }]
      },
      {
        title: 'Metro Jewellers Armed Robbery',
        caseNumber: 'LV-2026-003',
        firNumber: 'FIR/2026/0588',
        description: 'CCTV forensics, ballistic seizure, and bullion recovery from Sector 18.',
        confidentiality: 'restricted' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }, { userId: legal._id, caseRole: 'contribute', addedBy: io._id }]
      },
      {
        title: 'Cyber Phishing Syndicate — South Zone',
        caseNumber: 'LV-2026-004',
        firNumber: 'FIR/2026/0631',
        description: 'Cross-state SIM-box and banking trojan infrastructure takedown.',
        confidentiality: 'top_secret' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }]
      },
      {
        title: 'Municipal Tender Forgery Inquiry',
        caseNumber: 'LV-2026-005',
        firNumber: 'FIR/2026/0704',
        description: 'Public works procurement audit and falsified bank guarantee verification.',
        confidentiality: 'public' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }, { userId: legal._id, caseRole: 'contribute', addedBy: io._id }, { userId: admin._id, caseRole: 'view', addedBy: io._id }]
      },
      {
        title: '2008 Mumbai 26/11 Maritime & VoIP Intercept Archive',
        caseNumber: 'LV-2008-TS-006',
        firNumber: 'FIR/2008/MUM-2611',
        description: 'Historical Top Secret counter-terror archive: MV Kuber GPS tracklogs, Thuraya satphone CDRs, and encrypted VoIP handler intercepts.',
        confidentiality: 'top_secret' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }]
      }
    ];

    const cases: any[] = [];
    for (const spec of caseSpecs) {
      const created = await CaseModel.create({ ...spec, createdBy: io._id });
      await appendAudit({ actorId: io.id, action: 'case.created', entityType: 'case', entityId: created.id, meta: { caseNumber: created.caseNumber } });
      cases.push(created);
    }

    const [c1, c2, c3, c4, c5, c6] = cases;

    // Rich PDFs across all 5 cases
    const doc1 = await seedEncryptedDoc({
      caseDoc: c1, uploader: io, title: 'Initial FIR & Seizure Memo', firNumber: 'FIR/2026/0419',
      type: 'fir', tags: ['fir', 'wire-fraud', '2026'], confidentiality: 'restricted',
      versions: [
        {
          filename: 'FIR-2026-0419-v1.pdf', note: 'Initial signed FIR recorded at Sector 12 PS', scanStatus: 'clean',
          lines: [
            'Station: Sector 12 Economic Offences Wing | Date: 14 Nov 2026',
            'FIR No: FIR/2026/0419 | Sections: BNS 318(4), 336(3), IT Act 66D',
            'Complainant: Apex Logistics Pvt Ltd (CFO Rajesh Malhotra)',
            'Summary: Unauthorized SWIFT & NEFT diversion of INR 2.48 Cr across 4 shell accounts.',
            'Investigating Officer: Inspector A. Verma | Seal Verification: Recorded in LexVault.'
          ]
        },
        {
          filename: 'FIR-2026-0419-v2.pdf', note: 'Amended FIR with bank ledger & freeze order annexure', scanStatus: 'clean',
          lines: [
            'AMENDED FIRST INFORMATION REPORT — ANNEXURE B',
            'FIR No: FIR/2026/0419 | Case: LV-2026-001 | Version: 2',
            'Bank Freeze Order: Nodal Officer confirmed INR 1.12 Cr frozen in A/C #9928104.',
            'Forensic Hash Reference: Previous version v1 preserved immutably in MinIO.',
            'Next Action: Subpoena registrar records for shell entity Zenith TradeCorp.'
          ]
        }
      ]
    });

    await Share.create({ documentId: doc1._id, targetUserId: legal._id, permission: 'view', expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000), grantedBy: io._id });
    await appendAudit({ actorId: io.id, action: 'document.shared', entityType: 'document', entityId: doc1.id, meta: { targetUserId: legal.id, permission: 'view' } });

    await seedEncryptedDoc({
      caseDoc: c1, uploader: io, title: 'Suspect Ledger Statement', firNumber: 'FIR/2026/0419',
      type: 'witness_statement', tags: ['flagged', 'ledger', 'review'], confidentiality: 'restricted', status: 'under_review',
      versions: [{
        filename: 'suspicious-ledger.pdf', note: 'Submitted by defense counsel; flagged for Admin review', scanStatus: 'suspicious',
        lines: [
          'SUSPECT VENDOR LEDGER EXTRACT (UNDER REVIEW)',
          'Case: LV-2026-001 | Submitted By: Defense Counsel',
          'Discrepancy Note: Invoice #INV-8821 bears mismatched timestamp metadata.',
          'Advisory AI Notice: Simulated fraud detector flagged this file for manual review.',
          'Admin Action Required: Inspect metadata and mark reviewed or request original.'
        ]
      }]
    });

    await seedEncryptedDoc({
      caseDoc: c2, uploader: io, title: 'Informant Identity & Seizure Dossier', firNumber: 'FIR/2026/0512',
      type: 'other', tags: ['confidential', 'ndps', 'informant'], confidentiality: 'confidential',
      versions: [{
        filename: 'informant-dossier.pdf', note: 'Confidential seizure report (external AI skipped by policy)', scanStatus: 'not_scanned_policy',
        lines: [
          'CONFIDENTIAL NARCOTICS INTERCEPTION DOSSIER',
          'FIR No: FIR/2026/0512 | Location: NH-48 Toll Plaza Km 42',
          'Seizure: 18.4 kg contraband sealed in 6 tamper-evident evidence pouches.',
          'Policy Guard: Confidential document excluded from external AI scanning.'
        ]
      }]
    });

    await seedEncryptedDoc({
      caseDoc: c3, uploader: io, title: 'Ballistics & CCTV Frame Analysis', firNumber: 'FIR/2026/0588',
      type: 'evidence_photo', tags: ['robbery', 'cctv', 'ballistics'], confidentiality: 'restricted',
      versions: [{
        filename: 'metro-jewellers-forensics.pdf', note: 'Forensic lab preliminary report', scanStatus: 'clean',
        lines: [
          'STATE FORENSIC SCIENCE LABORATORY — PRELIMINARY REPORT',
          'Case: LV-2026-003 | FIR/2026/0588 | Metro Jewellers Sector 18',
          'Exhibit A: 9mm spent cartridge casing recovered near vault door.',
          'Exhibit B: Enhanced CCTV frames showing getaway vehicle plate MH-12-TR-4409.'
        ]
      }]
    });

    await seedEncryptedDoc({
      caseDoc: c3, uploader: legal, title: 'Bail Opposition Filing — Sessions Court', firNumber: 'FIR/2026/0588',
      type: 'court_filing', tags: ['court', 'bail', 'prosecution'], confidentiality: 'restricted',
      versions: [{
        filename: 'bail-opposition-lv-003.pdf', note: 'Filed by Legal Officer before Sessions Judge', scanStatus: 'clean',
        lines: [
          'IN THE COURT OF THE SESSIONS JUDGE — BAIL OPPOSITION',
          'Case: LV-2026-003 | FIR/2026/0588 | State vs. Vikram S. & Ors.',
          'Grounds: Recovery of stolen bullion in progress; flight risk and witness intimidation.',
          'Submitted By: Legal Officer | Integrity Hash Verified.'
        ]
      }]
    });

    await seedEncryptedDoc({
      caseDoc: c4, uploader: io, title: 'SIM-Box Network Topology (Top Secret)', firNumber: 'FIR/2026/0631',
      type: 'fir', tags: ['cyber', 'top-secret', 'telecom'], confidentiality: 'top_secret',
      versions: [{
        filename: 'simbox-topology.pdf', note: 'Top Secret operational intelligence', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET — CYBER SYNDICATE INFRASTRUCTURE MAP',
          'Case: LV-2026-004 | FIR/2026/0631',
          'Access Gate: Restricted strictly to Case Managers or explicit document shares.',
          'Nodes Identified: 3 VoIP gateways, 142 IMEI-cloned modems seized.'
        ]
      }]
    });

    await seedEncryptedDoc({
      caseDoc: c5, uploader: io, title: 'Public Works Tender Audit Memo', firNumber: 'FIR/2026/0704',
      type: 'fir', tags: ['tender', 'forgery', 'audit'], confidentiality: 'public',
      versions: [{
        filename: 'municipal-tender-audit.pdf', note: 'Initial complaint & bank guarantee verification', scanStatus: 'clean',
        lines: [
          'MUNICIPAL TENDER FORGERY INQUIRY — AUDIT MEMORANDUM',
          'Case: LV-2026-005 | FIR/2026/0704',
          'Finding: Bank Guarantee #BG-2026-7712 disowned by issuing branch.',
          'Status: Open for Legal Officer review and prosecution sanction.'
        ]
      }]
    });

    await seedEncryptedDoc({
      caseDoc: c6, uploader: io, title: 'MV Kuber GPS & Maritime Tracklog Dossier', firNumber: 'FIR/2008/MUM-2611',
      type: 'fir', tags: ['26/11', 'top-secret', 'maritime', 'gps'], confidentiality: 'top_secret',
      versions: [{
        filename: 'mv-kuber-gps-forensics.pdf', note: 'Declassified historical forensic GPS extraction from seized fishing trawler MV Kuber', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET ARCHIVE — 2008 MUMBAI MARITIME INCURSION (CASE LV-2008-TS-006)',
          'FIR Reference: FIR/2008/MUM-2611 | Unit: Anti-Terrorism Squad / National Investigation Agency',
          'Exhibit M-04: Garmin GPSmap 72 handheld receiver recovered aboard hijacked trawler MV Kuber off Porbandar.',
          'Tracklog Findings: Departure coordinates recorded near Karachi harbor (22 Nov 2008); waypoint lock at 4 nautical miles off Badhwar Park, Colaba (26 Nov 2008, 20:10 IST).',
          'Corroboration: Satellite phone call detail records (Thuraya #88216-2114-XXXX) matched handler control nodes during coastal approach.',
          'Security Classification: TOP SECRET. External AI scanning disabled by policy; accessible strictly to Case Managers.'
        ]
      }]
    });

    await seedEncryptedDoc({
      caseDoc: c6, uploader: io, title: 'Encrypted VoIP & SatPhone Intercept Transcript', firNumber: 'FIR/2008/MUM-2611',
      type: 'witness_statement', tags: ['26/11', 'voip', 'intercept', 'top-secret'], confidentiality: 'top_secret',
      versions: [{
        filename: 'voip-handler-intercepts.pdf', note: 'Voice-print & SIP metadata correlation report', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET SIGNAL INTELLIGENCE REPORT — CALLPHONEX VOIP & THURAYA INTERCEPTS',
          'Case: LV-2008-TS-006 | Date of Events: 26-29 Nov 2008 | Archival Record',
          'Technical Summary: Handlers utilized Austrian/US-routed SIP trunks (Callphonex) funded via Western Union remittances to communicate with operatives at Taj Mahal Palace, Oberoi Trident, and Nariman House.',
          'Evidentiary Value: Live audio intercepts and voice-sample spectrograms admitted during trial proceedings; original bit-stream archived with SHA-256 verification.',
          'Chain of Custody: Stored encrypted with AES-256-GCM per-version data key.'
        ]
      }]
    });

    // 8 Realistic Police Assets across cases & station pool
    const assetSpecs = [
      {
        assetTag: 'AST-2026-001', name: 'Seized MacBook Pro 16" (Suspect #1)', category: 'digital_device',
        serialNumber: 'C02YM123JGH5', caseId: c1._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Cyber Forensics Lab', location: 'Faraday Cage B-04',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Central Evidence Locker', location: 'Intake Desk', condition: 'good', notes: 'Sealed in anti-static evidence bag #8841' },
          { eventType: 'transferred', actorId: io._id, fromOfficerId: io._id, toOfficerId: io._id, fromDepartment: 'Central Evidence Locker', toDepartment: 'Cyber Forensics Lab', location: 'Faraday Cage B-04', condition: 'good', notes: 'Transferred for bit-stream disk imaging' }
        ]
      },
      {
        assetTag: 'AST-2026-004', name: '9mm Service Pistol (Exhibit E-1)', category: 'firearm',
        serialNumber: 'GLK-19-884120', caseId: c3._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Ballistics Division', location: 'Armory Safe S-02',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Central Evidence Locker', location: 'Armory Intake', condition: 'good', notes: 'Chamber cleared and tagged at crime scene' },
          { eventType: 'transferred', actorId: io._id, fromOfficerId: io._id, toOfficerId: io._id, fromDepartment: 'Central Evidence Locker', toDepartment: 'Ballistics Division', location: 'Armory Safe S-02', condition: 'good', notes: 'Submitted for firing-pin comparison' }
        ]
      },
      {
        assetTag: 'AST-2026-007', name: 'Seized Gold Bullion Pouch (1.4 kg)', category: 'seized_evidence',
        serialNumber: 'SEAL-MJ-2026-09', caseId: c3._id, status: 'registered', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Central Evidence Locker', location: 'High-Value Vault V-01',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Central Evidence Locker', location: 'High-Value Vault V-01', condition: 'good', notes: 'Weighed and sealed in presence of two panchas' }
        ]
      },
      {
        assetTag: 'AST-2026-011', name: 'Encrypted SatPhone & SIM-Box Rack', category: 'digital_device',
        serialNumber: 'IRID-9575-4410', caseId: c4._id, status: 'assigned', condition: 'fair',
        currentCustodianId: io._id, currentDepartment: 'Signals Intelligence Unit', location: 'Lab Room 402',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Signals Intelligence Unit', location: 'Lab Room 402', condition: 'fair', notes: 'Power-isolated; IMEI logs queued for extraction' }
        ]
      },
      {
        assetTag: 'AST-2026-014', name: 'Patrol Bodycam Unit #14', category: 'bodycam',
        serialNumber: 'AXON-BC-44910', caseId: null, status: 'registered', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Central Evidence Locker', location: 'Armory Rack 2',
        history: [
          { eventType: 'registered', actorId: admin._id, toOfficerId: io._id, toDepartment: 'Central Evidence Locker', location: 'Armory Rack 2', condition: 'good', notes: 'Quarterly firmware & battery check passed' }
        ]
      },
      {
        assetTag: 'AST-2026-019', name: 'Motorola APX 6000 Tactical Radio', category: 'radio',
        serialNumber: 'MOT-APX-77321', caseId: null, status: 'in_maintenance', condition: 'needs_repair',
        currentCustodianId: null, currentDepartment: 'Comms Workshop', location: 'Bench 3',
        history: [
          { eventType: 'registered', actorId: admin._id, toDepartment: 'Central Evidence Locker', location: 'Comms Locker', condition: 'good', notes: 'Issued to Sector 12 patrol unit' },
          { eventType: 'maintenance', actorId: admin._id, toDepartment: 'Comms Workshop', location: 'Bench 3', condition: 'needs_repair', notes: 'Antenna connector intermittent; sent for RF calibration' }
        ]
      },
      {
        assetTag: 'AST-2026-022', name: 'Interceptor SUV — Unit Delta-4', category: 'vehicle',
        serialNumber: 'VIN-MA1TA2XM2R2', caseId: c2._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Highway Patrol Wing', location: 'Bay 06',
        history: [
          { eventType: 'registered', actorId: admin._id, toOfficerId: io._id, toDepartment: 'Highway Patrol Wing', location: 'Bay 06', condition: 'good', notes: 'Assigned for NH-48 narcotics interception detail' },
          { eventType: 'inspection', actorId: io._id, toDepartment: 'Highway Patrol Wing', location: 'Bay 06', condition: 'good', notes: 'Pre-deployment dashcam and GPS seal verified' }
        ]
      },
      {
        assetTag: 'AST-2026-025', name: 'Original Tender Dossier & Bank Stamp', category: 'seized_evidence',
        serialNumber: 'DOC-SEAL-704', caseId: c5._id, status: 'returned', condition: 'good',
        currentCustodianId: null, currentDepartment: 'Central Evidence Locker', location: 'Archive Shelf A-11',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Central Evidence Locker', location: 'Intake Desk', condition: 'good', notes: 'Seized from Municipal Procurement Office' },
          { eventType: 'returned', actorId: io._id, toDepartment: 'Central Evidence Locker', location: 'Archive Shelf A-11', condition: 'good', notes: 'Returned to central vault after high-res scanning' }
        ]
      },
      {
        assetTag: 'AST-2008-TS-01', name: 'Seized Thuraya Satellite Phone (MV Kuber)', category: 'digital_device',
        serialNumber: 'THURAYA-SG2520-08', caseId: c6._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Counter-Terror Forensics Vault', location: 'Top Secret Safe TS-01',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Central Evidence Locker', location: 'Mumbai ATS Intake', condition: 'good', notes: 'Recovered from MV Kuber wheelhouse; SIM & CDRs preserved' },
          { eventType: 'transferred', actorId: io._id, fromOfficerId: io._id, toOfficerId: io._id, fromDepartment: 'Central Evidence Locker', toDepartment: 'Counter-Terror Forensics Vault', location: 'Top Secret Safe TS-01', condition: 'good', notes: 'Archived under Top Secret evidentiary seal' }
        ]
      },
      {
        assetTag: 'AST-2008-TS-02', name: 'Garmin GPSmap 72 Handheld Receiver (Exhibit M-04)', category: 'digital_device',
        serialNumber: 'GRM-72-261108', caseId: c6._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Counter-Terror Forensics Vault', location: 'Top Secret Safe TS-02',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Counter-Terror Forensics Vault', location: 'Top Secret Safe TS-02', condition: 'good', notes: 'Contains preserved Karachi-to-Colaba maritime waypoints' }
        ]
      }
    ] as const;

    for (const item of assetSpecs) {
      const asset = await AssetModel.create({
        assetTag: item.assetTag,
        name: item.name,
        category: item.category,
        serialNumber: item.serialNumber,
        caseId: item.caseId,
        qrToken: randomToken(18),
        status: item.status,
        condition: item.condition,
        currentCustodianId: item.currentCustodianId,
        currentDepartment: item.currentDepartment,
        location: item.location,
        createdBy: io._id,
        custodyHistory: item.history
      });
      await appendAudit({ actorId: io.id, action: 'asset.registered', entityType: 'asset', entityId: asset.id, meta: { assetTag: asset.assetTag, category: asset.category } });
    }

    console.log('Seeded 5 cases, 7 multi-line encrypted PDFs, and 8 police assets.');
  }

  console.log('LexVault demo environment is ready.');
  process.exit(0);
}

seed().catch(error => { console.error(error); process.exit(1); });
