import bcrypt from 'bcryptjs';
import { connectDatabase } from './db';
import { AssetModel, AuditLog, CaseModel, DocumentModel, DocumentVersion, Share, User } from './models';
import { appendAudit, resetAuditQueueForTests } from './services/audit';
import { initializeStorage, putEncryptedObject } from './services/storage';
import { encryptFile, randomToken } from './utils/crypto';

/** Builds a formatted, multi-section official PDF document with header, dividers, wrapped paragraphs, and sign-off. */
function makeRichPdf(args: {
  title: string;
  classification: string;
  caseNumber: string;
  firNumber: string;
  docType: string;
  filename: string;
  versionNo: number;
  note: string;
  lines: string[];
}): Buffer {
  const esc = (s: string) => s.replace(/[^\x20-\x7e]/g, '-').replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
  const wrap = (text: string, max = 84): string[] => {
    if (text.length <= max) return [text];
    const words = text.split(' ');
    const out: string[] = [];
    let cur = '';
    for (const w of words) {
      if ((cur + ' ' + w).trim().length > max) { out.push(cur.trim()); cur = w; }
      else cur = (cur + ' ' + w).trim();
    }
    if (cur) out.push(cur);
    return out;
  };

  const cls = args.classification.toUpperCase().replace(/_/g, ' ');
  const cmds: string[] = [
    // Outer page border & header banner
    '0.15 0.22 0.35 RG 1 w 34 38 544 720 re S',
    '0.10 0.16 0.28 rg 34 708 544 50 re f',
    'BT',
    '/F2 12 Tf 0.95 0.97 1 rg 48 736 Td',
    `(${esc(args.title)}) Tj`,
    '/F1 8 Tf 0.72 0.82 0.95 rg 0 -15 Td',
    `(${esc(`CLASSIFICATION: ${cls}  |  CASE: ${args.caseNumber}  |  FIR: ${args.firNumber}  |  VER: v${args.versionNo}`)}) Tj`,
    'ET',
    // Metadata block
    '0.85 0.88 0.93 RG 0.6 w 48 692 m 564 692 l S',
    'BT',
    '/F2 9 Tf 0.12 0.16 0.24 rg 48 676 Td',
    `(${esc(`DOCUMENT RECORD: ${args.filename}    |    CATEGORY: ${args.docType.toUpperCase().replace(/_/g, ' ')}`)}) Tj`,
    '/F1 9 Tf 0.28 0.33 0.42 rg 0 -14 Td',
    `(${esc(`FILING NOTE: ${args.note}`)}) Tj`,
    'ET',
    '0.85 0.88 0.93 RG 0.6 w 48 652 m 564 652 l S',
    'BT',
    '/F2 10 Tf 0.08 0.12 0.20 rg 48 634 Td',
    '(1. EVIDENTIARY & FORENSIC RECORD) Tj',
    '/F1 9.5 Tf 0.15 0.18 0.25 rg 0 -18 Td'
  ];

  let y = 616;
  const bodyLines = args.lines.flatMap(l => [...wrap(l, 86), '']);
  bodyLines.push(
    '--------------------------------------------------------------------------------------',
    '2. CUSTODY, INTEGRITY & ACCESS GOVERNANCE',
    `Access Policy: Enforced server-side for ${cls} records. Unauthorized reads denied (403).`,
    'Cryptographic Protection: Encrypted at rest via AES-256-GCM (unique per-version DEK).',
    'Integrity Guarantee: Plaintext SHA-256 digest verified before every download or preview.',
    '--------------------------------------------------------------------------------------',
    '3. OFFICER CERTIFICATION & ARCHIVAL SIGN-OFF',
    'Submitted By: Investigating / Legal Officer (Authenticated Session) | Seal: VERIFIED',
    'NOTICE: Illustrative demo data with fictionalized records for demonstration only.'
  );

  for (const line of bodyLines) {
    if (y < 68) break;
    if (line === '') {
      cmds.push('0 -8 Td');
      y -= 8;
    } else {
      cmds.push(`(${esc(line)}) Tj`, '0 -14 Td');
      y -= 14;
    }
  }
  cmds.push('ET');

  const stream = cmds.join('\n');
  const objs = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> >>\nendobj\n',
    `4 0 obj\n<< /Length ${Buffer.byteLength(stream, 'utf8')} >>\nstream\n${stream}\nendstream\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n'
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
    const pdf = makeRichPdf({
      title: args.title,
      classification: args.confidentiality,
      caseNumber: args.caseDoc.caseNumber,
      firNumber: args.firNumber,
      docType: args.type,
      filename: v.filename,
      versionNo,
      note: v.note,
      lines: v.lines
    });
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
    console.log('Cleared existing cases, documents, assets, and audit logs.');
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
        title: '2008 Mumbai 26/11 Coordinated Terror & Maritime Incursion',
        caseNumber: 'LV-2008-MUM-001',
        firNumber: 'FIR/2008/COL-238',
        description: 'Landmark 26/11 investigation covering MV Kuber GPS tracklogs, Thuraya satphone CDRs, Callphonex VoIP handler intercepts, ballistics, and Supreme Court proceedings.',
        confidentiality: 'restricted' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }, { userId: legal._id, caseRole: 'contribute', addedBy: io._id }, { userId: admin._id, caseRole: 'view', addedBy: io._id }]
      },
      {
        title: '2018 PNB $1.8B SWIFT LoU Cross-Border Fraud',
        caseNumber: 'LV-2018-CBI-002',
        firNumber: 'FIR/2018/CBI-BSFC-01',
        description: 'Unauthorized SWIFT MT700/MT799 Letters of Undertaking at PNB Brady House branch, multi-jurisdiction asset tracing, and Interpol Red Notice filings.',
        confidentiality: 'confidential' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }, { userId: admin._id, caseRole: 'view', addedBy: io._id }]
      },
      {
        title: '1993 Bombay Serial Blasts — RDX Smuggling & TADA Archive',
        caseNumber: 'LV-1993-TS-003',
        firNumber: 'FIR/1993/DCBCID-14',
        description: 'Top Secret historical archive: Shekhadi coastal RDX landing panchnama, explosive residue forensics, and TADA Special Court evidentiary record.',
        confidentiality: 'top_secret' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }]
      },
      {
        title: '2012 Delhi Bus Assault — Fast-Track DNA & Forensic Record',
        caseNumber: 'LV-2012-DEL-004',
        firNumber: 'FIR/2012/VV-413',
        description: 'Vasant Vihar PS landmark prosecution: forensic DNA profiling, dental odontology, highway CCTV bus-route reconstruction, and appellate records.',
        confidentiality: 'restricted' as const,
        members: [{ userId: io._id, caseRole: 'manage', addedBy: io._id }, { userId: legal._id, caseRole: 'view', addedBy: io._id }, { userId: admin._id, caseRole: 'view', addedBy: io._id }]
      },
      {
        title: '2016 Bangladesh Bank $81M SWIFT Cyber Heist (MLAT)',
        caseNumber: 'LV-2016-TS-005',
        firNumber: 'FIR/2016/CYBER-INT-09',
        description: 'Top Secret cross-border cyber intrusion archive: SWIFT Alliance Access binary patching, printer suppression logs, and Manila casino wire-tracing.',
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

    const [c1, c2, c3, c4, c5] = cases;

    // CASE 1 (2008 Mumbai 26/11): 24 REALISTIC DOCUMENTS
    const doc1 = await seedEncryptedDoc({
      caseDoc: c1, uploader: io, title: 'Initial FIR No. 238/2008 — Colaba Police Station', firNumber: 'FIR/2008/COL-238',
      type: 'fir', tags: ['26/11', 'fir', 'colaba', 'mumbai'], confidentiality: 'restricted',
      versions: [
        {
          filename: 'FIR-238-2008-Colaba-v1.pdf', note: 'Original FIR registered on 27 Nov 2008', scanStatus: 'clean',
          lines: [
            'FIRST INFORMATION REPORT — COLABA POLICE STATION, MUMBAI',
            'FIR No: 238/2008 | Date: 27 Nov 2008 | Jurisdiction: South Mumbai',
            'Sections: IPC 302, 307, 120B, 121, Arms Act 25/27, Explosives Act, UAPA 16/18',
            'Incident Summary: Coordinated armed assaults across Leopold Cafe, Taj Mahal Palace, CST Terminus, Oberoi Trident, Cama Hospital, and Nariman House.',
            'Investigating Agency: Mumbai Police Crime Branch / Maharashtra ATS.'
          ]
        },
        {
          filename: 'FIR-238-2008-Colaba-v2.pdf', note: 'Consolidated supplementary FIR with maritime entry details', scanStatus: 'clean',
          lines: [
            'SUPPLEMENTARY FIR — MARITIME INCURSION & CONSPIRACY SECTIONS',
            'FIR No: 238/2008 | Version 2 | Consolidated Crime Branch File',
            'Update: Added hijacking of Indian fishing trawler MV Kuber off Gujarat coast and murder of vessel navigator Amarsinh Solanki.',
            'Integrity: Version 1 retained immutably in encrypted object storage.'
          ]
        }
      ]
    });

    await Share.create({ documentId: doc1._id, targetUserId: legal._id, permission: 'view', expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000), grantedBy: io._id });
    await appendAudit({ actorId: io.id, action: 'document.shared', entityType: 'document', entityId: doc1.id, meta: { targetUserId: legal.id, permission: 'view' } });

    const case1Docs: Array<{
      title: string; type: 'fir' | 'witness_statement' | 'court_filing' | 'evidence_photo' | 'other';
      tags: string[]; conf: 'restricted' | 'confidential' | 'top_secret'; status?: 'active' | 'under_review';
      filename: string; note: string; scanStatus: 'clean' | 'suspicious' | 'not_scanned_policy'; lines: string[]; uploader?: any;
    }> = [
      {
        title: 'MV Kuber GPSmap 72 Tracklog & Waypoint Extraction', type: 'other', tags: ['mv-kuber', 'gps', 'maritime'], conf: 'top_secret',
        filename: 'mv-kuber-gps-tracklog.pdf', note: 'Forensic extraction from Garmin GPSmap 72', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET FORENSIC REPORT — GARMIN GPSMAP 72 (EXHIBIT M-04)',
          'Vessel: MV Kuber (Reg: POR-1174) | Recovered: 27 Nov 2008 off Mumbai Harbor',
          'Waypoint 01: Departure logged near Karachi coastal waters (22 Nov 2008).',
          'Waypoint 14: Vessel hijacked mid-sea; 4 crew members neutralized; navigator retained until Mumbai approach.',
          'Waypoint 28: Final anchor/dinghy launch 4 nautical miles off Badhwar Park, Colaba (26 Nov 2008, 20:10 IST).'
        ]
      },
      {
        title: 'Thuraya Satellite Phone CDR (#88216-2114-XXXX)', type: 'other', tags: ['thuraya', 'satphone', 'cdr'], conf: 'confidential',
        filename: 'thuraya-satphone-cdr.pdf', note: 'Call detail records & tower triangulation', scanStatus: 'not_scanned_policy',
        lines: [
          'CONFIDENTIAL TELECOM INTERCEPT — THURAYA SG-2520 CDR LOG',
          'Handset IMEI recovered from MV Kuber wheelhouse.',
          'Findings: 5 outgoing calls placed to Pakistani handler numbers between 23 Nov and 26 Nov 2008.',
          'Cross-reference: Call timestamps align with GPS waypoint progression along Gujarat-Maharashtra coast.'
        ]
      },
      {
        title: 'Callphonex VoIP SIP Trunk & Western Union Trail', type: 'other', tags: ['voip', 'callphonex', 'financial'], conf: 'confidential',
        filename: 'callphonex-voip-trail.pdf', note: 'SIP metadata & remittance correlation', scanStatus: 'not_scanned_policy',
        lines: [
          'CONFIDENTIAL FINANCIAL & TELECOM CORRELATION REPORT',
          'Provider: Callphonex VoIP (New Jersey / Austria-routed SIP trunks).',
          'Findings: Handlers used prepaid VoIP accounts funded via Western Union remittances from Brescia, Italy and Barcelona.',
          'Live audio intercepts recorded real-time tactical directions during the 60-hour siege.'
        ]
      },
      {
        title: 'Leopold Cafe & CST Station Ballistics Report', type: 'evidence_photo', tags: ['ballistics', 'cst', 'leopold'], conf: 'restricted',
        filename: 'ballistics-cst-leopold.pdf', note: 'Spent 7.62x39mm cartridge & firearm matching', scanStatus: 'clean',
        lines: [
          'STATE FORENSIC SCIENCE LABORATORY — BALLISTICS DIVISION',
          'Exhibits: 184 spent 7.62x39mm AK-47 casings collected at CST Terminus & Leopold Cafe.',
          'Result: Striation and firing-pin impressions match the two AK-47 rifles recovered at Girgaum Chowpatty.'
        ]
      },
      {
        title: 'Taj Mahal Palace Hotel — Scene Panchnama', type: 'other', tags: ['taj', 'panchnama', 'scene'], conf: 'restricted',
        filename: 'taj-palace-panchnama.pdf', note: 'Crime scene survey & structural damage log', scanStatus: 'clean',
        lines: [
          'CRIME SCENE PANCHNAMA — TAJ MAHAL PALACE & TOWER, APOLLO BUNDER',
          'Date of Survey: 29-30 Nov 2008 (Post-NSG Clearance)',
          'Documented: Heritage Wing dome fire impact, 6th-floor corridor breaches, and 8kg RDX IED defused near main lobby.'
        ]
      },
      {
        title: 'Oberoi Trident — Hostage Rescue & Explosive Residue', type: 'other', tags: ['oberoi', 'trident', 'ied'], conf: 'restricted',
        filename: 'oberoi-trident-forensics.pdf', note: 'RDX & PETN swab analysis', scanStatus: 'clean',
        lines: [
          'EXPLOSIVE TRACE & RESIDUE REPORT — OBEROI TRIDENT, NARIMAN POINT',
          'Swab Samples: Tiffin & Kandahar restaurant dining areas + 18th floor suites.',
          'Chemical Analysis: Positive for RDX/PETN composite and shrapnel ball bearings.'
        ]
      },
      {
        title: 'Nariman House (Chabad) — IED & Sniper Sweep Log', type: 'other', tags: ['nariman-house', 'nsg', 'ied'], conf: 'restricted',
        filename: 'nariman-house-sweep.pdf', note: 'Post-operation ordnance disposal log', scanStatus: 'clean',
        lines: [
          'ORDNANCE CLEARANCE REPORT — NARIMAN HOUSE, COLABA',
          'Recovered: Unexploded Chinese-origin Type-86 hand grenades, timer circuits, and tactical pouches.',
          'All ordnance rendered safe by BDDS (Bomb Detection & Disposal Squad).'
        ]
      },
      {
        title: 'Cama Hospital Ambush — Eyewitness Statement', type: 'witness_statement', tags: ['cama-hospital', 'witness'], conf: 'restricted',
        filename: 'cama-ambush-witness.pdf', note: 'Recorded statement of surviving police constable', scanStatus: 'clean',
        lines: [
          'WITNESS STATEMENT UNDER SECTION 161 CrPC',
          'Location: Cama & Albless Hospital Lane -> Rang Bhavan -> Metro Junction.',
          'Testimony: Detailed sequence of ambush on ATS Chief Hemant Karkare, ACP Ashok Kamte, and Inspector Vijay Salaskar, followed by hijacking of police Qualis.'
        ]
      },
      {
        title: 'Girgaum Chowpatty Intercept & Arrest Memo', type: 'fir', tags: ['chowpatty', 'arrest', 'tukaram-omble'], conf: 'restricted',
        filename: 'girgaum-chowpatty-arrest.pdf', note: 'Live capture of Ajmal Kasab & Skoda Laura seizure', scanStatus: 'clean',
        lines: [
          'ARREST & SEIZURE MEMORANDUM — GIRGAUM CHOWPATTY NAKA-BANDI',
          'Time: 27 Nov 2008, 00:30 IST | Vehicle: Hijacked Silver Skoda Laura (MH-01-PA-2805)',
          'Action: ASI Tukaram Omble immobilized primary assailant Ajmal Kasab despite fatal AK-47 gunfire, enabling live capture for interrogation.'
        ]
      },
      {
        title: 'Inflatable Dinghy & Yamaha Outboard Seizure', type: 'other', tags: ['dinghy', 'badhwar-park', 'seizure'], conf: 'restricted',
        filename: 'dinghy-yamaha-seizure.pdf', note: 'Badhwar Park landing craft inventory', scanStatus: 'clean',
        lines: [
          'MARITIME SEIZURE INVENTORY — BADHWAR PARK FISHERMAN COLONY',
          'Item: Black inflatable rubber dinghy with Yamaha 40HP outboard motor + empty fuel jerrycans.',
          'Forensics: Paint transfer and serial numbers traced to Karachi marine supply.'
        ]
      },
      {
        title: 'Rucksack #03 — AK-47, Magazines & Grenade Lot', type: 'evidence_photo', tags: ['weapons', 'rucksack', 'forensics'], conf: 'restricted',
        filename: 'rucksack-03-weapons-lot.pdf', note: 'Serial numbers & manufacturer markings', scanStatus: 'clean',
        lines: [
          'ARMS & AMMUNITION EXAMINATION — RUCKSACK EXHIBIT #03',
          'Contents: 7.62mm assault rifle, 7 loaded magazines, 9mm pistol, dry fruits, and 9V battery-wired IED.',
          'Markings: Ordinance factory lot numbers catalogued for international tracing.'
        ]
      },
      {
        title: 'DNA Profile & Autopsy Summary — 9 Operatives', type: 'other', tags: ['dna', 'autopsy', 'forensics'], conf: 'confidential',
        filename: 'dna-autopsy-operatives.pdf', note: 'Kalina FSL DNA profiling report', scanStatus: 'not_scanned_policy',
        lines: [
          'CONFIDENTIAL FORENSIC DNA & AUTOPSY COMPENDIUM',
          'Lab: Forensic Science Laboratory (FSL), Kalina, Mumbai.',
          'Summary: Blood samples, dental charts, and STR DNA profiles preserved for all 9 neutralized assailants.'
        ]
      },
      {
        title: 'NSG Operation Black Tornado — Clearance Log', type: 'other', tags: ['nsg', 'black-tornado', 'top-secret'], conf: 'top_secret',
        filename: 'nsg-black-tornado-log.pdf', note: '51 SAG tactical clearance timeline', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET — 51 SPECIAL ACTION GROUP (NSG) OPERATIONAL LOG',
          'Duration: 27 Nov 2008 07:00 IST to 29 Nov 2008 08:30 IST.',
          'Summary: Room-by-room hostage evacuation and neutralization across Taj, Oberoi, and Nariman House.'
        ]
      },
      {
        title: 'Interpol Red Notice & Cross-Border MLAT Request', type: 'court_filing', tags: ['interpol', 'mlat', 'extradition'], conf: 'restricted',
        filename: 'interpol-mlat-dossier.pdf', note: 'Mutual Legal Assistance Treaty submission', scanStatus: 'clean', uploader: legal,
        lines: [
          'MUTUAL LEGAL ASSISTANCE TREATY (MLAT) & INTERPOL DOSSIER',
          'Filed Through: Ministry of External Affairs & Central Bureau of Investigation.',
          'Purpose: Obtain subscriber records, voice samples, and financial trail from USA, Italy, Austria, and Pakistan.'
        ]
      },
      {
        title: 'FBI Technical Assistance — VoIP & IMEI Report', type: 'other', tags: ['fbi', 'voip', 'imei'], conf: 'confidential',
        filename: 'fbi-voip-imei-report.pdf', note: 'Joint digital forensics corroboration', scanStatus: 'not_scanned_policy',
        lines: [
          'CONFIDENTIAL JOINT DIGITAL FORENSICS REPORT — FBI / MUMBAI CRIME BRANCH',
          'Scope: Independent imaging of Garmin GPSmap 72, Thuraya handset, and Callphonex SIP logs.',
          'Conclusion: Confirmed unbroken timestamps from Karachi launch to Mumbai landing.'
        ]
      },
      {
        title: 'Special Court Arthur Road — Chargesheet Vol. I', type: 'court_filing', tags: ['chargesheet', 'arthur-road', 'trial'], conf: 'restricted',
        filename: 'chargesheet-vol1-summary.pdf', note: '11,000-page chargesheet filed Feb 2009', scanStatus: 'clean', uploader: legal,
        lines: [
          'IN THE SPECIAL COURT AT ARTHUR ROAD JAIL, MUMBAI',
          'Case: State of Maharashtra vs. Mohammed Ajmal Amir Kasab & Ors.',
          'Filed: 25 Feb 2009 | Witnesses Listed: 610+ | Exhibits: 1,200+ physical & digital records.',
          'Charges: Waging war against India (IPC 121), Murder (IPC 302), Conspiracy (120B), UAPA.'
        ]
      },
      {
        title: 'Section 65B Electronic Evidence Certificate', type: 'court_filing', tags: ['65b', 'evidence', 'cctv'], conf: 'restricted',
        filename: 'section-65b-certificate.pdf', note: 'Statutory certification for CST CCTV & CDRs', scanStatus: 'clean', uploader: legal,
        lines: [
          'STATUTORY CERTIFICATE UNDER SECTION 65B, INDIAN EVIDENCE ACT, 1872',
          'Covers: CST Terminus CCTV footage, Oberoi lobby cameras, and telecom CDR extracts.',
          'Hash Verification: Original optical media SHA-256 digests recorded in trial exhibits.'
        ]
      },
      {
        title: 'Supplementary Witness — MV Kuber Crew Inquiry', type: 'witness_statement', tags: ['mv-kuber', 'porbandar', 'witness'], conf: 'restricted',
        filename: 'mv-kuber-crew-inquiry.pdf', note: 'Porbandar vessel owner & harbor departure log', scanStatus: 'clean',
        lines: [
          'STATEMENT OF MV KUBER OWNER (HARBOR DEPARTURE RECORD)',
          'Location: Porbandar Fisheries Harbor, Gujarat.',
          'Details: Confirmed MV Kuber departed for routine fishing trip on 13 Nov 2008 with 5 crew; last radio contact lost on 22 Nov 2008.'
        ]
      },
      {
        title: 'Suspect Call-Back Audio Spectrogram (Flagged)', type: 'witness_statement', tags: ['flagged', 'audio', 'review'], conf: 'restricted', status: 'under_review',
        filename: 'suspicious-audio-spectrogram.pdf', note: 'Flagged by simulated AI scan for Admin review', scanStatus: 'suspicious',
        lines: [
          'VOICE SPECTROGRAM EXHIBIT — FLAGGED FOR ADMIN REVIEW',
          'Note: Simulated fraud-detection provider flagged anomalous metadata header on this upload.',
          'Action: Admin must inspect provenance and mark reviewed before trial tender.'
        ]
      },
      {
        title: 'Coastal Radar & AIS Gap Analysis (22-26 Nov 2008)', type: 'other', tags: ['coastal', 'radar', 'ais'], conf: 'restricted',
        filename: 'coastal-radar-ais-gap.pdf', note: 'Indian Coast Guard & Navy post-incident review', scanStatus: 'clean',
        lines: [
          'COASTAL SURVEILLANCE & AIS TRANSPONDER GAP ANALYSIS',
          'Findings: Fishing trawlers under 20m lacked mandatory AIS transponders in 2008, enabling stealth approach.',
          'Recommendation: Mandatory biometric ID and coastal radar chain instituted post-26/11.'
        ]
      },
      {
        title: 'Bombay High Court — Death Reference Confirmation', type: 'court_filing', tags: ['high-court', 'judgment', '2011'], conf: 'restricted',
        filename: 'bombay-hc-confirmation-2011.pdf', note: '21 Feb 2011 Division Bench judgment summary', scanStatus: 'clean', uploader: legal,
        lines: [
          'IN THE HIGH COURT OF JUDICATURE AT BOMBAY',
          'Confirmation Case No. 2 of 2010 | Decided: 21 Feb 2011',
          'Order: Upheld conviction and capital sentence; affirmed admissibility of CCTV, GPS, and VoIP evidence.'
        ]
      },
      {
        title: 'Supreme Court of India — Criminal Appeal Record', type: 'court_filing', tags: ['supreme-court', 'appeal', '2012'], conf: 'restricted',
        filename: 'supreme-court-appeal-2012.pdf', note: '29 Aug 2012 final appellate dismissal', scanStatus: 'clean', uploader: legal,
        lines: [
          'IN THE SUPREME COURT OF INDIA — CRIMINAL APPELLATE JURISDICTION',
          'Criminal Appeal Nos. 1899-1900 of 2011 | Decided: 29 Aug 2012',
          'Judgment: Appeal dismissed; confirmed fair trial standards and evidentiary chain of custody.'
        ]
      },
      {
        title: 'Central Evidence Vault — Final Archival Seal Audit', type: 'other', tags: ['archive', 'audit', 'seal'], conf: 'restricted',
        filename: 'central-vault-archival-audit.pdf', note: 'Long-term preservation & hash verification log', scanStatus: 'clean',
        lines: [
          'CENTRAL EVIDENCE VAULT (MALKHANA) - POST-TRIAL ARCHIVAL SEAL AUDIT',
          'Audit Reference: MALKHANA/2008-MUM-001/FINAL | Verification Date: Post-SC Appeal',
          'Itemized Digital Exhibits: 24 encrypted document records (v1-v2 FIRs, MV Kuber GPS tracklogs, Thuraya CDRs, Callphonex VoIP logs, FSL Ballistics, DNA/Autopsy compendiums, 65B certificates, and Supreme Court orders) verified against original SHA-256 digests.',
          'Itemized Physical Assets: AST-2008-MUM-01 (Thuraya SG-2520 SatPhone, Safe TS-01), AST-2008-MUM-02 (Garmin GPSmap 72, Safe TS-02), AST-2008-MUM-03 (Yamaha 40HP Outboard, Marine Yard Bay 3).',
          'Discrepancy Check: 0 seal breaks, 0 missing exhibits, 0 hash mismatches detected.'
        ]
      }
    ];

    for (const item of case1Docs) {
      await seedEncryptedDoc({
        caseDoc: c1,
        uploader: item.uploader ?? io,
        title: item.title,
        firNumber: 'FIR/2008/COL-238',
        type: item.type,
        tags: item.tags,
        confidentiality: item.conf,
        status: item.status ?? 'active',
        versions: [{ filename: item.filename, note: item.note, lines: item.lines, scanStatus: item.scanStatus }]
      });
    }

    // CASE 2 (2018 PNB SWIFT Fraud)
    await seedEncryptedDoc({
      caseDoc: c2, uploader: io, title: 'CBI FIR — PNB Brady House SWIFT LoU Fraud', firNumber: 'FIR/2018/CBI-BSFC-01',
      type: 'fir', tags: ['pnb', 'swift', 'cbi', '2018'], confidentiality: 'confidential',
      versions: [{
        filename: 'pnb-brady-house-fir.pdf', note: 'Initial CBI Banking Securities & Fraud Cell FIR', scanStatus: 'not_scanned_policy',
        lines: [
          'CENTRAL BUREAU OF INVESTIGATION — BS&FC MUMBAI',
          'FIR/2018/CBI-BSFC-01 | Complainant: Punjab National Bank (Brady House Branch)',
          'Summary: Unauthorized issuance of 150+ Letters of Undertaking (LoUs) via SWIFT MT700/MT799 messages bypassing PNB Core Banking System (Finacle), causing INR 11,400+ Cr exposure.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c2, uploader: io, title: 'SWIFT Alliance Access — Unlogged MT799 Audit', firNumber: 'FIR/2018/CBI-BSFC-01',
      type: 'other', tags: ['swift', 'mt799', 'finacle'], confidentiality: 'confidential',
      versions: [{
        filename: 'swift-cbs-mismatch-audit.pdf', note: 'Forensic reconciliation of SWIFT vs Finacle CBS', scanStatus: 'not_scanned_policy',
        lines: [
          'FORENSIC AUDIT — SWIFT GATEWAY VS FINACLE CORE BANKING SYSTEM',
          'Finding: Maker-Checker controls on SWIFT terminal were operated by colluding branch officials without creating corresponding CBS liability entries.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c2, uploader: io, title: 'Interpol Red Notice & Antwerp Diamond Valuation', firNumber: 'FIR/2018/CBI-BSFC-01',
      type: 'court_filing', tags: ['interpol', 'extradition', 'valuation'], confidentiality: 'confidential',
      versions: [{
        filename: 'interpol-antwerp-valuation.pdf', note: 'Cross-border asset attachment dossier', scanStatus: 'not_scanned_policy',
        lines: [
          'CROSS-BORDER ASSET TRACING — HONG KONG, ANTWERP & LONDON',
          'Summary: Seized luxury inventory, shell-entity bank accounts, and UK extradition hearing bundle.'
        ]
      }]
    });

    // CASE 3 (1993 Bombay Blasts - Top Secret)
    await seedEncryptedDoc({
      caseDoc: c3, uploader: io, title: 'Shekhadi Coastal RDX Landing Panchnama', firNumber: 'FIR/1993/DCBCID-14',
      type: 'fir', tags: ['1993', 'rdx', 'shekhadi', 'top-secret'], confidentiality: 'top_secret',
      versions: [{
        filename: 'shekhadi-rdx-panchnama.pdf', note: 'Raigad coastal smuggling & landing site survey', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET ARCHIVE — 1993 BOMBAY SERIAL BLASTS (DCBCID CASE 14/1993)',
          'Location: Shekhadi Coast, Raigad District, Maharashtra.',
          'Findings: 3,000+ kg RDX, detonators, and AK-56 rifles smuggled via fishing trawlers in Feb 1993 prior to 12 March 1993 synchronized blasts.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c3, uploader: io, title: 'Abandoned Maruti Van & RDX Forensic Lab Report', firNumber: 'FIR/1993/DCBCID-14',
      type: 'other', tags: ['1993', 'forensics', 'tada'], confidentiality: 'top_secret',
      versions: [{
        filename: 'worli-maruti-van-forensics.pdf', note: 'Vehicle chassis & unexploded AK-56 recovery', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET FORENSIC REPORT — ABANDONED MARUTI VAN (WORLI)',
          'Discovery: Chassis number & recovered AK-56 rifles traced smuggling network within 48 hours of 12 March 1993 blasts.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c3, uploader: io, title: 'TADA Special Court — Evidentiary Conviction Record', firNumber: 'FIR/1993/DCBCID-14',
      type: 'court_filing', tags: ['tada', 'judgment', '1993'], confidentiality: 'top_secret',
      versions: [{
        filename: 'tada-special-court-record.pdf', note: 'Archival summary of TADA trial exhibits', scanStatus: 'not_scanned_policy',
        lines: [
          'TADA SPECIAL COURT — MUMBAI (CASE NO. 1 OF 1993)',
          'Summary: Preserved confessions, panchnamas, and explosive trace matches leading to 100 convictions.'
        ]
      }]
    });

    // CASE 4 (2012 Delhi Bus Assault)
    await seedEncryptedDoc({
      caseDoc: c4, uploader: io, title: 'Vasant Vihar PS FIR No. 413/2012', firNumber: 'FIR/2012/VV-413',
      type: 'fir', tags: ['2012', 'delhi', 'fast-track'], confidentiality: 'restricted',
      versions: [{
        filename: 'fir-413-2012-vasant-vihar.pdf', note: 'Initial FIR registered 17 Dec 2012', scanStatus: 'clean',
        lines: [
          'DELHI POLICE — VASANT VIHAR POLICE STATION (FIR NO. 413/2012)',
          'Date: 17 Dec 2012 | Sections: IPC 302, 376(2)(g), 365, 395, 201',
          'Summary: Assault aboard chartered white bus near Munirka; rapid SIT investigation and bus seizure within 24 hours.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c4, uploader: io, title: 'FSL Rohini — DNA Profiling & Odontology Report', firNumber: 'FIR/2012/VV-413',
      type: 'other', tags: ['dna', 'odontology', 'fsl-rohini'], confidentiality: 'confidential',
      versions: [{
        filename: 'fsl-rohini-dna-odontology.pdf', note: 'Biological & dental bite-mark matching', scanStatus: 'not_scanned_policy',
        lines: [
          'FORENSIC SCIENCE LABORATORY (FSL) ROHINI — DNA & ODONTOLOGY REPORT',
          'Findings: STR DNA profiles from bus seats, iron rods, and clothing matched all accused with >99.99% probability; dental cast matched bite-mark evidence.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c4, uploader: io, title: 'Supreme Court — Fast-Track Appellate Confirmation', firNumber: 'FIR/2012/VV-413',
      type: 'court_filing', tags: ['supreme-court', '2017', 'judgment'], confidentiality: 'restricted',
      versions: [{
        filename: 'sc-mukesh-vs-state-2017.pdf', note: '5 May 2017 Supreme Court judgment summary', scanStatus: 'clean',
        lines: [
          'SUPREME COURT OF INDIA — MUKESH & ANR. VS. STATE (NCT OF DELHI)',
          'Decided: 5 May 2017 | Upheld forensic DNA, dying declaration, and highway CCTV bus-route corroboration.'
        ]
      }]
    });

    // CASE 5 (2016 Bangladesh Bank SWIFT Heist - Top Secret)
    await seedEncryptedDoc({
      caseDoc: c5, uploader: io, title: 'SWIFT Alliance Access Malware & Printer Patch Report', firNumber: 'FIR/2016/CYBER-INT-09',
      type: 'fir', tags: ['2016', 'swift', 'malware', 'top-secret'], confidentiality: 'top_secret',
      versions: [{
        filename: 'swift-alliance-malware-analysis.pdf', note: 'Forensic reverse-engineering of evtdiag.exe patch', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET CYBER FORENSICS — 2016 BANGLADESH BANK $81M SWIFT HEIST',
          'Date of Intrusion: 4-5 Feb 2016 | Target: Bangladesh Bank (Dhaka) -> NY Fed.',
          'Technical Mechanism: Attackers patched SWIFT Alliance Access software (liboracledb / evtdiag) to suppress automated confirmation printouts and alter local balance-check SQL responses.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c5, uploader: io, title: 'NY Fed $81M Wire Trace & Manila RCBC Ledger', firNumber: 'FIR/2016/CYBER-INT-09',
      type: 'other', tags: ['ny-fed', 'rcbc', 'wire-trace'], confidentiality: 'top_secret',
      versions: [{
        filename: 'ny-fed-rcbc-wire-trace.pdf', note: 'Blocked $851M vs diverted $81M breakdown', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET FINANCIAL TRACE — FEDERAL RESERVE BANK OF NY & RCBC MANILA',
          'Summary: 35 fraudulent SWIFT instructions totaling $951M sent; $851M blocked by typo ("fandation") and holiday timing; $81M routed to Jupiter St. RCBC accounts in Manila.'
        ]
      }]
    });
    await seedEncryptedDoc({
      caseDoc: c5, uploader: io, title: 'FBI / Interpol Cyber Attribution Dossier', firNumber: 'FIR/2016/CYBER-INT-09',
      type: 'court_filing', tags: ['fbi', 'lazarus', 'attribution'], confidentiality: 'top_secret',
      versions: [{
        filename: 'fbi-cyber-attribution-2016.pdf', note: 'Watering-hole & C2 infrastructure correlation', scanStatus: 'not_scanned_policy',
        lines: [
          'TOP SECRET — JOINT CYBER ATTRIBUTION REPORT',
          'Findings: C2 infrastructure, wiper timestamps, and custom SWIFT binary signatures linked to Lazarus Group tooling.'
        ]
      }]
    });

    // 8 REALISTIC POLICE ASSETS LINKED TO THE 5 REAL CASES
    const assetSpecs = [
      {
        assetTag: 'AST-2008-MUM-01', name: 'Thuraya SG-2520 Satellite Phone (MV Kuber)', category: 'digital_device',
        serialNumber: 'THURAYA-88216-2114', caseId: c1._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Counter-Terror Forensics Vault', location: 'Vault Safe TS-01',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Mumbai ATS Intake', location: 'Colaba Pier', condition: 'good', notes: 'Recovered from hijacked MV Kuber wheelhouse' },
          { eventType: 'transferred', actorId: io._id, fromOfficerId: io._id, toOfficerId: io._id, fromDepartment: 'Mumbai ATS Intake', toDepartment: 'Counter-Terror Forensics Vault', location: 'Vault Safe TS-01', condition: 'good', notes: 'Transferred for SIM & CDR extraction' }
        ]
      },
      {
        assetTag: 'AST-2008-MUM-02', name: 'Garmin GPSmap 72 Handheld Receiver (Exhibit M-04)', category: 'digital_device',
        serialNumber: 'GRM-72-261108', caseId: c1._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Counter-Terror Forensics Vault', location: 'Vault Safe TS-02',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Counter-Terror Forensics Vault', location: 'Vault Safe TS-02', condition: 'good', notes: 'Contains Karachi-to-Colaba maritime waypoints' }
        ]
      },
      {
        assetTag: 'AST-2008-MUM-03', name: 'Yamaha 40HP Outboard & Dinghy Engine', category: 'vehicle',
        serialNumber: 'YMH-40HP-KUB08', caseId: c1._id, status: 'returned', condition: 'fair',
        currentCustodianId: null, currentDepartment: 'Central Evidence Locker', location: 'Marine Yard Bay 3',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Badhwar Park Intake', location: 'Colaba Dock', condition: 'fair', notes: 'Seized from Badhwar Park landing site' },
          { eventType: 'returned', actorId: io._id, toDepartment: 'Central Evidence Locker', location: 'Marine Yard Bay 3', condition: 'fair', notes: 'Archived after forensic inspection' }
        ]
      },
      {
        assetTag: 'AST-2018-PNB-01', name: 'PNB Brady House SWIFT Terminal HDD Image', category: 'digital_device',
        serialNumber: 'SAS-DELL-BRADY-09', caseId: c2._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'CBI Cyber Forensics Lab', location: 'Faraday Rack 04',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'CBI Cyber Forensics Lab', location: 'Faraday Rack 04', condition: 'good', notes: 'Write-blocked forensic disk image of SWIFT terminal' }
        ]
      },
      {
        assetTag: 'AST-1993-TADA-01', name: 'Seized AK-56 Assault Rifle (Worli Maruti Van)', category: 'firearm',
        serialNumber: 'T56-WORLI-1993-02', caseId: c3._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Ballistics & Armory Archive', location: 'High-Security Safe A-01',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Ballistics & Armory Archive', location: 'High-Security Safe A-01', condition: 'good', notes: 'Deactivated & sealed post-TADA trial' }
        ]
      },
      {
        assetTag: 'AST-2012-DEL-01', name: 'Chartered Bus CCTV & GPS Telemetry DVR', category: 'digital_device',
        serialNumber: 'DVR-DL1PC-413', caseId: c4._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'FSL Rohini Digital Vault', location: 'Locker R-11',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'FSL Rohini Digital Vault', location: 'Locker R-11', condition: 'good', notes: 'Preserved under Section 65B seal' }
        ]
      },
      {
        assetTag: 'AST-2016-SWF-01', name: 'SWIFT Alliance Access Server Memory Dump', category: 'digital_device',
        serialNumber: 'MEM-DHAKA-2016-81', caseId: c5._id, status: 'assigned', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Interpol Cyber Fusion Cell', location: 'Air-Gapped Vault 2',
        history: [
          { eventType: 'registered', actorId: io._id, toOfficerId: io._id, toDepartment: 'Interpol Cyber Fusion Cell', location: 'Air-Gapped Vault 2', condition: 'good', notes: 'Contains patched evtdiag binary & volatile memory capture' }
        ]
      },
      {
        assetTag: 'AST-2026-STN-14', name: 'Patrol Bodycam Unit #14 (Evidence Intake)', category: 'bodycam',
        serialNumber: 'AXON-BC-44910', caseId: null, status: 'registered', condition: 'good',
        currentCustodianId: io._id, currentDepartment: 'Central Evidence Locker', location: 'Armory Rack 2',
        history: [
          { eventType: 'registered', actorId: admin._id, toOfficerId: io._id, toDepartment: 'Central Evidence Locker', location: 'Armory Rack 2', condition: 'good', notes: 'Quarterly firmware & battery inspection passed' }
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

    console.log('Seeded 5 real historical cases (24 documents in Mumbai 26/11 + 12 across 4 other cases = 36 docs) and 8 police assets.');
  }

  console.log('LexVault demo environment is ready.');
  process.exit(0);
}

seed().catch(error => { console.error(error); process.exit(1); });
