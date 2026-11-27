import { CaseModel, DocumentModel, Share, type CaseRole, type Confidentiality, type UserRole } from '../models';
import { HttpError } from '../middleware/errors';

const level: Record<CaseRole, number> = { view: 1, contribute: 2, manage: 3 };

export interface MembershipRecord {
  userId: unknown;
  caseRole: CaseRole;
  expiresAt?: Date | null;
}

export function activeMembership(caseDoc: { members: MembershipRecord[] }, userId: string): MembershipRecord | null {
  const now = new Date();
  return caseDoc.members.find(member => { const ref = (member.userId as any)?._id ?? member.userId; return String(ref) === userId && (!member.expiresAt || member.expiresAt > now); }) ?? null;
}

export async function requireCaseAccess(caseId: string, userId: string, role: UserRole, minimum: CaseRole = 'view') {
  const caseDoc = await CaseModel.findById(caseId);
  if (!caseDoc) throw new HttpError(404, 'Case not found.');
  const member = activeMembership(caseDoc, userId);
  if (role === 'auditor') throw new HttpError(403, 'Auditors cannot access case contents.');
  if (role === 'admin' && !member) throw new HttpError(403, 'Admins must be assigned to a case to access its contents.');
  if (!member || level[member.caseRole] < level[minimum]) throw new HttpError(403, 'You do not have sufficient access to this case.');
  return { caseDoc, member };
}

export async function requireDocumentAccess(documentId: string, userId: string, role: UserRole, permission: 'view' | 'contribute' = 'view') {
  const document = await DocumentModel.findById(documentId);
  if (!document) throw new HttpError(404, 'Document not found.');
  if (role === 'auditor') throw new HttpError(403, 'Auditors cannot read document contents.');

  const caseDoc = await CaseModel.findById(document.caseId);
  if (!caseDoc) throw new HttpError(404, 'Parent case not found.');
  const member = activeMembership(caseDoc, userId);
  if (role === 'admin' && !member) throw new HttpError(403, 'Admins must be assigned to a case to access document contents.');

  const activeShareFilter = {
    documentId: document._id,
    targetUserId: userId,
    revokedAt: null,
    $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }]
  };
  // A more recent view-only share must not shadow an older still-active contribute share.
  const contributeShare = await Share.findOne({ ...activeShareFilter, permission: 'contribute' }).sort({ createdAt: -1 });
  const share = contributeShare ?? (permission === 'view'
    ? await Share.findOne({ ...activeShareFilter, permission: 'view' }).sort({ createdAt: -1 })
    : null);
  const hasShare = !!share;
  const membershipAllowed = !!member && level[member.caseRole] >= level[permission];

  if (!membershipAllowed && !hasShare) throw new HttpError(403, 'You do not have access to this document.');
  const confidentiality = document.confidentiality as Confidentiality;
  if (confidentiality === 'confidential' && !hasShare && (!member || level[member.caseRole] < level.contribute)) {
    throw new HttpError(403, 'Confidential documents require contributor access or an explicit share.');
  }
  if (confidentiality === 'top_secret' && !hasShare && (!member || level[member.caseRole] < level.manage)) {
    throw new HttpError(403, 'Top Secret documents require manager access or an explicit share.');
  }
  return { document, caseDoc, member, share };
}

export function canManageCase(userRole: UserRole, member: { caseRole: CaseRole } | null): boolean {
  return userRole === 'admin' || (userRole === 'investigating_officer' && member?.caseRole === 'manage');
}
