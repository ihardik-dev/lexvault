import { Router } from 'express';
import { z } from 'zod';
import { CaseModel, User } from '../models';
import { requireAuth } from '../middleware/auth';
import { HttpError } from '../middleware/errors';
import { appendAudit } from '../services/audit';
import { activeMembership, canManageCase } from '../services/authorization';

const router = Router();
router.use(requireAuth);

const caseSchema = z.object({
  title: z.string().trim().min(3).max(180),
  caseNumber: z.string().trim().min(2).max(80),
  firNumber: z.string().trim().max(80).optional().default(''),
  description: z.string().max(3000).optional().default(''),
  confidentiality: z.enum(['public', 'restricted', 'confidential', 'top_secret']).optional().default('restricted')
});

router.get('/', async (req, res, next) => {
  try {
    if (req.auth!.role === 'auditor') throw new HttpError(403, 'Auditors access audit records, not case workspaces.');
    const filter = req.auth!.role === 'admin' ? {} : { 'members.userId': req.auth!.userId };
    const cases = await CaseModel.find(filter).populate('createdBy', 'name email').populate('members.userId', 'name email role').sort({ updatedAt: -1 }).lean();
    const now = new Date();
    const visible = req.auth!.role === 'admin' ? cases : cases.filter(c => c.members.some((m: any) => String(m.userId?._id ?? m.userId) === req.auth!.userId && (!m.expiresAt || new Date(m.expiresAt) > now)));
    res.json({ cases: visible });
  } catch (error) { next(error); }
});

router.post('/', async (req, res, next) => {
  try {
    if (!['admin', 'investigating_officer'].includes(req.auth!.role)) throw new HttpError(403, 'Only Admins and Investigating Officers can create cases.');
    const body = caseSchema.parse(req.body);
    const conflict = await CaseModel.exists({ caseNumber: body.caseNumber });
    if (conflict) throw new HttpError(409, 'Case number already exists.');
    const created = await CaseModel.create({ ...body, createdBy: req.auth!.userId, members: [{ userId: req.auth!.userId, caseRole: 'manage', addedBy: req.auth!.userId }] });
    await appendAudit({ actorId: req.auth!.userId, action: 'case.created', entityType: 'case', entityId: created.id, ip: req.ip, userAgent: req.get('user-agent'), meta: { caseNumber: created.caseNumber } });
    const result = await CaseModel.findById(created.id).populate('members.userId', 'name email role').lean();
    res.status(201).json({ case: result });
  } catch (error) { next(error); }
});

router.get('/:id', async (req, res, next) => {
  try {
    const caseDoc = await CaseModel.findById(req.params.id).populate('createdBy', 'name email').populate('members.userId', 'name email role').lean();
    if (!caseDoc) throw new HttpError(404, 'Case not found.');
    if (req.auth!.role === 'auditor') throw new HttpError(403, 'Auditors cannot access case workspaces.');
    if (req.auth!.role !== 'admin' && !activeMembership(caseDoc as any, req.auth!.userId)) throw new HttpError(403, 'You are not an active member of this case.');
    res.json({ case: caseDoc });
  } catch (error) { next(error); }
});

router.post('/:id/members', async (req, res, next) => {
  try {
    const body = z.object({ userId: z.string().regex(/^[a-f\d]{24}$/i), caseRole: z.enum(['view', 'contribute', 'manage']), expiresAt: z.string().datetime().nullable().optional() }).parse(req.body);
    const caseDoc = await CaseModel.findById(req.params.id);
    if (!caseDoc) throw new HttpError(404, 'Case not found.');
    const currentMember = activeMembership(caseDoc, req.auth!.userId);
    if (!canManageCase(req.auth!.role, currentMember)) throw new HttpError(403, 'Case manager permission required.');
    const target = await User.findById(body.userId);
    if (!target || !target.isActive) throw new HttpError(404, 'Active target user not found.');
    if (target.role === 'auditor') throw new HttpError(400, 'Auditors cannot be assigned as case members.');
    const expiry = body.expiresAt ? new Date(body.expiresAt) : null;
    if (expiry && expiry <= new Date()) throw new HttpError(400, 'Membership expiry must be in the future.');
    const existingIndex = caseDoc.members.findIndex(member => String(member.userId) === body.userId);
    const membership = { userId: target._id, caseRole: body.caseRole, expiresAt: expiry, addedBy: req.auth!.userId, addedAt: new Date() };
    if (existingIndex >= 0) caseDoc.members[existingIndex] = membership as any;
    else caseDoc.members.push(membership as any);
    await caseDoc.save();
    await appendAudit({ actorId: req.auth!.userId, action: 'case.member_assigned', entityType: 'case', entityId: caseDoc.id, ip: req.ip, userAgent: req.get('user-agent'), meta: { targetUserId: target.id, caseRole: body.caseRole, expiresAt: expiry?.toISOString() ?? null } });
    res.json({ case: await CaseModel.findById(caseDoc.id).populate('members.userId', 'name email role').lean() });
  } catch (error) { next(error); }
});

router.delete('/:id/members/:userId', async (req, res, next) => {
  try {
    const caseDoc = await CaseModel.findById(req.params.id);
    if (!caseDoc) throw new HttpError(404, 'Case not found.');
    const currentMember = activeMembership(caseDoc, req.auth!.userId);
    if (!canManageCase(req.auth!.role, currentMember)) throw new HttpError(403, 'Case manager permission required.');
    const before = caseDoc.members.length;
    caseDoc.members = caseDoc.members.filter(member => String(member.userId) !== req.params.userId) as any;
    if (caseDoc.members.length === before) throw new HttpError(404, 'Case membership not found.');
    await caseDoc.save();
    await appendAudit({ actorId: req.auth!.userId, action: 'case.member_removed', entityType: 'case', entityId: caseDoc.id, ip: req.ip, userAgent: req.get('user-agent'), meta: { targetUserId: req.params.userId } });
    res.status(204).send();
  } catch (error) { next(error); }
});

export default router;
