import { Router } from 'express';
import { z } from 'zod';
import QRCode from 'qrcode';
import { AssetModel, ASSET_CATEGORIES, ASSET_CONDITIONS, ASSET_STATUSES, CaseModel, User, type UserRole } from '../models';
import { requireAuth } from '../middleware/auth';
import { HttpError } from '../middleware/errors';
import { appendAudit } from '../services/audit';
import { activeMembership, requireCaseAccess } from '../services/authorization';
import { randomToken } from '../utils/crypto';

const router = Router();
router.use(requireAuth);

const createAssetSchema = z.object({
  assetTag: z.string().trim().min(2).max(60),
  name: z.string().trim().min(2).max(180),
  category: z.enum(ASSET_CATEGORIES),
  serialNumber: z.string().trim().max(120).optional().default(''),
  caseId: z.string().regex(/^[a-f\d]{24}$/i).nullable().optional(),
  condition: z.enum(ASSET_CONDITIONS).optional().default('good'),
  currentDepartment: z.string().trim().max(120).optional().default('Central Evidence Locker'),
  location: z.string().trim().max(180).optional().default(''),
  notes: z.string().trim().max(2000).optional().default('')
});

const transferSchema = z.object({
  toOfficerId: z.string().regex(/^[a-f\d]{24}$/i).nullable().optional(),
  toDepartment: z.string().trim().min(2).max(120),
  location: z.string().trim().max(180).optional().default(''),
  condition: z.enum(ASSET_CONDITIONS).optional(),
  notes: z.string().trim().max(1000).optional().default('')
});

const eventSchema = z.object({
  eventType: z.enum(['inspection', 'maintenance', 'return']),
  condition: z.enum(ASSET_CONDITIONS),
  location: z.string().trim().max(180).optional().default(''),
  notes: z.string().trim().min(2).max(1000)
});

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function requireAssetAccess(assetIdOrQuery: { id?: string; qrToken?: string }, userId: string, role: UserRole, write = false) {
  if (role === 'auditor') throw new HttpError(403, 'Auditors cannot access operational asset records.');
  if (write && !['admin', 'investigating_officer'].includes(role)) {
    throw new HttpError(403, 'Only Admins and Investigating Officers can update asset custody.');
  }

  const asset = assetIdOrQuery.qrToken
    ? await AssetModel.findOne({ qrToken: assetIdOrQuery.qrToken })
    : await AssetModel.findById(assetIdOrQuery.id);
  if (!asset) throw new HttpError(404, 'Asset not found.');

  if (asset.caseId && role !== 'admin') {
    const caseDoc = await CaseModel.findById(asset.caseId);
    if (!caseDoc) throw new HttpError(404, 'Linked case not found.');
    const member = activeMembership(caseDoc as any, userId);
    if (!member) throw new HttpError(403, 'You do not have access to this case-linked asset.');
    if (write && !['contribute', 'manage'].includes(member.caseRole)) {
      throw new HttpError(403, 'Case contributor permission required to modify this asset.');
    }
  } else if (!asset.caseId && role === 'legal_officer') {
    throw new HttpError(403, 'Legal Officers can only view assets linked to their assigned cases.');
  }
  return asset;
}

async function buildQrDataUrl(qrToken: string): Promise<string> {
  return QRCode.toDataURL(`LEXVAULT-ASSET:${qrToken}`, { width: 220, margin: 1 });
}

async function populateAsset(id: unknown) {
  return AssetModel.findById(id)
    .populate('caseId', 'caseNumber title')
    .populate('currentCustodianId', 'name email role')
    .populate('createdBy', 'name email')
    .populate('custodyHistory.actorId', 'name email role')
    .populate('custodyHistory.fromOfficerId', 'name email')
    .populate('custodyHistory.toOfficerId', 'name email')
    .lean();
}

router.get('/', async (req, res, next) => {
  try {
    if (req.auth!.role === 'auditor') throw new HttpError(403, 'Auditors cannot access operational asset records.');
    const now = new Date();
    const filter: Record<string, unknown> = {};

    if (req.auth!.role !== 'admin') {
      const assignedCases = await CaseModel.find({
        members: { $elemMatch: { userId: req.auth!.userId, $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] } }
      }).distinct('_id');
      filter.$or = req.auth!.role === 'legal_officer'
        ? [{ caseId: { $in: assignedCases } }]
        : [{ caseId: null }, { caseId: { $in: assignedCases } }];
    }

    if (typeof req.query.status === 'string' && ASSET_STATUSES.includes(req.query.status as any)) {
      filter.status = req.query.status;
    }
    if (typeof req.query.category === 'string' && ASSET_CATEGORIES.includes(req.query.category as any)) {
      filter.category = req.query.category;
    }
    if (typeof req.query.caseId === 'string' && /^[a-f\d]{24}$/i.test(req.query.caseId)) {
      filter.caseId = req.query.caseId;
    }
    const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 100) : '';
    if (q) {
      const regex = new RegExp(escapeRegex(q), 'i');
      filter.$and = [{ $or: [{ assetTag: regex }, { name: regex }, { serialNumber: regex }, { currentDepartment: regex }, { location: regex }] }];
    }

    const assets = await AssetModel.find(filter)
      .populate('caseId', 'caseNumber title')
      .populate('currentCustodianId', 'name email role')
      .sort({ updatedAt: -1 })
      .limit(100)
      .lean();
    res.json({ assets });
  } catch (error) { next(error); }
});

router.post('/', async (req, res, next) => {
  try {
    if (!['admin', 'investigating_officer'].includes(req.auth!.role)) {
      throw new HttpError(403, 'Only Admins and Investigating Officers can register assets.');
    }
    const body = createAssetSchema.parse(req.body);
    if (body.caseId && req.auth!.role !== 'admin') {
      await requireCaseAccess(body.caseId, req.auth!.userId, req.auth!.role, 'contribute');
    } else if (body.caseId) {
      const exists = await CaseModel.exists({ _id: body.caseId });
      if (!exists) throw new HttpError(404, 'Linked case not found.');
    }
    if (await AssetModel.exists({ assetTag: body.assetTag })) {
      throw new HttpError(409, 'An asset with this tag already exists.');
    }

    const qrToken = randomToken(18);
    const asset = await AssetModel.create({
      assetTag: body.assetTag,
      name: body.name,
      category: body.category,
      serialNumber: body.serialNumber,
      caseId: body.caseId ?? null,
      qrToken,
      status: 'registered',
      condition: body.condition,
      currentCustodianId: req.auth!.userId,
      currentDepartment: body.currentDepartment,
      location: body.location,
      notes: body.notes,
      createdBy: req.auth!.userId,
      custodyHistory: [{
        eventType: 'registered',
        actorId: req.auth!.userId,
        toOfficerId: req.auth!.userId,
        toDepartment: body.currentDepartment,
        location: body.location,
        condition: body.condition,
        notes: body.notes || 'Initial asset registration'
      }]
    });

    await appendAudit({
      actorId: req.auth!.userId,
      action: 'asset.registered',
      entityType: 'asset',
      entityId: asset.id,
      ip: req.ip ?? '',
      userAgent: req.get('user-agent'),
      meta: { assetTag: asset.assetTag, category: asset.category, caseId: body.caseId ?? null }
    });

    const populated = await populateAsset(asset._id);
    res.status(201).json({ asset: populated, qrCodeDataUrl: await buildQrDataUrl(qrToken) });
  } catch (error) { next(error); }
});

router.get('/qr/:qrToken', async (req, res, next) => {
  try {
    const raw = (req.params.qrToken ?? '').replace(/^LEXVAULT-ASSET:/i, '').trim();
    const asset = await requireAssetAccess({ qrToken: raw }, req.auth!.userId, req.auth!.role, false);
    const populated = await populateAsset(asset._id);
    res.json({ asset: populated, qrCodeDataUrl: await buildQrDataUrl(asset.qrToken) });
  } catch (error) { next(error); }
});

router.get('/:id', async (req, res, next) => {
  try {
    const asset = await requireAssetAccess({ id: req.params.id ?? '' }, req.auth!.userId, req.auth!.role, false);
    const populated = await populateAsset(asset._id);
    res.json({ asset: populated, qrCodeDataUrl: await buildQrDataUrl(asset.qrToken) });
  } catch (error) { next(error); }
});

router.post('/:id/transfer', async (req, res, next) => {
  try {
    const body = transferSchema.parse(req.body);
    const asset = await requireAssetAccess({ id: req.params.id ?? '' }, req.auth!.userId, req.auth!.role, true);

    let targetOfficer = null;
    if (body.toOfficerId) {
      targetOfficer = await User.findById(body.toOfficerId);
      if (!targetOfficer || !targetOfficer.isActive) throw new HttpError(404, 'Active recipient officer not found.');
      if (targetOfficer.role === 'auditor') throw new HttpError(400, 'Auditors cannot receive physical asset custody.');
    }

    const fromOfficerId = asset.currentCustodianId;
    const fromDepartment = asset.currentDepartment;
    asset.currentCustodianId = targetOfficer ? targetOfficer._id : null;
    asset.currentDepartment = body.toDepartment;
    if (body.location) asset.location = body.location;
    if (body.condition) asset.condition = body.condition;
    asset.status = 'assigned';
    asset.custodyHistory.push({
      eventType: 'transferred',
      actorId: req.auth!.userId,
      fromOfficerId,
      toOfficerId: targetOfficer?._id ?? null,
      fromDepartment,
      toDepartment: body.toDepartment,
      location: body.location || asset.location,
      condition: body.condition ?? asset.condition,
      notes: body.notes || `Transferred to ${body.toDepartment}`
    } as any);
    await asset.save();

    await appendAudit({
      actorId: req.auth!.userId,
      action: 'asset.transferred',
      entityType: 'asset',
      entityId: asset.id,
      ip: req.ip ?? '',
      userAgent: req.get('user-agent'),
      meta: { assetTag: asset.assetTag, toOfficerId: body.toOfficerId ?? null, toDepartment: body.toDepartment }
    });

    res.json({ asset: await populateAsset(asset._id), qrCodeDataUrl: await buildQrDataUrl(asset.qrToken) });
  } catch (error) { next(error); }
});

router.post('/:id/events', async (req, res, next) => {
  try {
    const body = eventSchema.parse(req.body);
    const asset = await requireAssetAccess({ id: req.params.id ?? '' }, req.auth!.userId, req.auth!.role, true);

    const historyEventType = body.eventType === 'return' ? 'returned' : body.eventType;
    asset.condition = body.condition;
    if (body.location) asset.location = body.location;
    if (body.eventType === 'maintenance') asset.status = 'in_maintenance';
    else if (body.eventType === 'return') {
      asset.status = 'returned';
      asset.currentCustodianId = null;
      asset.currentDepartment = 'Central Evidence Locker';
    } else if (asset.status === 'in_maintenance') {
      asset.status = asset.currentCustodianId ? 'assigned' : 'registered';
    }

    asset.custodyHistory.push({
      eventType: historyEventType,
      actorId: req.auth!.userId,
      fromOfficerId: asset.currentCustodianId,
      toDepartment: asset.currentDepartment,
      location: body.location || asset.location,
      condition: body.condition,
      notes: body.notes
    } as any);
    await asset.save();

    const auditAction = body.eventType === 'return'
      ? 'asset.returned'
      : body.eventType === 'maintenance'
        ? 'asset.maintenance_logged'
        : 'asset.inspection_logged';

    await appendAudit({
      actorId: req.auth!.userId,
      action: auditAction,
      entityType: 'asset',
      entityId: asset.id,
      ip: req.ip ?? '',
      userAgent: req.get('user-agent'),
      meta: { assetTag: asset.assetTag, condition: body.condition, status: asset.status }
    });

    res.json({ asset: await populateAsset(asset._id), qrCodeDataUrl: await buildQrDataUrl(asset.qrToken) });
  } catch (error) { next(error); }
});

export default router;
