import { Router } from 'express';
import { z } from 'zod';
import { AuditLog } from '../models';
import { requireAuth, requireRoles } from '../middleware/auth';
import { verifyAuditChain } from '../services/audit';
import { buildDateRangeFilter } from '../utils/dates';

const router = Router();
router.use(requireAuth, requireRoles('auditor'));

router.get('/', async (req, res, next) => {
  try {
    const query = z.object({ page: z.coerce.number().int().min(1).max(10000).optional().default(1), limit: z.coerce.number().int().min(1).max(100).optional().default(50), action: z.string().max(100).optional(), entityType: z.string().max(50).optional(), actorId: z.string().regex(/^[a-f\d]{24}$/i).optional(), from: z.string().optional(), to: z.string().optional() }).parse(req.query);
    const filter: Record<string, unknown> = {};
    if (query.action) filter.action = query.action;
    if (query.entityType) filter.entityType = query.entityType;
    if (query.actorId) filter.actorId = query.actorId;
    const timestamp = buildDateRangeFilter(query.from, query.to);
    if (timestamp) filter.timestamp = timestamp;
    const [entries, total] = await Promise.all([
      AuditLog.find(filter).populate('actorId', 'name email role').sort({ seq: -1 }).skip((query.page - 1) * query.limit).limit(query.limit).lean(),
      AuditLog.countDocuments(filter)
    ]);
    res.json({ entries, page: query.page, limit: query.limit, total, pages: Math.ceil(total / query.limit) });
  } catch (error) { next(error); }
});

router.get('/verify', async (_req, res, next) => {
  try { res.json(await verifyAuditChain()); }
  catch (error) { next(error); }
});

export default router;
