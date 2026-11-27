import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { User, Session } from '../models';
import { requireAuth, requireRoles } from '../middleware/auth';
import { appendAudit } from '../services/audit';
import { HttpError } from '../middleware/errors';

const router = Router();
const createUserSchema = z.object({
  name: z.string().trim().min(2).max(120),
  email: z.string().email().max(254),
  password: z.string().min(10).max(200),
  role: z.enum(['admin', 'investigating_officer', 'legal_officer', 'auditor'])
});

router.use(requireAuth);
router.get('/directory', async (req, res, next) => {
  try {
    if (req.auth!.role === 'auditor') throw new HttpError(403, 'Auditors cannot access user directories.');
    const users = await User.find({ isActive: true, role: { $ne: 'auditor' } }).select('name email role').sort({ name: 1 }).lean();
    res.json({ users: users.map(user => ({ id: String(user._id), name: user.name, email: user.email, role: user.role })) });
  } catch (error) { next(error); }
});

router.get('/', requireRoles('admin'), async (_req, res, next) => {
  try {
    const users = await User.find().select('name email role isActive createdAt').sort({ name: 1 }).lean();
    res.json({ users: users.map(user => ({ id: String(user._id), name: user.name, email: user.email, role: user.role, isActive: user.isActive, createdAt: user.createdAt })) });
  } catch (error) { next(error); }
});

router.post('/', requireRoles('admin'), async (req, res, next) => {
  try {
    const body = createUserSchema.parse(req.body);
    const email = body.email.toLowerCase();
    if (await User.exists({ email })) throw new HttpError(409, 'A user with this email already exists.');
    const user = await User.create({ name: body.name, email, passwordHash: await bcrypt.hash(body.password, 12), role: body.role, createdBy: req.auth!.userId });
    await appendAudit({ actorId: req.auth!.userId, action: 'user.created', entityType: 'user', entityId: user.id, ip: req.ip, userAgent: req.get('user-agent'), meta: { role: user.role } });
    res.status(201).json({ user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (error) { next(error); }
});

router.patch('/:id/active', requireRoles('admin'), async (req, res, next) => {
  try {
    const body = z.object({ isActive: z.boolean() }).parse(req.body);
    if (req.params.id === req.auth!.userId && !body.isActive) throw new HttpError(400, 'You cannot deactivate your own account.');
    const user = await User.findByIdAndUpdate(req.params.id, { isActive: body.isActive }, { new: true }).select('name email role isActive');
    if (!user) throw new HttpError(404, 'User not found.');
    if (!body.isActive) await Session.updateMany({ userId: user._id, revokedAt: null }, { revokedAt: new Date() });
    await appendAudit({ actorId: req.auth!.userId, action: body.isActive ? 'user.activated' : 'user.deactivated', entityType: 'user', entityId: user.id, ip: req.ip, userAgent: req.get('user-agent') });
    res.json({ user: { id: user.id, name: user.name, email: user.email, role: user.role, isActive: user.isActive } });
  } catch (error) { next(error); }
});

export default router;
