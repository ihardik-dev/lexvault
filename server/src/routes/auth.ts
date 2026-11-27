import { Router } from 'express';
import { z } from 'zod';
import bcrypt from 'bcryptjs';
import { Session, User, type UserRole } from '../models';
import { HttpError } from '../middleware/errors';
import { createAccessToken, requireAuth } from '../middleware/auth';
import { hashToken, randomToken, constantTimeHexEqual } from '../utils/crypto';
import { config } from '../config';
import { appendAudit } from '../services/audit';

const router = Router();
const loginSchema = z.object({ email: z.string().email().max(254), password: z.string().min(1).max(200) });

function setRefreshCookie(res: import('express').Response, token: string) {
  res.cookie('lexvault_refresh', token, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'strict',
    path: '/api/auth',
    maxAge: config.refreshTokenDays * 24 * 60 * 60 * 1000
  });
}

router.post('/login', async (req, res, next) => {
  try {
    const body = loginSchema.parse(req.body);
    const user = await User.findOne({ email: body.email.toLowerCase(), isActive: true }).select('+passwordHash');
    if (!user || !(await bcrypt.compare(body.password, user.passwordHash))) {
      await appendAudit({
        actorId: user?.id ?? null,
        action: 'auth.login_failed',
        entityType: 'user',
        entityId: user?.id ?? body.email.toLowerCase(),
        ip: req.ip ?? '',
        userAgent: req.get('user-agent'),
        result: 'failure',
        meta: { email: body.email.toLowerCase() }
      }).catch(() => undefined);
      throw new HttpError(401, 'Invalid email or password.');
    }

    const refreshSecret = randomToken();
    const session = await Session.create({
      userId: user._id,
      refreshTokenHash: hashToken(refreshSecret),
      expiresAt: new Date(Date.now() + config.refreshTokenDays * 24 * 60 * 60 * 1000)
    });
    const refreshToken = `${session.id}.${refreshSecret}`;
    setRefreshCookie(res, refreshToken);
    const accessToken = createAccessToken({ _id: user._id, role: user.role as UserRole }, session.id);
    await appendAudit({ actorId: user.id, action: 'auth.login', entityType: 'user', entityId: user.id, ip: req.ip, userAgent: req.get('user-agent'), meta: { role: user.role } });
    res.json({ accessToken, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (error) { next(error); }
});

router.post('/refresh', async (req, res, next) => {
  try {
    const raw = req.cookies?.lexvault_refresh as string | undefined;
    if (!raw || !raw.includes('.')) throw new HttpError(401, 'Refresh token missing. Please sign in again.');
    const [sessionId, secret] = raw.split('.', 2);
    if (!sessionId || !secret) throw new HttpError(401, 'Invalid refresh token.');
    const session = await Session.findById(sessionId).select('+refreshTokenHash');
    if (!session || session.revokedAt || session.expiresAt <= new Date()) throw new HttpError(401, 'Refresh session expired. Please sign in again.');
    const candidateHash = hashToken(secret);
    if (!constantTimeHexEqual(candidateHash, session.refreshTokenHash)) {
      session.revokedAt = new Date();
      await session.save();
      await appendAudit({
        actorId: String(session.userId),
        action: 'auth.refresh_reuse_detected',
        entityType: 'session',
        entityId: session.id,
        ip: req.ip ?? '',
        userAgent: req.get('user-agent'),
        result: 'failure'
      }).catch(() => undefined);
      throw new HttpError(401, 'Refresh token reuse detected. This session has been revoked.');
    }
    const user = await User.findById(session.userId);
    if (!user || !user.isActive) throw new HttpError(401, 'Account is inactive.');
    const nextSecret = randomToken();
    session.refreshTokenHash = hashToken(nextSecret);
    session.lastUsedAt = new Date();
    await session.save();
    setRefreshCookie(res, `${session.id}.${nextSecret}`);
    res.json({ accessToken: createAccessToken({ _id: user._id, role: user.role as UserRole }, session.id), user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (error) { next(error); }
});

router.post('/logout', requireAuth, async (req, res, next) => {
  try {
    if (req.auth?.sessionId) {
      await Session.findByIdAndUpdate(req.auth.sessionId, { revokedAt: new Date() });
      await appendAudit({ actorId: req.auth.userId, action: 'auth.logout', entityType: 'user', entityId: req.auth.userId, ip: req.ip, userAgent: req.get('user-agent') });
    }
    res.clearCookie('lexvault_refresh', { httpOnly: true, secure: config.cookieSecure, sameSite: 'strict', path: '/api/auth' });
    res.status(204).send();
  } catch (error) { next(error); }
});

router.get('/me', requireAuth, async (req, res, next) => {
  try {
    const user = await User.findById(req.auth!.userId).select('name email role isActive');
    if (!user) throw new HttpError(401, 'User not found.');
    res.json({ user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (error) { next(error); }
});

export default router;
