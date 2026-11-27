import type { RequestHandler } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config';
import { Session, User, type UserRole } from '../models';
import { HttpError } from './errors';

type AccessClaims = jwt.JwtPayload & { sub: string; role: UserRole; sid: string };

export function createAccessToken(user: { _id: unknown; role: UserRole }, sessionId: string): string {
  return jwt.sign({ role: user.role, sid: sessionId }, config.jwtSecret, {
    subject: String(user._id), expiresIn: config.accessTokenMinutes * 60, issuer: 'lexvault'
  });
}

export const requireAuth: RequestHandler = async (req, _res, next) => {
  try {
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ')) throw new HttpError(401, 'Authentication required.');
    const token = header.slice(7);
    let claims: AccessClaims;
    try {
      claims = jwt.verify(token, config.jwtSecret, { issuer: 'lexvault' }) as AccessClaims;
    } catch {
      throw new HttpError(401, 'Invalid or expired access token.');
    }
    if (!claims.sub || !claims.sid) throw new HttpError(401, 'Invalid access token.');
    const session = await Session.findOne({ _id: claims.sid, userId: claims.sub, revokedAt: null, expiresAt: { $gt: new Date() } });
    if (!session) throw new HttpError(401, 'Session expired or revoked.');
    const user = await User.findById(claims.sub);
    if (!user || !user.isActive) throw new HttpError(401, 'Account is inactive.');
    req.auth = { userId: user.id, role: user.role as UserRole, sessionId: session.id };
    next();
  } catch (error) { next(error); }
};

export function requireRoles(...roles: UserRole[]): RequestHandler {
  return (req, _res, next) => {
    if (!req.auth || !roles.includes(req.auth.role)) return next(new HttpError(403, 'You do not have permission to perform this action.'));
    next();
  };
}
