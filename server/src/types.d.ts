import type { UserRole, CaseRole } from './models';

declare global {
  namespace Express {
    interface Request {
      auth?: { userId: string; role: UserRole; sessionId: string };
    }
  }
}
export {};
