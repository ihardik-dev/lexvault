import { Router } from 'express';
import { requireAuth } from '../middleware/auth';
import { CaseModel, DocumentModel, DocumentVersion, AuditLog, User, AssetModel } from '../models';
import { HttpError } from '../middleware/errors';

const router = Router();
router.use(requireAuth);
router.get('/', async (req, res, next) => {
  try {
    if (req.auth!.role === 'auditor') {
      const [auditCount, chainHead] = await Promise.all([AuditLog.countDocuments(), AuditLog.findOne().sort({ seq: -1 }).select('seq entryHash timestamp').lean()]);
      return res.json({ stats: { auditEntries: auditCount, chainHead } });
    }
    const caseFilter = req.auth!.role === 'admin' ? {} : { members: { $elemMatch: { userId: req.auth!.userId, $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }] } } };
    const caseIds = await CaseModel.find(caseFilter).distinct('_id');
    const activeDocFilter = { caseId: { $in: caseIds }, status: { $nin: ['failed', 'uploading'] } };
    const [caseCount, docCount, versionCount, flaggedCount, userCount, assetCount] = await Promise.all([
      CaseModel.countDocuments(caseFilter),
      DocumentModel.countDocuments(activeDocFilter),
      DocumentVersion.countDocuments({ status: 'stored', documentId: { $in: await DocumentModel.find(activeDocFilter).distinct('_id') } }),
      req.auth!.role === 'admin' ? DocumentModel.countDocuments({ status: 'under_review' }) : DocumentModel.countDocuments({ caseId: { $in: caseIds }, status: 'under_review' }),
      req.auth!.role === 'admin' ? User.countDocuments({ isActive: true }) : Promise.resolve(undefined),
      req.auth!.role === 'admin' ? AssetModel.countDocuments() : AssetModel.countDocuments({ $or: [{ caseId: null }, { caseId: { $in: caseIds } }] })
    ]);
    res.json({ stats: { cases: caseCount, documents: docCount, storedVersions: versionCount, flaggedDocuments: flaggedCount, activeUsers: userCount, assets: assetCount } });
  } catch (error) { next(error); }
});
export default router;
