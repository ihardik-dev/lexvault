import type { ErrorRequestHandler, RequestHandler } from 'express';
import multer from 'multer';
import { ZodError } from 'zod';

export class HttpError extends Error {
  statusCode: number;
  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

export const notFound: RequestHandler = (_req, res) => {
  res.status(404).json({ message: 'Route not found' });
};

export const errorHandler: ErrorRequestHandler = (error, _req, res, _next) => {
  if (error instanceof multer.MulterError) {
    res.status(error.code === 'LIMIT_FILE_SIZE' ? 413 : 400).json({ message: error.code === 'LIMIT_FILE_SIZE' ? 'File exceeds the 25 MB limit.' : 'Invalid upload.' });
    return;
  }
  if (error instanceof ZodError) {
    res.status(400).json({ message: 'Invalid request data.', issues: error.issues.map(issue => ({ path: issue.path.join('.'), message: issue.message })) });
    return;
  }
  if ((error as any)?.code === 11000) {
    res.status(409).json({ message: 'A record with one of these unique values already exists.' });
    return;
  }
  if ((error as any)?.name === 'CastError' || (error as any)?.name === 'ValidationError') {
    res.status(400).json({ message: 'Invalid record identifier or model data.' });
    return;
  }
  const status = Number((error as { statusCode?: number })?.statusCode ?? (error as { status?: number })?.status ?? 500);
  const message = status >= 500 ? 'Internal server error' : (error.message || 'Request failed');
  if (status >= 500) console.error(error);
  res.status(status).json({ message });
};
