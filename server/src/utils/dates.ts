import { HttpError } from '../middleware/errors';

/** Parses optional `from` / `to` date filters, expanding date-only `to` values to end-of-day UTC. */
export function buildDateRangeFilter(from?: unknown, to?: unknown): Record<string, Date> | undefined {
  const hasFrom = typeof from === 'string' && from.trim().length > 0;
  const hasTo = typeof to === 'string' && to.trim().length > 0;
  if (!hasFrom && !hasTo) return undefined;

  const range: Record<string, Date> = {};
  if (hasFrom) {
    const start = new Date(from.trim());
    if (Number.isNaN(start.getTime())) throw new HttpError(400, 'Invalid "from" date filter.');
    range.$gte = start;
  }
  if (hasTo) {
    const rawTo = to.trim();
    const end = /^\d{4}-\d{2}-\d{2}$/.test(rawTo) ? new Date(`${rawTo}T23:59:59.999Z`) : new Date(rawTo);
    if (Number.isNaN(end.getTime())) throw new HttpError(400, 'Invalid "to" date filter.');
    range.$lte = end;
  }
  return range;
}
