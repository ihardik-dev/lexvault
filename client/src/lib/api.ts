export interface ApiError extends Error { status?: number }

let accessToken: string | null = null;
let refreshInFlight: Promise<boolean> | null = null;

// Keep bearer tokens in memory only. The HttpOnly refresh cookie restores a session
// after reload without exposing the access token to localStorage.
export function setAccessToken(token: string | null) { accessToken = token; }
export function getAccessToken() { return accessToken; }

async function refreshToken(): Promise<boolean> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    try {
      const response = await fetch('/api/auth/refresh', { method: 'POST', credentials: 'include' });
      if (!response.ok) return false;
      const data = await response.json();
      setAccessToken(data.accessToken);
      return true;
    } catch { return false; }
    finally { refreshInFlight = null; }
  })();
  return refreshInFlight;
}

export async function api<T = any>(path: string, options: RequestInit = {}, retry = true): Promise<T> {
  const headers = new Headers(options.headers ?? {});
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`);
  if (!(options.body instanceof FormData) && options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const response = await fetch(`/api${path}`, { ...options, headers, credentials: 'include' });
  if (response.status === 401 && retry && !['/auth/login', '/auth/refresh'].includes(path)) {
    if (await refreshToken()) return api<T>(path, options, false);
    setAccessToken(null);
  }
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try { const body = await response.json(); message = body.message ?? message; } catch { /* response may not be JSON */ }
    const error = new Error(message) as ApiError;
    error.status = response.status;
    throw error;
  }
  if (response.status === 204) return undefined as T;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) return response.json();
  return response as T;
}

export async function downloadFile(path: string): Promise<{ blob: Blob; filename: string }> {
  const response = await api<Response>(path);
  const blob = await response.blob();
  const disposition = response.headers.get('content-disposition') ?? '';
  const encoded = disposition.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
  const filename = encoded ? decodeURIComponent(encoded) : 'lexvault-document';
  return { blob, filename };
}
