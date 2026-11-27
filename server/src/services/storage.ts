import { Client } from 'minio';
import { config } from '../config';

const client = new Client({
  endPoint: config.minio.endPoint,
  port: config.minio.port,
  useSSL: config.minio.useSSL,
  accessKey: config.minio.accessKey,
  secretKey: config.minio.secretKey
});

export async function initializeStorage(): Promise<void> {
  let lastError: unknown;
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      const exists = await client.bucketExists(config.minio.bucket);
      if (!exists) await client.makeBucket(config.minio.bucket);
      return;
    } catch (error) {
      lastError = error;
      await new Promise(resolve => setTimeout(resolve, Math.min(1000 + attempt * 250, 3000)));
    }
  }
  throw lastError ?? new Error('Could not initialize MinIO bucket.');
}

export async function putEncryptedObject(key: string, data: Buffer): Promise<void> {
  await client.putObject(config.minio.bucket, key, data, data.length, { 'Content-Type': 'application/octet-stream', 'x-amz-meta-encrypted': 'true' });
}

export async function getObjectBuffer(key: string): Promise<Buffer> {
  const stream = await client.getObject(config.minio.bucket, key);
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks);
}

export async function removeObject(key: string): Promise<void> {
  await client.removeObject(config.minio.bucket, key);
}

export async function tamperObject(key: string): Promise<void> {
  const existing = await getObjectBuffer(key);
  if (existing.length === 0) throw new Error('Stored object is empty; cannot tamper it.');
  const changed = Buffer.from(existing);
  changed[Math.floor(changed.length / 2)] = (changed[Math.floor(changed.length / 2)] ?? 0) ^ 0xff;
  await putEncryptedObject(key, changed);
}

export { client as minioClient };
