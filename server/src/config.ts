import dotenv from 'dotenv';
import { existsSync } from 'node:fs';
import path from 'node:path';

const envPath = [path.resolve(__dirname, '../../.env'), path.resolve(__dirname, '../../../.env')].find(p => existsSync(p));
if (envPath) dotenv.config({ path: envPath });

function required(name: string, fallback?: string): string {
  const value = process.env[name] ?? fallback;
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

const developmentDefaults = process.env.NODE_ENV !== 'production';
const masterKey = required('MASTER_KEY', developmentDefaults ? '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' : undefined);
const jwtSecret = required('JWT_SECRET', developmentDefaults ? 'development-jwt-secret-change-this-before-deploying' : undefined);
const minioAccessKey = required('MINIO_ACCESS_KEY', developmentDefaults ? 'lexvault' : undefined);
const minioSecretKey = required('MINIO_SECRET_KEY', developmentDefaults ? 'lexvault-local-secret' : undefined);
if (!/^[a-fA-F0-9]{64}$/.test(masterKey)) {
  throw new Error('MASTER_KEY must be exactly 64 hexadecimal characters (32 bytes). Run npm run setup at the project root.');
}
if (!developmentDefaults && jwtSecret.length < 32) throw new Error('JWT_SECRET must contain at least 32 characters in production.');

export const config = {
  port: Number(process.env.PORT ?? 4000),
  nodeEnv: process.env.NODE_ENV ?? 'development',
  mongoUri: required('MONGO_URI', 'mongodb://127.0.0.1:27017/lexvault'),
  jwtSecret,
  masterKey: Buffer.from(masterKey, 'hex'),
  minio: {
    endPoint: process.env.MINIO_ENDPOINT ?? '127.0.0.1',
    port: Number(process.env.MINIO_PORT ?? 9000),
    useSSL: process.env.MINIO_USE_SSL === 'true',
    accessKey: minioAccessKey,
    secretKey: minioSecretKey,
    bucket: process.env.MINIO_BUCKET ?? 'lexvault-encrypted'
  },
  corsOrigin: process.env.CORS_ORIGIN ?? 'http://localhost:5173',
  cookieSecure: process.env.COOKIE_SECURE === 'true',
  enableDemoTamper: process.env.ENABLE_DEMO_TAMPER !== 'false',
  accessTokenMinutes: Number(process.env.ACCESS_TOKEN_MINUTES ?? 15),
  refreshTokenDays: Number(process.env.REFRESH_TOKEN_DAYS ?? 7)
};
