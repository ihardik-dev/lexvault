import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { config } from '../config';

export interface EncryptionMetadata {
  iv: string;
  authTag: string;
  wrappedKey: { iv: string; authTag: string; ciphertext: string };
  keyId: string;
}

export function sha256(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function encryptFile(plaintext: Buffer): { ciphertext: Buffer; sha256: string; metadata: EncryptionMetadata } {
  const dataKey = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', dataKey, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const wrapIv = randomBytes(12);
  const wrapper = createCipheriv('aes-256-gcm', config.masterKey, wrapIv);
  const wrapped = Buffer.concat([wrapper.update(dataKey), wrapper.final()]);

  return {
    ciphertext,
    sha256: sha256(plaintext),
    metadata: {
      iv: iv.toString('hex'),
      authTag: authTag.toString('hex'),
      wrappedKey: { iv: wrapIv.toString('hex'), authTag: wrapper.getAuthTag().toString('hex'), ciphertext: wrapped.toString('hex') },
      keyId: 'env-master-v1'
    }
  };
}

export function decryptFile(ciphertext: Buffer, metadata: EncryptionMetadata): Buffer {
  const keyDecipher = createDecipheriv('aes-256-gcm', config.masterKey, Buffer.from(metadata.wrappedKey.iv, 'hex'));
  keyDecipher.setAuthTag(Buffer.from(metadata.wrappedKey.authTag, 'hex'));
  const dataKey = Buffer.concat([
    keyDecipher.update(Buffer.from(metadata.wrappedKey.ciphertext, 'hex')),
    keyDecipher.final()
  ]);
  const decipher = createDecipheriv('aes-256-gcm', dataKey, Buffer.from(metadata.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(metadata.authTag, 'hex'));
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function constantTimeHexEqual(a: string, b: string): boolean {
  if (!/^[a-f0-9]+$/i.test(a) || !/^[a-f0-9]+$/i.test(b) || a.length !== b.length || a.length % 2 !== 0) return false;
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

export function randomToken(bytes = 48): string {
  return randomBytes(bytes).toString('base64url');
}

export function hashToken(token: string): string {
  return sha256(token);
}
