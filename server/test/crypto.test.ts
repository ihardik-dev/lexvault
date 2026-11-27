import { decryptFile, encryptFile, sha256, constantTimeHexEqual } from '../src/utils/crypto';

describe('file encryption and integrity primitives', () => {
  it('encrypts each file with independent per-version key material and decrypts it', () => {
    const original = Buffer.from('LexVault evidence sample — do not alter');
    const first = encryptFile(original);
    const second = encryptFile(original);
    expect(first.ciphertext.equals(original)).toBe(false);
    expect(first.ciphertext.equals(second.ciphertext)).toBe(false);
    expect(first.metadata.iv).not.toBe(second.metadata.iv);
    expect(first.metadata.wrappedKey.ciphertext).not.toBe(second.metadata.wrappedKey.ciphertext);
    expect(decryptFile(first.ciphertext, first.metadata)).toEqual(original);
    expect(first.sha256).toBe(sha256(original));
  });

  it('rejects ciphertext tampering through the GCM authentication tag', () => {
    const encrypted = encryptFile(Buffer.from('important evidence'));
    const tampered = Buffer.from(encrypted.ciphertext);
    tampered[0] = (tampered[0] ?? 0) ^ 0xff;
    expect(() => decryptFile(tampered, encrypted.metadata)).toThrow();
  });

  it('compares equal-length hexadecimal hashes in constant time', () => {
    expect(constantTimeHexEqual('aabbcc', 'aabbcc')).toBe(true);
    expect(constantTimeHexEqual('aabbcc', 'aabbcd')).toBe(false);
    expect(constantTimeHexEqual('xyz', 'xyz')).toBe(false);
    expect(constantTimeHexEqual('aa', 'aaaa')).toBe(false);
  });
});
