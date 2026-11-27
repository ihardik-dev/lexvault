import { MockFraudProvider } from '../src/services/scanner';

describe('mock fraud scan adapter', () => {
  it('simulates a transient failure, then allows the audited manual retry to succeed', async () => {
    const provider = new MockFraudProvider();
    const input = { bytes: Buffer.from('sample'), filename: 'scan-fail.pdf', mimeType: 'application/pdf', attemptKey: 'version-1' };

    await expect(provider.scan(input)).rejects.toThrow('Simulated transient provider failure');
    await expect(provider.scan(input)).resolves.toMatchObject({ status: 'clean', provider: 'mock' });
  });

  it('keeps independent scan attempts independent and marks suspicious filenames as advisory', async () => {
    const provider = new MockFraudProvider();
    const input = { bytes: Buffer.from('sample'), filename: 'scan-fail-suspicious.pdf', mimeType: 'application/pdf', attemptKey: 'version-2' };

    await expect(provider.scan(input)).rejects.toThrow('Simulated transient provider failure');
    await expect(provider.scan(input)).resolves.toMatchObject({ status: 'suspicious', provider: 'mock', score: 0.91 });
  });
});
