import { detectAllowedFile } from '../src/utils/files';

describe('upload magic-byte validation', () => {
  it('accepts PDF content with a PDF extension', () => {
    expect(detectAllowedFile(Buffer.from('%PDF-1.7 sample'), 'record.pdf').mimeType).toBe('application/pdf');
  });
  it('accepts PNG signature with a PNG extension', () => {
    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    expect(detectAllowedFile(png, 'photo.png').mimeType).toBe('image/png');
  });
  it('accepts JPEG and DOCX signatures with matching extensions', () => {
    expect(detectAllowedFile(Buffer.from([0xff, 0xd8, 0xff, 0xe0]), 'photo.jpeg').mimeType).toBe('image/jpeg');
    const mockDocx = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from('word/document.xml')]);
    expect(detectAllowedFile(mockDocx, 'statement.docx').mimeType).toContain('wordprocessingml.document');
  });
  it('rejects a plain ZIP renamed to DOCX without OOXML markers', () => {
    expect(() => detectAllowedFile(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]), 'archive.docx')).toThrow();
  });
  it('rejects an extension spoof where content does not match', () => {
    expect(() => detectAllowedFile(Buffer.from('%PDF-1.7'), 'record.png')).toThrow();
  });
  it('rejects unsupported file signatures', () => {
    expect(() => detectAllowedFile(Buffer.from('plain text'), 'notes.txt')).toThrow();
  });
});
