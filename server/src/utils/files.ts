import path from 'node:path';

export interface ValidatedFileType { mimeType: string; extension: string }

export function detectAllowedFile(buffer: Buffer, originalName: string): ValidatedFileType {
  const ext = path.extname(originalName).toLowerCase();
  const signature = buffer.subarray(0, 8);
  let detected: ValidatedFileType | null = null;
  if (buffer.length >= 5 && buffer.subarray(0, 5).toString('ascii') === '%PDF-') detected = { mimeType: 'application/pdf', extension: '.pdf' };
  else if (
    signature.length >= 4 && signature[0] === 0x50 && signature[1] === 0x4b
    && [0x03, 0x05, 0x07].includes(signature[2] ?? -1) && [0x04, 0x06, 0x08].includes(signature[3] ?? -1)
    && (buffer.includes('word/') || buffer.includes('[Content_Types].xml'))
  ) detected = { mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', extension: '.docx' };
  else if (signature[0] === 0xff && signature[1] === 0xd8 && signature[2] === 0xff) detected = { mimeType: 'image/jpeg', extension: '.jpg' };
  else if (signature.equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) detected = { mimeType: 'image/png', extension: '.png' };

  if (!detected || (detected.extension !== ext && !(detected.mimeType === 'image/jpeg' && ext === '.jpeg'))) {
    throw Object.assign(new Error('Unsupported file or file extension does not match its contents. Allowed: PDF, DOCX, JPG, PNG.'), { statusCode: 400 });
  }
  return detected;
}
