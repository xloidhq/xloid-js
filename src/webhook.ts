import crypto from 'node:crypto';

export function verifyWebhookSignature(params: {
  secret: string;
  timestamp: string;
  rawBody: string | Buffer;
  signatureHex: string;
  toleranceSeconds?: number;
}): boolean {
  const ts = Number(params.timestamp);
  const tolerance = params.toleranceSeconds ?? 300;
  if (!Number.isFinite(ts)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > tolerance) return false;

  const bodyStr = Buffer.isBuffer(params.rawBody) ? params.rawBody.toString('utf8') : params.rawBody;
  const expected = crypto
    .createHmac('sha256', params.secret)
    .update(`${params.timestamp}.${bodyStr}`)
    .digest('hex');

  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(params.signatureHex.trim().toLowerCase(), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
