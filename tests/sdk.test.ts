import crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import {
  generatePkcePair,
  verifyWebhookSignature,
  XloidApiError,
  XloidAuth,
  XloidClient,
} from '../src/index.js';

describe('@xloid/sdk', () => {
  it('generates RFC 7636 S256 PKCE pairs and authorization URL', () => {
    const pkce = generatePkcePair();
    expect(pkce.codeChallengeMethod).toBe('S256');
    expect(pkce.codeVerifier.length).toBeGreaterThanOrEqual(43);
    expect(pkce.codeChallenge).toBe(
      crypto.createHash('sha256').update(pkce.codeVerifier).digest('base64url'),
    );

    const auth = new XloidAuth({
      clientId: 'xld_sso_demo',
      redirectUri: 'https://partner.example.com/callback',
    });
    const url = new URL(
      auth.getAuthorizationUrl({
        codeChallenge: pkce.codeChallenge,
        state: pkce.state,
        scopes: ['openid', 'profile', 'email'],
      }),
    );
    expect(url.origin).toBe('https://accounts.xloid.com');
    expect(url.pathname).toBe('/oauth/authorize');
    expect(url.searchParams.get('client_id')).toBe('xld_sso_demo');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  });

  it('exchanges code, fetches userinfo, and verifies RS256 ID token via JWKS', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = { ...(publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid: 'k1', alg: 'RS256', use: 'sig' };

    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'k1' })).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        sub: 'user-123',
        aud: 'xld_sso_demo',
        exp: Math.floor(Date.now() / 1000) + 3600,
      }),
    ).toString('base64url');
    const sig = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${payload}`), privateKey).toString('base64url');
    const idToken = `${header}.${payload}.${sig}`;

    const mockFetch = vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith('/v1/oauth/token')) {
        return new Response(
          JSON.stringify({ access_token: 'at_123', id_token: idToken, token_type: 'Bearer', expires_in: 900 }),
          { status: 200 },
        );
      }
      if (url.endsWith('/v1/oauth/userinfo')) {
        return new Response(JSON.stringify({ sub: 'user-123', email: 'dev@xloid.com', name: 'Dev' }), { status: 200 });
      }
      if (url.endsWith('/v1/oauth/jwks.json')) {
        return new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    }) as unknown as typeof fetch;

    const auth = new XloidAuth({
      clientId: 'xld_sso_demo',
      redirectUri: 'https://partner.example.com/callback',
      fetchImpl: mockFetch,
    });

    const tokens = await auth.exchangeCode({ code: 'auth_code_1234567890', codeVerifier: 'v'.repeat(48) });
    expect(tokens.access_token).toBe('at_123');

    const user = await auth.getUserInfo(tokens.access_token);
    expect(user.sub).toBe('user-123');

    const verified = await auth.verifyIdToken(tokens.id_token!);
    expect(verified.sub).toBe('user-123');
  });

  it('caches client_credentials Bearer token and surfaces XloidApiError on 402', async () => {
    let tokenCalls = 0;
    const mockFetch = vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith('/v1/oauth/token')) {
        tokenCalls++;
        return new Response(
          JSON.stringify({ ok: true, data: { access_token: 'app_tok_1', expires_in: 3600 } }),
          { status: 200 },
        );
      }
      if (url.endsWith('/v1/ping')) {
        return new Response(
          JSON.stringify({ ok: true, data: { pong: true, environment: 'sandbox', app_id: 'a1', billed_idr: 0, timestamp: '2026-12-07T00:00:00Z' } }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ ok: false, request_id: 'req_402', error: { code: 'INSUFFICIENT_BALANCE', message: 'Saldo kurang' } }),
        { status: 402 },
      );
    }) as unknown as typeof fetch;

    const client = new XloidClient({
      clientId: 'xld_sbx_12345678',
      clientSecret: 'xsk_sbx_1234567890abcdef',
      fetchImpl: mockFetch,
    });

    const ping1 = await client.ping();
    const ping2 = await client.ping();
    expect(ping1.pong).toBe(true);
    expect(ping2.pong).toBe(true);
    expect(tokenCalls).toBe(1);

    await expect(client.getSampleStatus()).rejects.toBeInstanceOf(XloidApiError);
  });

  it('verifies HMAC-SHA256 webhook signatures with replay protection', () => {
    const secret = 'whsec_test_123456';
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = '{"event":"ping"}';
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

    expect(verifyWebhookSignature({ secret, timestamp: ts, rawBody, signatureHex: sig })).toBe(true);
    expect(verifyWebhookSignature({ secret, timestamp: ts, rawBody, signatureHex: '0'.repeat(64) })).toBe(false);
  });
});
