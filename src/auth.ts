import crypto from 'node:crypto';
import { XloidApiError } from './errors.js';

export interface XloidAuthConfig {
  clientId: string;
  redirectUri: string;
  accountsBaseUrl?: string;
  apisBaseUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface XloidTokenResponse {
  access_token: string;
  id_token?: string;
  refresh_token?: string;
  token_type: string;
  expires_in: number;
  scope?: string;
}

export interface XloidUserInfo {
  sub: string;
  email?: string;
  email_verified?: boolean;
  preferred_username?: string;
  name?: string;
  picture?: string | null;
  locale?: string;
  zoneinfo?: string;
  theme?: string;
}

export class XloidAuth {
  private readonly clientId: string;
  private readonly redirectUri: string;
  private readonly accountsBaseUrl: string;
  private readonly apisBaseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(config: XloidAuthConfig) {
    this.clientId = config.clientId;
    this.redirectUri = config.redirectUri;
    this.accountsBaseUrl = (config.accountsBaseUrl ?? 'https://accounts.xloid.com').replace(/\/$/, '');
    this.apisBaseUrl = (config.apisBaseUrl ?? 'https://apis.xloid.com').replace(/\/$/, '');
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  public getAuthorizationUrl(params: {
    codeChallenge: string;
    state: string;
    scopes?: string[];
    nonce?: string;
  }): string {
    const scope = (params.scopes && params.scopes.length > 0 ? params.scopes : ['openid', 'profile', 'email']).join(' ');
    const query = new URLSearchParams({
      response_type: 'code',
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      scope,
      code_challenge: params.codeChallenge,
      code_challenge_method: 'S256',
      state: params.state,
    });
    if (params.nonce) {
      query.set('nonce', params.nonce);
    }
    return `${this.accountsBaseUrl}/oauth/authorize?${query.toString()}`;
  }

  public async exchangeCode(params: {
    code: string;
    codeVerifier: string;
  }): Promise<XloidTokenResponse> {
    return this.postJson<XloidTokenResponse>('/v1/oauth/token', {
      grant_type: 'authorization_code',
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      code: params.code,
      code_verifier: params.codeVerifier,
    });
  }

  public async refreshToken(refreshToken: string): Promise<XloidTokenResponse> {
    return this.postJson<XloidTokenResponse>('/v1/oauth/token', {
      grant_type: 'refresh_token',
      client_id: this.clientId,
      refresh_token: refreshToken,
    });
  }

  public async getUserInfo(accessToken: string): Promise<XloidUserInfo> {
    const res = await this.fetchImpl(`${this.apisBaseUrl}/v1/oauth/userinfo`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
      },
    });
    const json = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok || !json) {
      throw new XloidApiError({
        status: res.status,
        code: String((json?.error as { code?: string } | undefined)?.code ?? 'USERINFO_ERROR'),
        message: String((json?.error as { message?: string } | undefined)?.message ?? `UserInfo request failed (HTTP ${res.status})`),
        requestId: typeof json?.request_id === 'string' ? json.request_id : undefined,
      });
    }
    return (json.data ?? json) as XloidUserInfo;
  }

  public async revokeToken(refreshToken: string): Promise<void> {
    await this.postJson('/v1/oauth/revoke', {
      token: refreshToken,
      client_id: this.clientId,
    });
  }

  public async verifyIdToken(idToken: string): Promise<Record<string, unknown>> {
    const parts = idToken.split('.');
    if (parts.length !== 3) {
      throw new XloidApiError({ status: 401, code: 'INVALID_TOKEN', message: 'Malformed JWT format.' });
    }
    const [encodedHeader, encodedPayload, encodedSig] = parts;
    const header = JSON.parse(Buffer.from(encodedHeader, 'base64url').toString('utf8')) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== 'RS256') {
      throw new XloidApiError({ status: 401, code: 'INVALID_TOKEN', message: 'Only RS256 ID tokens are accepted.' });
    }

    const jwksRes = await this.fetchImpl(`${this.apisBaseUrl}/v1/oauth/jwks.json`);
    if (!jwksRes.ok) {
      throw new XloidApiError({ status: jwksRes.status, code: 'JWKS_ERROR', message: 'Failed to fetch Xloid JWKS.' });
    }
    const jwks = (await jwksRes.json()) as { keys?: Array<Record<string, unknown>> };
    const matched = (jwks.keys ?? []).find((k) => !header.kid || k.kid === header.kid);
    if (!matched) {
      throw new XloidApiError({ status: 401, code: 'INVALID_TOKEN', message: 'Matching JWKS signing key not found.' });
    }

    const publicKey = crypto.createPublicKey({ key: matched as crypto.JsonWebKey, format: 'jwk' });
    const sigValid = crypto.verify(
      'RSA-SHA256',
      Buffer.from(`${encodedHeader}.${encodedPayload}`),
      publicKey,
      Buffer.from(encodedSig, 'base64url'),
    );
    if (!sigValid) {
      throw new XloidApiError({ status: 401, code: 'INVALID_SIGNATURE', message: 'ID token signature verification failed.' });
    }

    const payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8')) as Record<string, unknown>;
    if (typeof payload.exp === 'number' && payload.exp <= Math.floor(Date.now() / 1000)) {
      throw new XloidApiError({ status: 401, code: 'TOKEN_EXPIRED', message: 'ID token has expired.' });
    }
    if (payload.aud && payload.aud !== this.clientId) {
      throw new XloidApiError({ status: 401, code: 'INVALID_AUDIENCE', message: 'ID token audience mismatch.' });
    }
    return payload;
  }

  private async postJson<T>(path: string, body: Record<string, unknown>): Promise<T> {
    const res = await this.fetchImpl(`${this.apisBaseUrl}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
    });
    const json = (await res.json().catch(() => null)) as {
      ok?: boolean;
      data?: T;
      request_id?: string;
      error?: { code?: string; message?: string; details?: unknown };
    } | null;

    if (!res.ok) {
      throw new XloidApiError({
        status: res.status,
        code: json?.error?.code ?? 'OAUTH_ERROR',
        message: json?.error?.message ?? `OAuth request failed (HTTP ${res.status})`,
        requestId: json?.request_id,
        details: json?.error?.details,
      });
    }
    return (json?.data ?? json) as T;
  }
}
