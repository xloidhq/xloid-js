import { XloidApiError } from './errors.js';

export interface XloidClientConfig {
  clientId: string;
  clientSecret: string;
  apisBaseUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface XloidPingData {
  pong: boolean;
  environment: 'sandbox' | 'production';
  app_id: string;
  billed_idr: number;
  timestamp: string;
}

export interface XloidSampleStatusData {
  status: string;
  version: string;
  environment: 'sandbox' | 'production';
  app_id: string;
  business_id: string;
  billed_idr: number;
  simulated_production_cost_idr?: number;
  balance_after_idr: number | null;
  timestamp: string;
}

export class XloidClient {
  private readonly clientId: string;
  private readonly clientSecret: string;
  private readonly apisBaseUrl: string;
  private readonly fetchImpl: typeof fetch;

  private cachedToken: string | null = null;
  private tokenExpiresAtMs = 0;

  constructor(config: XloidClientConfig) {
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    this.apisBaseUrl = (config.apisBaseUrl ?? 'https://apis.xloid.com').replace(/\/$/, '');
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  public async getAccessToken(forceRefresh = false): Promise<string> {
    if (!forceRefresh && this.cachedToken && Date.now() < this.tokenExpiresAtMs - 60_000) {
      return this.cachedToken;
    }

    const res = await this.fetchImpl(`${this.apisBaseUrl}/v1/oauth/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        grant_type: 'client_credentials',
        client_id: this.clientId,
        client_secret: this.clientSecret,
      }),
    });

    const json = (await res.json().catch(() => null)) as {
      ok?: boolean;
      data?: { access_token: string; expires_in?: number };
      request_id?: string;
      error?: { code?: string; message?: string; details?: unknown };
    } | null;

    if (!res.ok || !json?.data?.access_token) {
      throw new XloidApiError({
        status: res.status,
        code: json?.error?.code ?? 'TOKEN_ERROR',
        message: json?.error?.message ?? `Failed to obtain Bearer token (HTTP ${res.status})`,
        requestId: json?.request_id,
        details: json?.error?.details,
      });
    }

    this.cachedToken = json.data.access_token;
    const ttlSeconds = typeof json.data.expires_in === 'number' ? json.data.expires_in : 3600;
    this.tokenExpiresAtMs = Date.now() + ttlSeconds * 1000;
    return this.cachedToken;
  }

  public async request<T>(
    path: string,
    options: { method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'; body?: unknown } = {},
  ): Promise<T> {
    const token = await this.getAccessToken();
    const method = options.method ?? 'GET';
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
    };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await this.fetchImpl(`${this.apisBaseUrl}${path}`, {
      method,
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });

    const json = (await res.json().catch(() => null)) as {
      ok?: boolean;
      data?: T;
      request_id?: string;
      error?: { code?: string; message?: string; details?: unknown };
    } | null;

    if (!res.ok || !json?.ok) {
      throw new XloidApiError({
        status: res.status,
        code: json?.error?.code ?? 'API_ERROR',
        message: json?.error?.message ?? `Xloid API request failed (HTTP ${res.status})`,
        requestId: json?.request_id,
        details: json?.error?.details,
      });
    }

    return json.data as T;
  }

  public ping(): Promise<XloidPingData> {
    return this.request<XloidPingData>('/v1/ping');
  }

  public getSampleStatus(): Promise<XloidSampleStatusData> {
    return this.request<XloidSampleStatusData>('/v1/sample/status');
  }
}
