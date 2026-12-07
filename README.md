# @xloid/sdk (Node.js / TypeScript)

Official zero-dependency SDK for integrating **Login with Xloid (OAuth 2.0 / OIDC + PKCE)** and **Xloid Public APIs (`apis.xloid.com`)**.

## Installation

```bash
npm install @xloid/sdk
```

## 1. Login with Xloid (OAuth 2.0 + PKCE)

```ts
import { XloidAuth, generatePkcePair } from '@xloid/sdk';

const auth = new XloidAuth({
  clientId: process.env.XLOID_OIDC_CLIENT_ID!,
  redirectUri: 'https://yourapp.com/auth/xloid/callback',
});

// Step 1: Redirect user to Xloid Accounts
const pkce = generatePkcePair();
// Save pkce.codeVerifier & pkce.state in user session
const authorizeUrl = auth.getAuthorizationUrl({
  codeChallenge: pkce.codeChallenge,
  state: pkce.state,
  scopes: ['openid', 'profile', 'email'],
});

// Step 2: Handle callback & verify ID Token
const tokens = await auth.exchangeCode({
  code: req.query.code,
  codeVerifier: session.codeVerifier,
});
const claims = await auth.verifyIdToken(tokens.id_token!);
const profile = await auth.getUserInfo(tokens.access_token);
```

## 2. Xloid Public APIs Client

```ts
import { XloidClient } from '@xloid/sdk';

const xloid = new XloidClient({
  clientId: process.env.XLOID_CLIENT_ID!,
  clientSecret: process.env.XLOID_CLIENT_SECRET!,
});

const ping = await xloid.ping();
const status = await xloid.getSampleStatus();
```

## 3. Webhook Signature Verification

```ts
import { verifyWebhookSignature } from '@xloid/sdk';

const ok = verifyWebhookSignature({
  secret: process.env.XLOID_WEBHOOK_SECRET!,
  timestamp: req.headers['x-timestamp'],
  rawBody: req.rawBody,
  signatureHex: req.headers['x-signature'],
});
```

## License
MIT
