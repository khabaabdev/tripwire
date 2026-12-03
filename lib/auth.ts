import { jwtVerify, SignJWT } from 'jose';

export const SESSION_COOKIE = 'webdev_app_session';
export const STATE_COOKIE = 'tripwire_oauth_state';
const SESSION_MAX_AGE = 60 * 60 * 24 * 30;

type OAuthState = { redirectUri: string; nonce: string };

export type AuthUser = {
  openId: string;
  email?: string;
  name?: string;
};

function env(name: string) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}

function base64Url(value: string) {
  return Buffer.from(value).toString('base64url');
}

function decodeBase64Url(value: string) {
  return Buffer.from(value, 'base64url').toString('utf8');
}

export function publicOrigin(request: Request) {
  const configured = process.env.NEXT_PUBLIC_SITE_URL?.replace(/\/$/, '');
  if (configured) return configured;
  const forwardedHost = request.headers.get('x-forwarded-host') ?? request.headers.get('host');
  const forwardedProto = request.headers.get('x-forwarded-proto') ?? 'https';
  return forwardedHost ? `${forwardedProto}://${forwardedHost}` : new URL(request.url).origin;
}

export function oauthLoginUrl(request: Request, nonce: string) {
  const redirectUri = `${publicOrigin(request)}/api/auth/callback`;
  const state = base64Url(JSON.stringify({ redirectUri, nonce } satisfies OAuthState));
  const url = new URL(`${env('MANUS_OAUTH_PORTAL_URL').replace(/\/$/, '')}/app-auth`);
  url.searchParams.set('appId', env('MANUS_PROJECT_ID'));
  url.searchParams.set('redirectUri', redirectUri);
  url.searchParams.set('state', state);
  url.searchParams.set('responseType', 'code');
  return { redirectUri, url };
}

export function decodeOAuthState(value: string): OAuthState | null {
  try {
    const state = JSON.parse(decodeBase64Url(value)) as Partial<OAuthState>;
    return typeof state.redirectUri === 'string' && typeof state.nonce === 'string' ? state as OAuthState : null;
  } catch {
    return null;
  }
}

export function readCookie(request: Request, name: string) {
  const cookies = request.headers.get('cookie')?.split(';') ?? [];
  const prefix = `${name}=`;
  const entry = cookies.find((cookie) => cookie.trim().startsWith(prefix));
  return entry ? decodeURIComponent(entry.trim().slice(prefix.length)) : undefined;
}

export function stateCookieName() {
  return STATE_COOKIE;
}

export async function createSessionToken(user: AuthUser) {
  return new SignJWT({ openId: user.openId, email: user.email, name: user.name, appId: env('MANUS_PROJECT_ID') })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(user.openId)
    .setIssuedAt()
    .setExpirationTime(`${SESSION_MAX_AGE}s`)
    .sign(new TextEncoder().encode(env('MANUS_JWT_SECRET')));
}

export async function getSessionUser(request: Request): Promise<AuthUser | null> {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, new TextEncoder().encode(env('MANUS_JWT_SECRET')), { algorithms: ['HS256'] });
    if (payload.appId && payload.appId !== env('MANUS_PROJECT_ID')) return null;
    const openId = typeof payload.openId === 'string' ? payload.openId : typeof payload.sub === 'string' ? payload.sub : '';
    if (!openId) return null;
    return {
      openId,
      email: typeof payload.email === 'string' ? payload.email : undefined,
      name: typeof payload.name === 'string' ? payload.name : undefined,
    };
  } catch {
    return null;
  }
}

export async function exchangeCode(code: string, redirectUri: string) {
  const response = await fetch(`${env('MANUS_OAUTH_API_URL').replace(/\/$/, '')}/webdev.v1.WebDevAuthPublicService/ExchangeToken`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ clientId: env('MANUS_PROJECT_ID'), grantType: 'authorization_code', code, redirectUri }),
    cache: 'no-store',
  });
  if (!response.ok) throw new Error('OAuth token exchange failed.');
  return await response.json() as { accessToken?: string };
}

export async function fetchUserInfo(accessToken: string) {
  const response = await fetch(`${env('MANUS_OAUTH_API_URL').replace(/\/$/, '')}/webdev.v1.WebDevAuthPublicService/GetUserInfo`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ accessToken }),
    cache: 'no-store',
  });
  if (!response.ok) throw new Error('OAuth identity lookup failed.');
  const body = await response.json() as { openId?: string; email?: string; name?: string };
  if (!body.openId) throw new Error('OAuth identity response was incomplete.');
  return { openId: body.openId, email: body.email, name: body.name } satisfies AuthUser;
}
