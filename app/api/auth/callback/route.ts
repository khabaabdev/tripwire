import { NextResponse } from 'next/server';
import { decodeOAuthState, exchangeCode, fetchUserInfo, publicOrigin, readCookie, createSessionToken, SESSION_COOKIE, STATE_COOKIE, stateCookieName } from '@/lib/auth';
import { upsertUser } from '@/lib/db';

export async function GET(request: Request) {
  const url = new URL(request.url);
  const origin = publicOrigin(request);
  const redirect = (message?: string) => NextResponse.redirect(`${origin}/${message ? `?authError=${encodeURIComponent(message)}` : ''}`);
  const state = url.searchParams.get('state');
  const code = url.searchParams.get('code');
  const parsed = state ? decodeOAuthState(state) : null;
  const nonce = parsed?.nonce;
  const cookieNonce = readCookie(request, stateCookieName());
  if (!parsed || !nonce || !cookieNonce || nonce !== cookieNonce || parsed.redirectUri !== `${origin}/api/auth/callback` || !code) return redirect('Sign-in could not be verified. Please try again.');

  try {
    const exchanged = await exchangeCode(code, parsed.redirectUri);
    if (!exchanged.accessToken) throw new Error('Missing OAuth access token.');
    const user = await fetchUserInfo(exchanged.accessToken);
    await upsertUser(user);
    const token = await createSessionToken(user);
    const response = redirect();
    response.cookies.set(STATE_COOKIE, '', { httpOnly: true, maxAge: 0, path: '/', sameSite: 'lax', secure: true });
    response.cookies.set(SESSION_COOKIE, token, { httpOnly: true, maxAge: 60 * 60 * 24 * 30, path: '/', sameSite: 'none', secure: true });
    return response;
  } catch {
    return redirect('Sign-in is temporarily unavailable. Please try again.');
  }
}
