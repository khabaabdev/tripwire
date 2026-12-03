import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import { oauthLoginUrl, STATE_COOKIE } from '@/lib/auth';

export async function GET(request: Request) {
  try {
    const nonce = randomUUID();
    const { url } = oauthLoginUrl(request, nonce);
    const response = NextResponse.redirect(url);
    response.headers.set('Cache-Control', 'no-store');
    response.cookies.set(STATE_COOKIE, nonce, { httpOnly: true, maxAge: 600, path: '/', sameSite: 'lax', secure: true });
    return response;
  } catch {
    return NextResponse.json({ error: 'Sign-in is not configured for this deployment.' }, { status: 503 });
  }
}
