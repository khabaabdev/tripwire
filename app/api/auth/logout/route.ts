import { NextResponse } from 'next/server';
import { publicOrigin, SESSION_COOKIE } from '@/lib/auth';

export async function GET(request: Request) {
  const response = NextResponse.redirect(publicOrigin(request));
  response.cookies.set(SESSION_COOKIE, '', { httpOnly: true, maxAge: 0, path: '/', sameSite: 'none', secure: true });
  return response;
}
