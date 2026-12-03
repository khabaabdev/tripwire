import { NextResponse } from 'next/server';
import { getSessionUser } from '@/lib/auth';
import { deleteReport, listReports, saveReport } from '@/lib/db';
import { maskSharedReport } from '@/lib/share';
import type { ScanReport } from '@/lib/types';

function isScanReport(value: unknown): value is ScanReport {
  if (!value || typeof value !== 'object') return false;
  const report = value as Partial<ScanReport>;
  return typeof report.id === 'string'
    && typeof report.sourceLabel === 'string'
    && typeof report.verdict === 'string'
    && typeof report.score === 'number'
    && Array.isArray(report.files)
    && Array.isArray(report.findings)
    && report.sourceLabel.length <= 500;
}

export async function GET(request: Request) {
  const user = await getSessionUser(request);
  if (!user) return NextResponse.json({ error: 'Sign in to view saved reports.' }, { status: 401 });
  try {
    return NextResponse.json({ reports: await listReports(user) }, { headers: { 'Cache-Control': 'no-store' } });
  } catch {
    return NextResponse.json({ error: 'Saved reports are temporarily unavailable.' }, { status: 503 });
  }
}

export async function POST(request: Request) {
  const user = await getSessionUser(request);
  if (!user) return NextResponse.json({ error: 'Sign in to save reports.' }, { status: 401 });
  try {
    const body = await request.json() as { report?: unknown };
    if (!isScanReport(body.report)) return NextResponse.json({ error: 'Tripwire received an invalid report.' }, { status: 400 });
    const serialized = JSON.stringify(body.report);
    if (serialized.length > 1_500_000) return NextResponse.json({ error: 'This report is too large to save.' }, { status: 413 });
    const savedId = await saveReport(user, maskSharedReport(body.report));
    return NextResponse.json({ savedId });
  } catch {
    return NextResponse.json({ error: 'Saved reports are temporarily unavailable.' }, { status: 503 });
  }
}

export async function DELETE(request: Request) {
  const user = await getSessionUser(request);
  if (!user) return NextResponse.json({ error: 'Sign in to delete saved reports.' }, { status: 401 });
  const savedId = new URL(request.url).searchParams.get('id');
  if (!savedId || !/^[0-9a-f-]{36}$/i.test(savedId)) return NextResponse.json({ error: 'Invalid saved report id.' }, { status: 400 });
  try {
    await deleteReport(user, savedId);
    return NextResponse.json({ ok: true });
  } catch {
    return NextResponse.json({ error: 'Saved reports are temporarily unavailable.' }, { status: 503 });
  }
}
