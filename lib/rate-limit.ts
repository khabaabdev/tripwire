type Bucket = { timestamps: number[] };
const buckets = new Map<string, Bucket>();

export function allowRequest(request: Request, name: string, limit: number, windowMs: number) {
  const ip = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || request.headers.get('x-real-ip') || 'sandbox-client';
  const key = `${name}:${ip}`;
  const now = Date.now();
  const bucket = buckets.get(key) ?? { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((timestamp) => now - timestamp < windowMs);
  if (bucket.timestamps.length >= limit) {
    const retryAfter = Math.max(1, Math.ceil((windowMs - (now - bucket.timestamps[0])) / 1000));
    buckets.set(key, bucket);
    return { allowed: false, retryAfter };
  }
  bucket.timestamps.push(now);
  buckets.set(key, bucket);
  return { allowed: true, retryAfter: 0 };
}
