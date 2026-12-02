import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL ?? 'http://localhost:3000'),
  title: 'Tripwire — AI-agent security scanner',
  description: 'Find prompt injection, hidden instructions, secrets and risky MCP permissions before your agent reads them.',
  icons: { icon: '/icon.svg' },
  openGraph: {
    title: 'Tripwire — AI-agent security scanner',
    description: 'Find prompt injection, hidden instructions, secrets and risky MCP permissions before your agent reads them.',
    images: ['/og-tripwire.svg'],
  },
  twitter: { card: 'summary_large_image', images: ['/og-tripwire.svg'] },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
