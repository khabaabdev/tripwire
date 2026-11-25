import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'Tripwire — AI-agent security scanner',
  description: 'Find prompt injection, hidden instructions, secrets and risky MCP permissions before your agent reads them.',
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
