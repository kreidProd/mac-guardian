import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'Mac Guardian — Offline SOC & Local Model Command',
  description: '100% offline macOS security audit console and local Ollama model switcher',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen selection:bg-emerald-500/25">{children}</body>
    </html>
  );
}
