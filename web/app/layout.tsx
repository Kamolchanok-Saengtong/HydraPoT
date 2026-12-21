import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { Sidebar } from "@/components/Sidebar";
import { Providers } from "./providers";
import "./globals.css";

// Self-hosted at build time: the dashboard makes no request to Google at runtime.
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono-jb", display: "swap" });

export const metadata: Metadata = {
  title: "HydraSentinel",
  description: "HydraPoT honeypot monitoring",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${mono.variable}`}>
      <body>
        <Providers>
          <div className="shell">
            <Sidebar />
            <main className="content">{children}</main>
          </div>
        </Providers>
      </body>
    </html>
  );
}
