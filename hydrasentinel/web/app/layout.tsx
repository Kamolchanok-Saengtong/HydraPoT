import type { Metadata } from "next";
import { AiWidgetHost } from "./ai-host";
import { Providers } from "./providers";
import "./globals.css";

export const metadata: Metadata = {
  title: "HydraSentinel",
  description: "HydraPoT honeypot console",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        {/* Inter for text, JetBrains Mono for commands and indicators. */}
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="" />
        <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap" />
        <link rel="icon" href="/assets/hydrapot_logo.png" />
      </head>
      <body>
        <Providers>
          <AiWidgetHost>{children}</AiWidgetHost>
        </Providers>
      </body>
    </html>
  );
}
