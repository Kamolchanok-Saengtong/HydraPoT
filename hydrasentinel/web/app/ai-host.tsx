"use client";
import { AlertToast } from "@/components/AlertToast";
import { AnalystProvider } from "@/components/AiWidget";
import { Sidebar } from "@/components/Sidebar";

export function AiWidgetHost({ children }: { children: React.ReactNode }) {
  return (
    <AnalystProvider>
      <div className="shell">
        <Sidebar />
        <main className="main" id="main">{children}</main>
      </div>
      <AlertToast />
    </AnalystProvider>
  );
}
