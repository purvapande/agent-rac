import type { Metadata } from "next";
import type { ReactNode } from "react";

import { QueryProvider } from "@/components/providers/QueryProvider";
import { Toaster } from "@/components/ui/toaster";

import "./globals.css";

export const metadata: Metadata = {
  title: "Agent RAC — Access Control",
  description: "Review, modify, and edit AI agent permissions and access control policies.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-background font-sans antialiased">
        <QueryProvider>
          <main className="mx-auto max-w-6xl py-6">{children}</main>
          <Toaster />
        </QueryProvider>
      </body>
    </html>
  );
}
