import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "mcp-security-scanner results",
  description:
    "How well MCP tool-poisoning scanners work, measured on an open labelled benchmark.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <main>{children}</main>
      </body>
    </html>
  );
}
