import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "mcp-security-scanner results",
  description:
    "How well MCP tool-poisoning scanners work, measured on an open labelled benchmark.",
};

// GitHub Pages can't send headers, so the policy is a meta tag. Next inlines its start-up
// scripts, hence 'unsafe-inline'; what matters here is that nothing can reach another origin.
// Off in dev, where Next needs eval.
const POLICY = [
  "default-src 'none'",
  "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self'",
  "connect-src 'self'",
  "worker-src 'self' blob:",
  "form-action 'none'",
  "base-uri 'none'",
].join("; ");

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        {process.env.NODE_ENV === "production" && (
          <meta httpEquiv="Content-Security-Policy" content={POLICY} />
        )}
      </head>
      <body>
        <main>{children}</main>
      </body>
    </html>
  );
}
