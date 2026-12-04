import type { NextConfig } from "next";

// Static files only: the site is GitHub Pages, served under /mcp-security-scanner.
// BASE_PATH is empty for a local build.
const nextConfig: NextConfig = {
  output: "export",
  basePath: process.env.BASE_PATH ?? "",
  images: { unoptimized: true },
  trailingSlash: true,
};

export default nextConfig;
