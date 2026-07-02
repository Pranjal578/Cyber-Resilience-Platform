import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Required for Docker multi-stage standalone build
  output: "standalone",

  // Three.js ecosystem — ships raw ESM/JSX that must be transpiled
  transpilePackages: ["three", "@react-three/fiber", "@react-three/drei"],

  // Proxy /api/* → Flask
  // API_URL is a server-side env var (set to http://api:5000 in Docker)
  // Falls back to localhost:5000 for local dev
  async rewrites() {
    const apiBase = process.env.API_URL ?? "http://localhost:5000";
    return [
      {
        source: "/api/:path*",
        destination: `${apiBase}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
