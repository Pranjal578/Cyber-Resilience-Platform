import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({
  variable: "--font-inter",
  subsets: ["latin"],
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-mono",
  subsets: ["latin"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "CyberResilience Platform — AI-Driven Security Operations",
  description:
    "AI-driven cyber resilience platform for critical national infrastructure. " +
    "Real-time threat detection, SOAR automation, and 3D attack path visualization " +
    "across IT, OT, and IoT environments.",
  keywords: [
    "cybersecurity", "SOAR", "threat detection", "ICS", "OT security",
    "anomaly detection", "MITRE ATT&CK", "zero trust", "defense in depth",
  ],
  robots: "noindex, nofollow",   // internal ops tool — not for public indexing
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${jetbrainsMono.variable} h-full antialiased`}
    >
      <body className="h-full bg-[#060d1a] text-white overflow-hidden">
        {children}
      </body>
    </html>
  );
}
