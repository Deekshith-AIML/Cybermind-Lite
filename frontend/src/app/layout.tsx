import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberMind Lite SOC",
  description: "Adaptive multi-agent SOC incident investigation dashboard",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
      <body className="bg-[#07090d] text-zinc-100 antialiased">{children}</body>
    </html>
  );
}
