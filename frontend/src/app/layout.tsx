import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberMind Lite SOC",
  description: "Adaptive multi-agent SOC incident investigation dashboard",
};

const THEME_INIT_SCRIPT = `(function(){try{var t=localStorage.getItem('cybermind-theme-mode');var light=t==='light'||(t==='system'&&window.matchMedia('(prefers-color-scheme: light)').matches);document.documentElement.dataset.theme=light?'light':'dark';}catch(e){document.documentElement.dataset.theme='dark';}})();`;

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="bg-[#06090f] font-sans text-zinc-100 antialiased">{children}</body>
    </html>
  );
}
