/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        display: ['"Manrope"', "system-ui", "-apple-system", "sans-serif"],
        sans: ['"Inter"', "system-ui", "-apple-system", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        obsidian: {
          landing: "#050811",
          hero: "#060A16",
          canvas: "#070B14",
          surface: "#0B0F19",
          elevated: "#111827",
        },
        sovereign: {
          DEFAULT: "#2563EB",
          hover: "#3B82F6",
          deep: "#1D4ED8",
        },
      },
      backdropBlur: {
        xs: "2px",
      },
    },
  },
  plugins: [],
};
