/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        display: ['"Manrope"', "system-ui", "-apple-system", "sans-serif"],
        sans: ['"Inter"', "system-ui", "-apple-system", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        sovereign: {
          DEFAULT: "#1E3A8A",
          hover: "#1E40AF",
          soft: "#EFF6FF",
          border: "#BFDBFE",
        },
        canvas: "#F8FAFC",
        ink: {
          primary: "#0F172A",
          secondary: "#475569",
          muted: "#64748B",
        },
        hairline: "#E2E8F0",
      },
    },
  },
  plugins: [],
};
