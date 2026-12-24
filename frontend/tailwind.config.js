/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#0a0e13",
          surface: "#111720",
          elevated: "#17202b",
          border: "#223041",
          muted: "#7c8ea3",
          text: "#e2e8f0",
          emerald: "#10b981",
          cyan: "#06b6d4",
          amber: "#f59e0b",
          danger: "#ef4444",
        },
      },
    },
  },
  plugins: [],
};
