import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    // Same origin as production, where FastAPI serves both the API and the SPA.
    proxy: { "/api": "http://127.0.0.1:8080" },
  },
  test: { environment: "jsdom" },
});
