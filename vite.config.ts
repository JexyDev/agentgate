import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  root: path.resolve(import.meta.dirname, "web"),
  plugins: [react(), tailwindcss()],
  build: {
    outDir: path.resolve(import.meta.dirname, "dist-web"),
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:3400",
      "/mcp": "http://127.0.0.1:3400",
      "/health": "http://127.0.0.1:3400",
      "/ready": "http://127.0.0.1:3400",
      "/metrics": "http://127.0.0.1:3400",
    },
  },
});
