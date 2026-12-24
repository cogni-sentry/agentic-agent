import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const guardTarget = process.env.GUARD_TARGET || "http://127.0.0.1:18081";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
    proxy: {
      "/api": {
        target: guardTarget,
        changeOrigin: false,
      },
    },
  },
  preview: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
    proxy: {
      "/api": {
        target: guardTarget,
        changeOrigin: false,
      },
    },
  },
});
