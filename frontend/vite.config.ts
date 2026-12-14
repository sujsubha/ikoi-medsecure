import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development, /api is proxied to a locally running backend. /internal is never proxied.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": "http://localhost:8081" } },
});
