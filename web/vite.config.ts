import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// `npm run dev`   -> console on :5173, API and OIDC endpoints proxied to Janus on :8080
// `npm run build` -> writes into the Spring Boot app, which serves it on :8080
const backend = "http://localhost:8080";
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: Object.fromEntries(["/api", "/oauth2", "/.well-known", "/userinfo", "/connect", "/scim", "/actuator"].map((p) => [p, backend])),
  },
  build: { outDir: "../src/main/resources/static", emptyOutDir: true },
});
