import { getThemeScript } from "@braedonsaunders/appkit-ui/theme-script";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// Applies the stored theme class before first paint (no flash of the wrong theme).
function themeScript(): Plugin {
  return {
    name: "wayline-theme-script",
    transformIndexHtml() {
      return [
        {
          tag: "script",
          children: getThemeScript({ defaultTheme: "dark", enableSystem: true }),
          injectTo: "head-prepend",
        },
      ];
    },
  };
}

export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss(), themeScript()],
  server: {
    // Mock mode never talks to a server.
    proxy: mode === "mock" ? undefined : { "/api": "http://127.0.0.1:8470" },
  },
  build: {
    // The Go server embeds this directory (internal/web, go:embed all:dist).
    // It is generated and never committed; public/.gitkeep keeps the
    // directory's placeholder in place after a clean build.
    outDir: "../internal/web/dist",
    emptyOutDir: true,
    chunkSizeWarningLimit: 800,
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    globals: true,
    css: false,
  },
}));
