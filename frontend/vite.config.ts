import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// Point the dev server at another backend with AEGIS_API_TARGET (default: `aegis serve`).
const target = process.env.AEGIS_API_TARGET || 'http://127.0.0.1:8765';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      '/api': target,
      '/proxy': target,
      '/ws': {
        target: target.replace(/^http/, 'ws'),
        ws: true,
      },
    },
  },
});
