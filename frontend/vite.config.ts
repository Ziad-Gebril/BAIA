import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
    proxy: {
      '/dashboard': {
        target: 'http://api:8000',
        changeOrigin: true,
      },
      '/analytics': {
        target: 'http://api:8000',
        changeOrigin: true,
      },
      '/auth': {
        target: 'http://api:8000',
        changeOrigin: true,
      },
    },
  },
})
