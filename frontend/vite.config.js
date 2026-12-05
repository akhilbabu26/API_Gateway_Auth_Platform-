import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/auth': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/t/': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/tenants': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/control': {
        target: 'http://localhost:8083',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/control/, ''),
      },
    },
  },
})
