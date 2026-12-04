import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// In dev, the API runs on :8000 (uvicorn server:app); /api is proxied so there is no CORS.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { '/api': 'http://localhost:8000' },
  },
})
