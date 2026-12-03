import react from '@vitejs/plugin-react'
import process from 'node:process'
import { defineConfig, loadEnv } from 'vite'

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  if (mode === 'vercel') {
    const api = loadEnv(mode, process.cwd(), 'VITE_').VITE_API_URL?.trim()
    if (api) {
      const endpoint = new URL(api)
      if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
        throw new Error('Set VITE_API_URL to a hosted HTTPS API base URL without credentials, a query, or a fragment.')
      }
    }
  }
  return { plugins: [react()] }
})
