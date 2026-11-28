import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

const backend = 'http://127.0.0.1:8380'
export default defineConfig({
  plugins: [
    vue(),
    {
      name: 'nebula-embedded-assets',
      generateBundle() {
        this.emitFile({ type: 'asset', fileName: '.gitkeep', source: '' })
        this.emitFile({
          type: 'asset',
          fileName: 'monaco-notices.txt',
          source: readFileSync(new URL('./node_modules/monaco-editor/ThirdPartyNotices.txt', import.meta.url))
        })
      }
    }
  ],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api/': {
        target: backend,
        changeOrigin: true,
        configure(proxy) {
          proxy.on('proxyReq', (outgoing, incoming) => {
            if (incoming.headers.origin === 'http://127.0.0.1:5173') outgoing.setHeader('Origin', backend)
          })
        }
      }
    }
  },
  build: { license: { fileName: 'licenses.txt' } }
})
