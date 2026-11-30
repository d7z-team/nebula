import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [
    vue(),
    {
      name: 'waysplice-embedded-assets',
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
      '/api/': 'http://127.0.0.1:8380'
    }
  },
  build: { license: { fileName: 'licenses.txt' } }
})
