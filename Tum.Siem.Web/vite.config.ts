import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { resolve } from 'path'
import { defineConfig } from 'vite'

const uiExtensionsEntry =
  process.env.VITE_UI_EXTENSIONS_ENTRY ||
  resolve(import.meta.dirname, 'src/extensions/defaultExtensions.ts')

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
  ],
  resolve: {
    alias: {
      '@tum-ui-extensions': uiExtensionsEntry,
      '@tum-siem-core': resolve(import.meta.dirname, 'src'),
      react: resolve(import.meta.dirname, 'node_modules/react'),
      'react/jsx-runtime': resolve(import.meta.dirname, 'node_modules/react/jsx-runtime'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'https://localhost:5001',
        changeOrigin: true,
        secure: false,
      },
      '/oauth2': {
        target: 'https://localhost:5001',
        changeOrigin: true,
        secure: false,
      },
      '/.well-known': {
        target: 'https://localhost:5001',
        changeOrigin: true,
        secure: false,
      },
      '/range': {
        target: 'http://localhost:5040',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: resolve(import.meta.dirname, '../Tum.Siem.Server/wwwroot'),
    emptyOutDir: true,
    sourcemap: false,
  },
})
