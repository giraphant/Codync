import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'electron-vite'

import { parseBuildDefaultClientOnly } from './src/shared/client-mode'

// Fresh macOS checkouts must include SF Symbols without a separate manual icons step.
if (process.platform === 'darwin') {
  execFileSync('swift', [resolve('tools/export-symbols.swift')], { stdio: 'inherit' })
}

const defaultClientOnly = parseBuildDefaultClientOnly(process.env.CODYNC_DEFAULT_CLIENT_ONLY)

export default defineConfig({
  main: {
    define: {
      __CODYNC_DEFAULT_CLIENT_ONLY__: JSON.stringify(defaultClientOnly),
    },
  },
  preload: {},
  renderer: {
    resolve: { alias: { '@shared': resolve('src/shared') } },
    server: { fs: { allow: [resolve('..')] } },
    plugins: [react()],
    // Readable function names in error reports; the files are local, so size doesn't matter.
    build: { minify: false },
  },
})
