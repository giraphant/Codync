import { resolve } from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

const desktopRoot = resolve(__dirname, '../desktop')
const desktopRenderer = resolve(desktopRoot, 'src/renderer')
const desktopShared = resolve(desktopRoot, 'src/shared')
const soloEntry = resolve(__dirname, 'src/entry.ts')

/**
 * Allows the unmodified `apps/desktop/src/renderer` sources (which live outside `apps/solo-tauri/`)
 * to resolve bare npm imports (`react`, `@xterm/xterm`, `lucide`, `qrcode`, `yaml`, etc.) against
 * `apps/solo-tauri/node_modules` even when `apps/desktop/node_modules` is not installed.
 */
function resolveDesktopDepsFromSolo(): Plugin {
  return {
    name: 'codync-resolve-desktop-deps-from-solo',
    enforce: 'pre',
    async resolveId(source, importer, options) {
      if (!importer || source.startsWith('.') || source.startsWith('/') || source.startsWith('\0') || source.startsWith('@shared/') || source.startsWith('@desktop-renderer/')) {
        return null
      }
      if (!importer.startsWith(desktopRoot)) return null
      return this.resolve(source, soloEntry, { ...options, skipSelf: true })
    },
  }
}

export default defineConfig({
  root: __dirname,
  publicDir: resolve(desktopRenderer, 'public'),
  clearScreen: false,
  plugins: [resolveDesktopDepsFromSolo(), react()],
  resolve: {
    alias: {
      '@shared': desktopShared,
      '@desktop-renderer': desktopRenderer,
    },
    dedupe: ['react', 'react-dom'],
  },
  server: {
    port: 1420,
    strictPort: true,
    fs: {
      allow: [__dirname, desktopRoot],
    },
  },
  build: {
    outDir: resolve(__dirname, 'dist'),
    emptyOutDir: true,
    target: 'safari17',
    sourcemap: false,
  },
})
