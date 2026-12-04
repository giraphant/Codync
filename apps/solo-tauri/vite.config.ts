import { resolve } from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig(({ command }) => {
  const desktop = resolve(__dirname, '.renderer', command === 'build' ? 'build' : 'dev', 'apps/desktop/src')
  const renderer = resolve(desktop, 'renderer')
  return {
    root: __dirname,
    publicDir: resolve(renderer, 'public'),
    clearScreen: false,
    plugins: [react()],
    resolve: {
      alias: {
        '@shared': resolve(desktop, 'shared'),
        '@desktop-renderer': renderer,
      },
      dedupe: ['react', 'react-dom'],
    },
    server: {
      port: 1420,
      strictPort: true,
    },
    build: {
      outDir: resolve(__dirname, 'dist'),
      emptyOutDir: true,
      target: 'safari17',
      sourcemap: false,
    },
  }
})
