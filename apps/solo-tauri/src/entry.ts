import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { createTauriBridge, type TauriBootConfig } from './bridge.ts'
import { installDragRegionHandler } from './drag-region.ts'
import './webkit-compat.css'

declare global {
  interface Window {
    __CODYNC_TAURI_BOOT__?: Partial<TauriBootConfig>
  }
}

const currentWindow = getCurrentWindow()

// Install `window.codync` synchronously BEFORE loading the official desktop renderer so module-scope
// checks (`window.codync.platform`, `window.codync.clientOnly`, `window.codync.speech.available`) see it immediately.
const bridge = createTauriBridge(
  {
    invoke: (cmd, args) => invoke(cmd, args),
    listen: (event, handler) => listen(event, (e) => handler(e.payload as never)),
    clipboardWriteText: (text) => navigator.clipboard.writeText(text),
    clearLocalStorage: () => {
      try {
        localStorage.clear()
      } catch {}
    },
    reloadPage: () => location.reload(),
    onPageHide: (cb) => {
      window.addEventListener('pagehide', cb)
      return () => window.removeEventListener('pagehide', cb)
    },
  },
  window.__CODYNC_TAURI_BOOT__,
)

Object.defineProperty(window, 'codync', {
  value: bridge,
  writable: false,
  configurable: true,
})

installDragRegionHandler({
  startDragging: () => currentWindow.startDragging(),
  toggleMaximize: () => currentWindow.toggleMaximize(),
})

// Dynamic import guarantees the bundler can never evaluate renderer modules ahead of `window.codync`.
void import('@desktop-renderer/main').catch((error: unknown) => {
  const msg = error instanceof Error ? `${error.name}: ${error.message}` : String(error)
  console.error('[codync-solo-tauri] failed to boot renderer:', error)
  void invoke('app_log_error', { message: `Renderer boot failed: ${msg}` }).catch(() => {})
})
