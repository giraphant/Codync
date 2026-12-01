/// <reference types="vite/client" />
import type { CodyncBridge } from '../../desktop/src/shared/ipc.ts'

declare global {
  interface Window {
    codync: CodyncBridge
  }
}

export {}
