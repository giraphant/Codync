/// <reference types="vite/client" />
import type { CodyncBridge } from '@shared/ipc.ts'

declare global {
  interface Window {
    codync: CodyncBridge
  }
}

export {}
