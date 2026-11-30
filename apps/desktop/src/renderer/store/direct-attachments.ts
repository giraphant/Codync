import { useEffect } from 'react'
import type { DirectComputer, DirectPairingInput, DirectState } from '@shared/direct'
import type { Computer } from '@shared/models'
import { DirectChannelTransport } from '../client/host-client'
import { Observable, useModel } from '../lib/observable'
import type { AppModel } from './app-model'
import { BotStore } from './bot-store'

const empty: DirectState = { computers: [], pairing: { kind: 'idle' } }

/** Direct paired computers state mirrored from the main process (`main/direct.ts`). */
class DirectModel extends Observable {
  state: DirectState = empty
  private started = false

  start() {
    if (this.started) return
    this.started = true
    window.codync.direct.onChange((state) => {
      this.state = state
      this.changed()
    })
    void window.codync.direct.state().then((state) => {
      this.state = state
      this.changed()
    })
  }

  isDirect(computerId: string) {
    return this.state.computers.some((c) => c.id === computerId)
  }

  pair(input: DirectPairingInput) {
    return window.codync.direct.pair(input)
  }

  cancelPair() {
    window.codync.direct.cancelPair()
  }

  remove(computerId: string) {
    return window.codync.direct.remove(computerId)
  }

  updateUrls(computerId: string, urls: string[]) {
    return window.codync.direct.updateUrls(computerId, urls)
  }

  reconnect(computerId: string) {
    window.codync.direct.reconnect(computerId)
  }
}

export const directModel = new DirectModel()

export function useDirect() {
  useEffect(() => directModel.start(), [])
  return useModel(directModel)
}

/**
 * Attaches each paired direct computer to `AppModel` as a `BotStore` over `DirectChannelTransport`,
 * and detaches it when removed. Call once from `ChatWindow`.
 */
export function useDirectAttachments(app: AppModel) {
  useEffect(() => {
    directModel.start()
    const attached = new Map<string, { store: BotStore; signKey: string; pairedAt: number; unsub: () => void }>()

    const syncMeta = (c: DirectComputer, store: BotStore) => {
      const h = store.hello
      if (!h) return
      const name = h.name?.trim()
      const device = h.device ?? null
      const urls = Array.isArray((h as { urls?: unknown }).urls) ? ((h as { urls?: string[] }).urls ?? []) : []
      if ((name && name !== c.name) || device !== (c.device ?? null) || urls.some((u) => !c.urls.includes(u))) {
        void window.codync.direct.updateMeta(c.id, { name: name || c.name, device, urls })
      }
    }

    const attach = (c: DirectComputer) => {
      const prev = attached.get(c.id)
      prev?.unsub()
      const computer: Computer = {
        id: c.id,
        name: c.name,
        signKey: c.signKey,
        boxKey: c.boxKey ?? null,
        urls: [...c.urls],
        device: c.device ?? null,
        color: c.color ?? null,
      }
      const store = new BotStore(computer, false, () => new DirectChannelTransport(c.id))
      const unsub = store.subscribe(() => {
        const latest = directModel.state.computers.find((x) => x.id === c.id)
        if (latest) syncMeta(latest, store)
      })
      app.attach(computer, store)
      attached.set(c.id, { store, signKey: c.signKey, pairedAt: c.pairedAt, unsub })
    }

    const sync = () => {
      const live = new Map(directModel.state.computers.map((c) => [c.id, c]))
      for (const [id, c] of live) {
        const current = app.store(id)
        const entry = attached.get(id)
        // Never displace a higher-capability local or SSH loopback store; if it later disconnects,
        // `app.subscribe(sync)` runs again and attaches the direct channel cleanly.
        if (current?.isLoopback) {
          if (entry) {
            entry.unsub()
            attached.delete(id)
          }
          continue
        }
        // Re-attach when re-paired (`pairedAt` changes) even if `signKey` stayed identical,
        // so a revoked store whose event loop stopped comes back online immediately.
        if (entry && entry.signKey === c.signKey && entry.pairedAt === c.pairedAt && current === entry.store) continue
        attach(c)
      }
      for (const [id, entry] of attached) {
        if (live.has(id)) continue
        entry.unsub()
        attached.delete(id)
        if (app.store(id) === entry.store) app.detach(id)
      }
    }

    sync()
    const offDirect = directModel.subscribe(sync)
    const offApp = app.subscribe(sync)
    return () => {
      offDirect()
      offApp()
      for (const [id, entry] of attached) {
        entry.unsub()
        if (app.store(id) === entry.store) app.detach(id)
      }
      attached.clear()
    }
  }, [app])
}
