import type { DeviceLevel } from '@shared/alerts.ts'
import type { Appearance } from '@shared/appearance.ts'
import type { DirectComputer, DirectPairingInput, DirectState } from '@shared/direct.ts'
import type {
  AccountState,
  CallError,
  CodyncBridge,
  HostSnapshot,
  PickedFile,
  TraySummary,
  UpdateState,
  WindowCommand,
} from '@shared/ipc.ts'
import type { IslandScreen, IslandSummary } from '@shared/island.ts'
import type { SSHState } from '@shared/ssh.ts'
import { base64ToBytes, bytesToBase64 } from './base64.ts'

export interface TauriBootConfig {
  platform: CodyncBridge['platform']
  appName: string
  appScheme: string
  hostPort: number
  appVersion: string
  clientOnly: true
  computerName: string
  openedAtLogin: boolean
  debugOpen: string | null
}

export interface TauriRuntime {
  invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>
  listen<T>(event: string, handler: (payload: T) => void): Promise<() => void>
  clipboardWriteText?: (text: string) => Promise<void>
  clearLocalStorage?: () => void
  reloadPage?: () => void
  onPageHide?: (cb: () => void) => () => void
}

interface WireCallResult {
  ok: boolean
  value?: unknown
  error?: CallError
}

interface WirePickedFile {
  name: string
  dataBase64: string
  oversized?: boolean
}

interface WireStreamData {
  id: string
  line: string
}

interface WireStreamEnd {
  id: string
  error: CallError | null
}

const DEFAULT_BOOT: TauriBootConfig = {
  platform: 'darwin',
  appName: 'Codync Solo',
  appScheme: 'codync',
  hostPort: 0,
  appVersion: '2.63.0',
  clientOnly: true,
  computerName: 'Mac',
  openedAtLogin: false,
  debugOpen: null,
}

const DISABLED_HOST_ERROR: CallError = {
  status: 0,
  message: 'Local host is disabled in Codync Solo.',
}

const DISABLED_RELAY_ERROR: CallError = {
  status: 0,
  message: 'Cloud relay is disabled in Codync Solo.',
}

const DISABLED_HOST_SNAPSHOT: HostSnapshot = {
  state: { kind: 'disabled' },
  local: null,
  dev: false,
  logPath: '',
}

const DISABLED_ACCOUNT_STATE: AccountState = {
  ready: true,
  configured: false,
  busy: false,
  error: null,
  user: null,
  cloudURL: null,
}

const DISABLED_UPDATE_STATE: UpdateState = {
  supported: false,
  checking: false,
  availableVersion: null,
  downloadPercent: null,
  staged: false,
  installing: false,
  autoCheck: false,
  autoDownload: false,
  lastCheck: null,
  error: null,
}

const DISABLED_SSH_STATE: SSHState = {
  profiles: [],
  status: {},
  attachments: [],
  needsLinger: [],
}

const EMPTY_ISLAND_SCREEN: IslandScreen = {
  notch: null,
}

const EMPTY_ISLAND_SUMMARY: IslandSummary = {
  bots: [],
  permissions: [],
  usage: [],
}

const noop = () => {}
const noopUnsub = () => noop

function createEventHub(runtime: TauriRuntime) {
  const channels = new Map<string, { listeners: Set<(payload: unknown) => void>; ready: Promise<void> }>()

  function ensure<T>(event: string): { listeners: Set<(payload: unknown) => void>; ready: Promise<void> } {
    let entry = channels.get(event)
    if (!entry) {
      const listeners = new Set<(payload: unknown) => void>()
      const ready = runtime
        .listen<T>(event, (payload) => {
          for (const listener of [...listeners]) listener(payload)
        })
        .then(
          () => {},
          (err) => console.warn(`tauri bridge: failed to listen on ${event}:`, err),
        )
      entry = { listeners, ready }
      channels.set(event, entry)
    }
    return entry
  }

  function subscribe<T>(event: string, cb: (payload: T) => void): () => void {
    const entry = ensure<T>(event)
    const wrapped = cb as (payload: unknown) => void
    entry.listeners.add(wrapped)
    return () => {
      entry.listeners.delete(wrapped)
    }
  }

  return { ensure, subscribe }
}

/**
 * Builds the complete synchronous `window.codync` bridge backed by Tauri commands and events.
 * Pure client-only: local host, cloud, relay, SSH, updates, and analytics are strictly disabled.
 */
export function createTauriBridge(runtime: TauriRuntime, bootOverride?: Partial<TauriBootConfig>): CodyncBridge {
  const boot: TauriBootConfig = {
    ...DEFAULT_BOOT,
    ...bootOverride,
    platform: 'darwin',
    clientOnly: true,
    hostPort: 0,
  }

  const hub = createEventHub(runtime)
  const streamPrefix =
    typeof globalThis.crypto?.randomUUID === 'function'
      ? globalThis.crypto.randomUUID().slice(0, 8)
      : Math.random().toString(36).slice(2, 10)
  let streamSeq = 0
  let pairSeq = 0
  let activePairId: string | null = null
  const streams = new Map<string, { onData: (line: string) => void; onEnd: (error: CallError | null) => void }>()
  const streamClosers = new Map<string, () => void>()

  const streamDataReady = hub.ensure<WireStreamData>('direct:stream:data').ready
  const streamEndReady = hub.ensure<WireStreamEnd>('direct:stream:end').ready
  const streamsReady = Promise.all([streamDataReady, streamEndReady])

  hub.subscribe<WireStreamData>('direct:stream:data', (msg) => {
    streams.get(msg.id)?.onData(msg.line)
  })
  hub.subscribe<WireStreamEnd>('direct:stream:end', (msg) => {
    const entry = streams.get(msg.id)
    streams.delete(msg.id)
    streamClosers.delete(msg.id)
    entry?.onEnd(msg.error)
  })

  runtime.onPageHide?.(() => {
    for (const close of [...streamClosers.values()]) close()
    streamClosers.clear()
    streams.clear()
    void runtime.invoke('previews_clear').catch(noop)
  })

  let lastAttention: boolean | null = null
  let lastRemoteKeyboard: boolean | null = null

  const OVERSIZED_SENTINEL = { length: 100 * 1024 * 1024 + 1 } as unknown as Uint8Array
  const decodePicked = (files: WirePickedFile[]): PickedFile[] =>
    files.map((f) => ({
      name: f.name,
      data: f.oversized ? OVERSIZED_SENTINEL : base64ToBytes(f.dataBase64),
    }))

  const bridge: CodyncBridge = {
    platform: boot.platform,
    appName: boot.appName,
    appScheme: boot.appScheme,
    hostPort: 0,
    appVersion: boot.appVersion,
    clientOnly: true,
    computerName: boot.computerName,
    openedAtLogin: boot.openedAtLogin,
    debugOpen: boot.debugOpen,

    host: {
      snapshot: async () => ({ ...DISABLED_HOST_SNAPSHOT }),
      onChange: noopUnsub,
      install: noop,
      restart: noop,
      call: async () => {
        throw DISABLED_HOST_ERROR
      },
      stream: (_url, _token, _onData, onEnd) => {
        queueMicrotask(() => onEnd(DISABLED_HOST_ERROR))
        return noop
      },
    },

    channel: {
      call: async () => {
        throw DISABLED_RELAY_ERROR
      },
      stream: (_computerId, _signKey, _path, _onData, onEnd) => {
        queueMicrotask(() => onEnd(DISABLED_RELAY_ERROR))
        return noop
      },
      onPresence: noopUnsub,
    },

    direct: {
      state: () => runtime.invoke<DirectState>('direct_state'),
      onChange: (cb) => hub.subscribe<DirectState>('direct:change', cb),
      pair: (input: DirectPairingInput) => {
        const attemptId = `${streamPrefix}:pair:${++pairSeq}`
        activePairId = attemptId
        return runtime
          .invoke<{ ok: true; computer: DirectComputer } | { ok: false; message: string }>('direct_pair', {
            input,
            attemptId,
          })
          .finally(() => {
            if (activePairId === attemptId) activePairId = null
          })
      },
      cancelPair: () => {
        const attemptId = activePairId
        if (!attemptId) return
        activePairId = null
        void runtime.invoke('direct_cancel_pair', { attemptId }).catch(noop)
      },
      remove: (computerId: string) => runtime.invoke<void>('direct_remove', { computerId }),
      updateUrls: (computerId: string, urls: string[]) =>
        runtime.invoke<DirectComputer | null>('direct_update_urls', { computerId, urls }),
      updateMeta: (computerId: string, meta: { name?: string; device?: string | null; urls?: string[] }) =>
        runtime.invoke<void>('direct_update_meta', { computerId, meta }),
      reconnect: (computerId: string) => {
        void runtime.invoke('direct_reconnect', { computerId }).catch(noop)
      },
      async call(computerId: string, method: string, body: unknown, timeoutMs: number) {
        const result = await runtime.invoke<WireCallResult>('direct_call', {
          computerId,
          method,
          body: body ?? null,
          timeoutMs,
        })
        if (!result.ok) {
          throw result.error ?? { status: 0, message: 'Direct channel call failed.' }
        }
        return result.value
      },
      stream(computerId: string, path: string, onData: (line: string) => void, onEnd: (error: CallError | null) => void) {
        const id = `${streamPrefix}:${++streamSeq}`
        let closed = false
        let needsNativeClose = false
        let closeScheduled = false
        let openStarted = false
        let openDone = false
        let nativeCloseSent = false
        streams.set(id, { onData, onEnd })
        const openPromise = streamsReady
          .then(() => {
            if (closed || !streams.has(id)) return
            openStarted = true
            return runtime.invoke<void>('direct_stream_open', { id, computerId, path })
          })
          .catch((error: unknown) => {
            const entry = streams.get(id)
            streams.delete(id)
            streamClosers.delete(id)
            if (entry && !closed) {
              entry.onEnd({ status: 0, message: error instanceof Error ? error.message : String(error) })
            }
          })
          .finally(() => {
            openDone = true
          })
        const flushClose = () => {
          streamClosers.delete(id)
          if (nativeCloseSent || !openStarted) return
          nativeCloseSent = true
          void runtime.invoke('direct_stream_close', { id }).catch(noop)
        }
        const close = (immediate: boolean) => {
          if (!closed) {
            closed = true
            needsNativeClose = streams.delete(id)
          }
          if (!needsNativeClose) {
            streamClosers.delete(id)
            return
          }
          if (immediate || openDone) {
            flushClose()
          } else if (!closeScheduled) {
            closeScheduled = true
            void openPromise.finally(flushClose)
          }
        }
        streamClosers.set(id, () => close(true))
        return () => close(false)
      },
    },

    account: {
      state: async () => ({ ...DISABLED_ACCOUNT_STATE }),
      onChange: noopUnsub,
      signIn: async () => 'cancelled',
      signOut: async () => {},
      deleteAccount: async () => false,
      token: async () => {
        throw new Error('Cloud account is disabled in Codync Solo.')
      },
    },

    speech: {
      available: false,
      locales: () => [],
      start: noop,
      stop: noop,
      onEvent: noopUnsub,
      shortcut: async () => 'off',
      setShortcut: async () => 'off',
      setCalling: noop,
    },

    ssh: {
      state: async () => ({ ...DISABLED_SSH_STATE }),
      onChange: noopUnsub,
      save: async () => 'SSH tunneling is disabled in Codync Solo. Use Direct Channel pairing instead.',
      remove: noop,
      connect: noop,
      disconnect: noop,
      trustHostKey: noop,
      install: noop,
      chooseKey: async () => null,
      configHosts: async () => ({ access: 'denied', hosts: [] }),
      setConfigAccess: async () => ({ access: 'denied', hosts: [] }),
    },

    notifications: {
      supported: true,
      level: () => runtime.invoke<DeviceLevel>('notifications_level'),
      setLevel: (level: DeviceLevel) => runtime.invoke<DeviceLevel>('notifications_set_level', { level }),
      show: (alert) => {
        void runtime.invoke('notifications_show', { alert }).catch(noop)
      },
    },

    island: {
      supported: false,
      enabled: async () => false,
      setEnabled: async () => false,
      setSummary: noop,
      state: async () => ({ screen: EMPTY_ISLAND_SCREEN, summary: EMPTY_ISLAND_SUMMARY }),
      onSummary: noopUnsub,
      onScreen: noopUnsub,
      onHover: noopUnsub,
      setShape: noop,
      setFocusable: noop,
      setKeys: noop,
      onKey: noopUnsub,
      onVoiceKey: noopUnsub,
      respond: noop,
      send: noop,
      openBot: noop,
      newBot: noop,
      openApp: noop,
      track: noop,
    },

    cloud: {
      request: async () => ({
        ok: false,
        error: { status: 0, code: 'disabled', message: 'Cloud is disabled in Codync Solo.' },
      }),
      requestAccess: async () => ({
        ok: false,
        error: { status: 0, code: 'disabled', message: 'Cloud is disabled in Codync Solo.' },
      }),
    },

    updates: {
      state: async () => ({ ...DISABLED_UPDATE_STATE }),
      onChange: noopUnsub,
      check: noop,
      install: noop,
      setAutoCheck: noop,
      setAutoDownload: noop,
    },

    artifacts: {
      show: (id: string, html: Uint8Array) =>
        runtime.invoke<void>('artifacts_show', { id, htmlBase64: bytesToBase64(html) }),
      openInBrowser: (id: string, html: Uint8Array) =>
        runtime.invoke<void>('artifacts_open_in_browser', { id, htmlBase64: bytesToBase64(html) }),
    },

    previews: {
      show: (id: string, pdf: Uint8Array) =>
        runtime.invoke<string>('previews_show', { id, pdfBase64: bytesToBase64(pdf) }),
      hide: (id: string) => runtime.invoke<void>('previews_hide', { id }),
    },

    files: {
      begin: (file) => runtime.invoke<string | null>('files_begin', { file }),
      write: (id: string, offset: number, data: Uint8Array) =>
        runtime.invoke<void>('files_write', { id, offset, dataBase64: bytesToBase64(data) }),
      finish: (id: string) => runtime.invoke<void>('files_finish', { id }),
      cancel: (id: string) => runtime.invoke<void>('files_cancel', { id }),
    },

    app: {
      attended: () => runtime.invoke<boolean>('app_attended'),
      onAttended: (cb) => hub.subscribe<boolean>('app:attended', cb),
      reportError: (report) => {
        // Pure client-only: log locally for developer visibility, never upload telemetry.
        const msg = `${report.type}: ${report.value ?? ''} (${report.mechanism})`
        console.error('[codync-solo]', msg)
        void runtime.invoke('app_log_error', { message: msg }).catch(noop)
      },
      openExternal: (url: string) => {
        void runtime.invoke('app_open_external', { url }).catch(noop)
      },
      copy: (text: string) => {
        void runtime.invoke('app_copy', { text }).catch(() => {
          void runtime.clipboardWriteText?.(text).catch(noop)
        })
      },
      remoteKeyboard: (active: boolean) => {
        const next = Boolean(active)
        if (next !== lastRemoteKeyboard) {
          lastRemoteKeyboard = next
          void runtime.invoke('app_set_remote_keyboard', { active: next }).catch(noop)
        }
      },
      pickFiles: async () => decodePicked(await runtime.invoke<WirePickedFile[]>('app_pick_files')),
      pickExport: () => runtime.invoke<string | null>('app_pick_export'),
      saveExport: async () => null,
      readClipboardFiles: async () => decodePicked(await runtime.invoke<WirePickedFile[]>('app_read_clipboard_files')),
      setTraySummary: (summary: TraySummary) => {
        const needsAttention = Boolean(summary.needsAttention)
        if (needsAttention !== lastAttention) {
          lastAttention = needsAttention
          void runtime.invoke('app_set_attention', { needsAttention }).catch(noop)
        }
      },
      showWindow: () => {
        void runtime.invoke('app_show_window').catch(noop)
      },
      onCommand: (cb: (command: WindowCommand) => void) => hub.subscribe<WindowCommand>('app:command', cb),
      async resetAllData() {
        await runtime.invoke<void>('app_reset_all_data')
        runtime.clearLocalStorage?.()
        runtime.reloadPage?.()
      },
      setLaunchAtLogin: async () => false,
      appearance: () => runtime.invoke<Appearance>('app_appearance'),
      setAppearance: (value: Appearance) => runtime.invoke<Appearance>('app_set_appearance', { value }),
      showInDock: async () => true,
      setShowInDock: async () => true,
      launchAtLogin: async () => false,
      openSettings: (url: string) => {
        void runtime.invoke('app_open_settings', { url }).catch(noop)
      },
      authenticate: async () => {
        throw new Error('Cloud authentication is disabled in Codync Solo.')
      },
      screenAgentState: async () => ({ available: false, needsApproval: false, registered: false }),
      setScreenAgent: async () => ({ needsApproval: false }),
      syncScreenAgent: async () => ({ needsApproval: false }),
    },
  }

  return bridge
}
