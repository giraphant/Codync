import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto'
import { promises as fs, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { app, type BrowserWindow, ipcMain, safeStorage, type WebContents } from 'electron'
import { appHeader } from '../shared/compat'
import {
  mergeDirectURLs,
  normalizeDirectURLs,
  parsePairingLink,
  type DirectComputer,
  type DirectPairingInput,
  type DirectPairingStatus,
  type DirectState,
} from '../shared/direct'
import { b64url, unb64url, type DeviceKey } from './channel/crypto'
import { DirectChannel, directUnreachable, pairDirect } from './channel/direct-channel'
import type { ChannelError, Socket } from './channel/relay-channel'

// Direct E2E connections to paired remote hosts (Caller::Device over ws(s)://<host>/channel?v=1).
// Uses its own local Ed25519 device key (independent of any Codync cloud account) and persists
// paired remote computers in `userData/direct-computers.json`.

const KEY_FILE = 'direct-device-key.bin'
const COMPUTERS_FILE = 'direct-computers.json'
const KEY_PREFIX_ENC = Buffer.from('ENC:')
const KEY_PREFIX_RAW = Buffer.from('RAW:')

let cachedKey: DeviceKey | null = null
let keyPromise: Promise<DeviceKey> | null = null
let computers: DirectComputer[] = []
let loaded = false
let saveQueue: Promise<void> = Promise.resolve()
let saveSeq = 0
let pairing: DirectPairingStatus = { kind: 'idle' }
let pairingAbort: AbortController | null = null
let broadcastWindows: () => BrowserWindow[] = () => []

const channels = new Map<string, DirectChannel>()
const streams = new Map<string, { stop: () => void; abort: () => void; senderId: number }>()
const watchedSenders = new Set<number>()

const keyPath = () => join(app.getPath('userData'), KEY_FILE)
const computersPath = () => join(app.getPath('userData'), COMPUTERS_FILE)

function publicFromSeed(seed: Buffer): string {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed])
  const pub = createPublicKey(createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }))
  return (pub.export({ format: 'jwk' }) as { x: string }).x
}

async function writeKeyFile(path: string, seedB64: string) {
  const dir = app.getPath('userData')
  await fs.mkdir(dir, { recursive: true })
  const payload = safeStorage.isEncryptionAvailable()
    ? Buffer.concat([KEY_PREFIX_ENC, safeStorage.encryptString(seedB64)])
    : Buffer.concat([KEY_PREFIX_RAW, Buffer.from(seedB64, 'utf8')])
  const tmp = `${path}.${process.pid}.${++saveSeq}.tmp`
  await fs.writeFile(tmp, payload, { mode: 0o600 })
  await fs.rename(tmp, path)
}

function decodeSeed(raw: string): Buffer | null {
  const trimmed = raw.trim()
  if (!/^[A-Za-z0-9_-]{43}$/.test(trimmed)) return null
  const buf = unb64url(trimmed)
  return buf.length === 32 ? buf : null
}

/** This desktop install's Ed25519 device key for direct pairing (no cloud account required). */
function directDeviceKey(): Promise<DeviceKey> {
  if (cachedKey) return Promise.resolve(cachedKey)
  if (!keyPromise) {
    keyPromise = loadOrCreateDirectDeviceKey().finally(() => {
      keyPromise = null
    })
  }
  return keyPromise
}

async function loadOrCreateDirectDeviceKey(): Promise<DeviceKey> {
  const path = keyPath()
  let sealed: Buffer | null = null
  try {
    sealed = await fs.readFile(path)
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code
    if (code !== 'ENOENT') {
      throw { status: 500, message: "Couldn't read the device pairing key. Check file permissions and try again." } satisfies ChannelError
    }
  }

  let key: KeyObject
  if (sealed === null) {
    // Only create a new identity when no key file exists yet.
    key = generateKeyPairSync('ed25519').privateKey
    const d = (key.export({ format: 'jwk' }) as { d: string }).d
    await writeKeyFile(path, d)
  } else {
    let seed: Buffer | null = null
    let upgradeToEncrypted = false
    if (sealed.subarray(0, 4).equals(KEY_PREFIX_RAW)) {
      seed = decodeSeed(sealed.subarray(4).toString('utf8'))
      upgradeToEncrypted = safeStorage.isEncryptionAvailable()
    } else if (sealed.subarray(0, 4).equals(KEY_PREFIX_ENC)) {
      if (!safeStorage.isEncryptionAvailable()) {
        throw { status: 500, message: "Couldn't unlock the device pairing key because system keychain encryption is unavailable." } satisfies ChannelError
      }
      try {
        seed = decodeSeed(safeStorage.decryptString(sealed.subarray(4)))
      } catch {
        throw { status: 500, message: "Couldn't unlock the device pairing key from the system keychain. Unlock your keychain and try again." } satisfies ChannelError
      }
    } else {
      // Legacy unprefixed file: try plaintext first (safe), then keychain decryption, never overwriting on failure.
      seed = decodeSeed(sealed.toString('utf8'))
      if (seed) {
        upgradeToEncrypted = safeStorage.isEncryptionAvailable()
      } else if (safeStorage.isEncryptionAvailable()) {
        try {
          seed = decodeSeed(safeStorage.decryptString(sealed))
        } catch {
          throw { status: 500, message: "Couldn't unlock the device pairing key from the system keychain. Unlock your keychain and try again." } satisfies ChannelError
        }
      }
    }
    if (!seed) {
      throw { status: 500, message: 'The saved device pairing key could not be decoded. Unlock your keychain or reset client data to generate a new key.' } satisfies ChannelError
    }
    if (upgradeToEncrypted) {
      await writeKeyFile(path, b64url(seed)).catch(() => {})
    }
    key = createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', d: b64url(seed), x: publicFromSeed(seed) }, format: 'jwk' })
  }
  const pub = unb64url((key.export({ format: 'jwk' }) as { x: string }).x)
  cachedKey = { key, pub }
  return cachedKey
}

function loadComputers(): DirectComputer[] {
  if (loaded) return computers
  loaded = true
  try {
    const parsed = JSON.parse(readFileSync(computersPath(), 'utf8')) as unknown
    if (Array.isArray(parsed)) {
      computers = parsed.filter(isValidDirectComputer).map((c) => ({
        ...c,
        urls: normalizeDirectURLs(c.urls),
      }))
    }
  } catch {
    computers = []
  }
  return computers
}

function isValidDirectComputer(value: unknown): value is DirectComputer {
  if (!value || typeof value !== 'object') return false
  const c = value as Record<string, unknown>
  return (
    typeof c.id === 'string' &&
    c.id.length > 0 &&
    typeof c.name === 'string' &&
    typeof c.signKey === 'string' &&
    c.signKey.length > 0 &&
    Array.isArray(c.urls) &&
    c.urls.every((u) => typeof u === 'string')
  )
}

function saveComputers(): Promise<void> {
  const task = saveQueue
    .catch(() => {})
    .then(async () => {
      const dir = app.getPath('userData')
      await fs.mkdir(dir, { recursive: true })
      const target = computersPath()
      const tmp = `${target}.${process.pid}.${++saveSeq}.tmp`
      // Always snapshot the latest in-memory list when this serialized write runs.
      await fs.writeFile(tmp, JSON.stringify(computers, null, 2), { mode: 0o600 })
      await fs.rename(tmp, target)
    })
  saveQueue = task
  return task
}

function snapshot(): DirectState {
  return {
    computers: loadComputers().map((c) => ({ ...c, urls: [...c.urls] })),
    pairing,
  }
}

function broadcast() {
  const state = snapshot()
  for (const w of broadcastWindows()) {
    if (!w.isDestroyed()) w.webContents.send('direct:change', state)
  }
}

function setPairing(next: DirectPairingStatus) {
  pairing = next
  broadcast()
}

function dialDirectSocket(wsURL: string, computerId: string): Socket {
  const headers = { 'Codync-App': appHeader(app.getVersion()) }
  const socket = new WebSocket(wsURL, { headers } as unknown as string[])
  socket.addEventListener('close', (e) => {
    if (e.code !== 1000) console.warn(`direct channel to ${computerId} (${wsURL}) closed (${e.code} ${e.reason})`)
  })
  return socket as unknown as Socket
}

async function channelFor(computerId: string): Promise<DirectChannel> {
  const saved = loadComputers().find((c) => c.id === computerId)
  if (!saved) throw { status: 404, message: 'This direct computer is no longer paired.' } satisfies ChannelError
  const existing = channels.get(computerId)
  if (existing && existing.signKey === saved.signKey) return existing
  existing?.close()
  const device = await directDeviceKey()
  const channel = new DirectChannel({
    computerId: saved.id,
    signKey: saved.signKey,
    device,
    urls: () => loadComputers().find((c) => c.id === computerId)?.urls ?? [],
    dial: (wsURL) => dialDirectSocket(wsURL, computerId),
    onRefused: () => {
      if (channels.get(computerId) === channel) channels.delete(computerId)
    },
    onConnected: (winnerBaseURL) => {
      // Move the winning address to the front so subsequent reconnects prefer it.
      const list = loadComputers()
      const idx = list.findIndex((c) => c.id === computerId)
      if (idx < 0) return
      const current = list[idx]!
      if (current.urls[0] === winnerBaseURL) return
      const reordered = normalizeDirectURLs([winnerBaseURL, ...current.urls])
      list[idx] = { ...current, urls: reordered }
      void saveComputers().catch((err) => console.warn('direct: save reordered urls failed:', err))
    },
  })
  channels.set(computerId, channel)
  return channel
}

/** `/events?since&client` and `/term/{id}`, matching `main/channel/index.ts`. */
function subscription(path: string): { sub: 'events' | 'term'; body: unknown } | null {
  const url = new URL(path, 'http://host')
  if (url.pathname === '/events') {
    return { sub: 'events', body: { since: Number(url.searchParams.get('since') ?? 0), client: url.searchParams.get('client') ?? 'desktop' } }
  }
  const term = /^\/term\/([^/]+)$/.exec(url.pathname)
  return term ? { sub: 'term', body: { term: decodeURIComponent(term[1]!) } } : null
}

function cleanupSenderStreams(senderId: number) {
  for (const [id, entry] of streams) {
    if (entry.senderId !== senderId) continue
    streams.delete(id)
    entry.stop()
  }
}

function watchSender(sender: WebContents) {
  const id = sender.id
  if (watchedSenders.has(id)) return
  watchedSenders.add(id)
  const onCrash = () => cleanupSenderStreams(id)
  const onDestroy = () => {
    watchedSenders.delete(id)
    sender.removeListener('render-process-gone', onCrash)
    cleanupSenderStreams(id)
  }
  sender.on('render-process-gone', onCrash)
  sender.once('destroyed', onDestroy)
}

function openStream(sender: WebContents, id: string, computerId: string, path: string) {
  watchSender(sender)
  const key = `${sender.id}:${id}`
  const send = (channel: string, payload: unknown) => {
    if (!sender.isDestroyed()) sender.send(channel, id, payload)
  }
  const end = (error: ChannelError | null) => {
    if (!streams.delete(key)) return
    send('host:stream:end', error)
  }
  const sub = subscription(path)
  if (!sub) return send('host:stream:end', { status: 404, message: 'Not found' })
  let stop: (() => void) | null = null
  streams.set(key, {
    stop: () => stop?.(),
    abort: () => {
      stop?.()
      send('host:stream:end', { status: 0, message: 'Disconnected' })
    },
    senderId: sender.id,
  })
  channelFor(computerId).then(
    (channel) => {
      if (!streams.has(key)) return
      stop = channel.subscribe(sub.sub, sub.body, (event) => send('host:stream:data', JSON.stringify(event)), end)
    },
    (error: ChannelError) => end(error),
  )
}

export function closeAllDirect() {
  pairingAbort?.abort()
  pairingAbort = null
  const active = [...streams.values()]
  streams.clear()
  for (const entry of active) entry.abort()
  for (const channel of channels.values()) channel.close()
  channels.clear()
}

export function registerDirect(windows: () => BrowserWindow[], getDeviceName: () => string) {
  broadcastWindows = windows
  loadComputers()

  ipcMain.handle('direct:state', () => snapshot())

  ipcMain.handle('direct:pair', async (_e, input: DirectPairingInput): Promise<{ ok: true; computer: DirectComputer } | { ok: false; message: string }> => {
    const parsed = parsePairingLink(input?.link ?? '', input?.addressOverride)
    if (!parsed.ok) {
      setPairing({ kind: 'error', message: parsed.message })
      return { ok: false, message: parsed.message }
    }
    pairingAbort?.abort()
    const abort = new AbortController()
    pairingAbort = abort
    const preview = parsed.value
    setPairing({ kind: 'connecting', name: preview.name })
    try {
      const device = await directDeviceKey()
      const result = await pairDirect({
        computerId: preview.computerId,
        signKey: preview.signKey,
        code: preview.code,
        urls: preview.urls,
        device,
        deviceName: getDeviceName(),
        // Unmodified host/src/remote/channel/pairing.rs accepts "ios" | "macos" | "android".
        devicePlatform: 'macos',
        dial: (wsURL) => dialDirectSocket(wsURL, preview.computerId),
        onWaitingApproval: (checkCode) => {
          if (pairingAbort === abort) setPairing({ kind: 'waitingApproval', name: preview.name, checkCode })
        },
        signal: abort.signal,
      })
      const existing = loadComputers().find((c) => c.id === result.computerId)
      const orderedUrls = normalizeDirectURLs([result.url, ...preview.urls])
      const computer: DirectComputer = {
        id: result.computerId,
        name: result.name || preview.name,
        signKey: preview.signKey,
        boxKey: preview.boxKey,
        urls: orderedUrls,
        device: existing?.device ?? null,
        color: existing?.color ?? null,
        pairedAt: Date.now(),
      }
      computers = [...computers.filter((c) => c.id !== computer.id), computer]
      // Drop any stale refused channel so the new paired key/urls connect cleanly.
      channels.get(computer.id)?.close()
      channels.delete(computer.id)
      await saveComputers()
      if (pairingAbort === abort) {
        pairingAbort = null
        setPairing({ kind: 'paired', computer })
      }
      return { ok: true, computer }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Pairing failed.'
      if (pairingAbort === abort) {
        pairingAbort = null
        setPairing(abort.signal.aborted ? { kind: 'idle' } : { kind: 'error', message })
      }
      return { ok: false, message }
    }
  })

  ipcMain.on('direct:cancelPair', () => {
    pairingAbort?.abort()
    pairingAbort = null
    setPairing({ kind: 'idle' })
  })

  ipcMain.handle('direct:remove', async (_e, computerId: string) => {
    const channel = channels.get(computerId)
    channels.delete(computerId)
    channel?.close()
    computers = loadComputers().filter((c) => c.id !== computerId)
    await saveComputers()
    broadcast()
  })

  ipcMain.handle('direct:updateUrls', async (_e, computerId: string, rawUrls: string[]) => {
    const urls = normalizeDirectURLs(rawUrls)
    if (urls.length === 0) return null
    const list = loadComputers()
    const idx = list.findIndex((c) => c.id === computerId)
    if (idx < 0) return null
    const updated: DirectComputer = { ...list[idx]!, urls }
    list[idx] = updated
    await saveComputers()
    channels.get(computerId)?.reconnect()
    broadcast()
    return updated
  })

  ipcMain.handle('direct:updateMeta', async (_e, computerId: string, meta: { name?: string; device?: string | null; urls?: string[] }) => {
    const list = loadComputers()
    const idx = list.findIndex((c) => c.id === computerId)
    if (idx < 0) return
    const current = list[idx]!
    const nextName = meta.name?.trim() || current.name
    const nextDevice = meta.device !== undefined ? meta.device : current.device
    const nextUrls = meta.urls?.length ? mergeDirectURLs(current.urls, meta.urls) : current.urls
    const changed =
      nextName !== current.name ||
      nextDevice !== current.device ||
      nextUrls.length !== current.urls.length ||
      nextUrls.some((u, i) => u !== current.urls[i])
    if (!changed) return
    list[idx] = { ...current, name: nextName, device: nextDevice, urls: nextUrls }
    await saveComputers()
    broadcast()
  })

  ipcMain.on('direct:reconnect', (_e, computerId: string) => {
    channels.get(computerId)?.reconnect()
  })

  ipcMain.handle('direct:call', async (_e, computerId: string, method: string, body: unknown, timeoutMs: number) => {
    try {
      const channel = await channelFor(computerId)
      return { ok: true, value: await channel.call(method, body, timeoutMs) }
    } catch (error) {
      const e = error as Partial<ChannelError>
      return { ok: false, error: typeof e?.status === 'number' ? e : directUnreachable() }
    }
  })

  ipcMain.on('direct:stream:open', (e, id: string, computerId: string, path: string) => openStream(e.sender, id, computerId, path))

  ipcMain.on('direct:stream:close', (e, id: string) => {
    const key = `${e.sender.id}:${id}`
    const entry = streams.get(key)
    streams.delete(key)
    entry?.stop()
  })
}
