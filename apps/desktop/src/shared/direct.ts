import type { CallError } from './ipc'

// Direct E2E channel pairing and saved remote computer models, shared between main, preload and renderer.

/** A remote computer paired directly with this desktop install (Caller::Device over direct /channel?v=1). */
export interface DirectComputer {
  id: string
  name: string
  /** Remote host's Ed25519 signing public key (b64url, 32 bytes). */
  signKey: string
  /** Remote host's X25519 box public key (b64url, 32 bytes), when provided. */
  boxKey?: string | null
  /** Direct HTTP(S) base URLs (e.g. `http://192.168.1.10:19222`, `http://100.64.0.2:19222`). */
  urls: string[]
  device?: string | null
  color?: string | null
  pairedAt: number
}

export interface DirectPairingInput {
  /** A `codync://pair?v=3&...` (or `codync-dev://pair?v=3&...`) pairing link. */
  link: string
  /** Optional explicit host address (e.g. `100.64.0.10:19222` or `https://mini.ts.net`) tried first. */
  addressOverride?: string
}

export interface DirectPairingPreview {
  computerId: string
  name: string
  signKey: string
  boxKey: string
  code: string
  urls: string[]
  cloud: string | null
}

export type DirectPairingStatus =
  | { kind: 'idle' }
  | { kind: 'connecting'; name: string }
  | { kind: 'waitingApproval'; name: string; checkCode: string }
  | { kind: 'paired'; computer: DirectComputer }
  | { kind: 'error'; message: string }

export interface DirectState {
  computers: DirectComputer[]
  pairing: DirectPairingStatus
}

export interface DirectBridge {
  state(): Promise<DirectState>
  onChange(cb: (state: DirectState) => void): () => void
  pair(input: DirectPairingInput): Promise<{ ok: true; computer: DirectComputer } | { ok: false; message: string }>
  cancelPair(): void
  remove(computerId: string): Promise<void>
  updateUrls(computerId: string, urls: string[]): Promise<DirectComputer | null>
  updateMeta(computerId: string, meta: { name?: string; device?: string | null; urls?: string[] }): Promise<void>
  reconnect(computerId: string): void
  call(computerId: string, method: string, body: unknown, timeoutMs: number): Promise<unknown>
  stream(computerId: string, path: string, onData: (line: string) => void, onEnd: (error: CallError | null) => void): () => void
}

const B64URL = /^[A-Za-z0-9_-]+$/

/** Checks that `value` is a base64url string decoding to exactly `expectedBytes` bytes (browser & Node safe). */
export function isBase64UrlOfLength(value: string, expectedBytes: number): boolean {
  if (!value || !B64URL.test(value)) return false
  // Base64url without padding: 32 bytes -> 43 chars, 16 bytes -> 22 chars.
  const remainder = value.length % 4
  if (remainder === 1) return false
  const byteLength = Math.floor((value.length * 3) / 4)
  return byteLength === expectedBytes
}

/**
 * Normalizes a direct host address to a canonical `http://host[:port]` or `https://host[:port]` origin.
 * Accepts `http(s)://...`, `ws(s)://...`, or a bare `host:port` / `host` (defaults to `http://`).
 */
export function normalizeDirectURL(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`
  let parsed: URL
  try {
    parsed = new URL(withScheme)
  } catch {
    return null
  }
  if (!parsed.hostname) return null
  let protocol: 'http:' | 'https:'
  if (parsed.protocol === 'http:' || parsed.protocol === 'ws:') protocol = 'http:'
  else if (parsed.protocol === 'https:' || parsed.protocol === 'wss:') protocol = 'https:'
  else return null
  return `${protocol}//${parsed.host}`
}

/** Deduplicates and normalizes a list of direct URLs, preserving order. */
export function normalizeDirectURLs(urls: readonly string[]): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const raw of urls) {
    const normalized = normalizeDirectURL(raw)
    if (!normalized || seen.has(normalized)) continue
    seen.add(normalized)
    out.push(normalized)
  }
  return out
}

/** Converts a direct HTTP(S) base URL to the host's direct E2E channel WebSocket URL (`/channel?v=1`). */
export function toChannelURL(baseURL: string): string | null {
  const normalized = normalizeDirectURL(baseURL)
  if (!normalized) return null
  const url = new URL('/channel?v=1', `${normalized}/`)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  return url.toString()
}

/** Formats a 6-digit verification code as `123 456` for easy visual comparison. */
export function formatCheckCode(code: string): string {
  const clean = code.trim()
  return clean.length === 6 ? `${clean.slice(0, 3)} ${clean.slice(3)}` : clean
}

/**
 * Parses a v3 pairing link (`codync://pair?v=3&name=...&id=...&sk=...&bk=...&code=...&urls=...`).
 * Matches `apps/ios/Kit/Sources/CodyncKit/Client/Pairing.swift` (cryptographic id↔sk binding is
 * additionally verified in the main process before dialing).
 */
export function parsePairingLink(raw: string, addressOverride?: string): { ok: true; value: DirectPairingPreview } | { ok: false; message: string } {
  const trimmed = raw.trim()
  if (!trimmed) return { ok: false, message: 'Paste a pairing link from the remote computer.' }
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    return { ok: false, message: "That doesn't look like a Codync pairing link." }
  }
  const scheme = url.protocol.toLowerCase()
  if (scheme !== 'codync:' && scheme !== 'codync-dev:') {
    return { ok: false, message: 'Expected a codync://pair link.' }
  }
  const route = (url.hostname || url.pathname.replace(/^\/+/, '')).toLowerCase()
  if (route !== 'pair') {
    return { ok: false, message: 'Expected a codync://pair link.' }
  }
  const version = url.searchParams.get('v')
  if (version !== '3') {
    return { ok: false, message: 'This pairing link version is not supported. Update Codync on the remote computer.' }
  }
  const name = (url.searchParams.get('name') ?? '').trim()
  const computerId = (url.searchParams.get('id') ?? '').trim()
  const signKey = (url.searchParams.get('sk') ?? '').trim()
  const boxKey = (url.searchParams.get('bk') ?? '').trim()
  const code = (url.searchParams.get('code') ?? '').trim()
  if (!name || !computerId || !signKey || !boxKey || !code) {
    return { ok: false, message: 'The pairing link is incomplete.' }
  }
  if (!isBase64UrlOfLength(computerId, 16) || !isBase64UrlOfLength(signKey, 32) || !isBase64UrlOfLength(boxKey, 32) || !isBase64UrlOfLength(code, 16)) {
    return { ok: false, message: 'The pairing link contains invalid keys or code.' }
  }
  const rawUrls = (url.searchParams.get('urls') ?? '')
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean)
  const override = addressOverride?.trim()
  const overrideList: string[] = []
  if (override) {
    const normalized = normalizeDirectURL(override)
    if (!normalized) return { ok: false, message: 'The custom host address is not a valid host:port or URL.' }
    overrideList.push(normalized)
  }
  const urls = normalizeDirectURLs([...overrideList, ...rawUrls])
  if (urls.length === 0) {
    return { ok: false, message: 'No direct network address found. Enter the remote host address (e.g. 192.168.1.10:19222).' }
  }
  const cloud = url.searchParams.get('cloud')?.trim() || null
  return { ok: true, value: { computerId, name, signKey, boxKey, code, urls, cloud } }
}

/** Merges host-reported URLs into saved URLs while keeping user-pinned addresses first. */
export function mergeDirectURLs(saved: readonly string[], reported: readonly string[]): string[] {
  return normalizeDirectURLs([...saved, ...reported])
}
