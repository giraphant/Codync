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
  /** A `codync://pair?v=3&...` (or `codync-dev://pair?v=3&...`) link, or raw `codync-host pair --json` output. */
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
const NETWORK_INVITE_RE = /(?:^|[^\w-])codync-network:/i
const EMBEDDED_PAIR_URL_RE = /(?:^|[^\w-])(codync(?:-dev)?:\/\/pair\?[^\s"'`<>)}\]]+)/i

export const NETWORK_INVITE_ERROR =
  "That's a computer-to-computer network invite (codync-network:), not a device pairing link. Run `codync-host pair --json` on the remote computer and paste its output here."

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

function unwrapOuter(text: string): string {
  let s = text.trim()
  const pairs: readonly [string, string][] = [
    ['"', '"'],
    ["'", "'"],
    ['`', '`'],
    ['<', '>'],
    ['(', ')'],
  ]
  let changed = true
  while (changed && s.length >= 2) {
    changed = false
    for (const [open, close] of pairs) {
      if (s.startsWith(open) && s.endsWith(close)) {
        s = s.slice(open.length, -close.length).trim()
        changed = true
        break
      }
    }
  }
  return s
}

/** Extracts `pairingUrl` (from `codync-host pair --json`) or `url` from a JSON object, even with surrounding terminal text. */
function parseEmbeddedJsonPairing(text: string): { link: string; urls: string[] } | null {
  const candidates: string[] = []
  if (text.startsWith('{') && text.endsWith('}')) {
    candidates.push(text)
  }
  let depth = 0
  let start = -1
  let inString = false
  let escaped = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!
    if (depth === 0) {
      if (ch === '{') {
        start = i
        depth = 1
        inString = false
        escaped = false
      }
      continue
    }
    if (inString) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === '"') inString = false
      continue
    }
    if (ch === '"') {
      inString = true
    } else if (ch === '{') {
      depth++
    } else if (ch === '}') {
      depth--
      if (depth === 0 && start >= 0) {
        const slice = text.slice(start, i + 1)
        if (slice !== text) candidates.push(slice)
        start = -1
      }
    }
  }
  let fallback: { link: string; urls: string[] } | null = null
  for (const candidate of candidates) {
    let parsed: unknown
    try {
      parsed = JSON.parse(candidate)
    } catch {
      continue
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue
    const record = parsed as Record<string, unknown>
    const rawLink =
      typeof record.pairingUrl === 'string' && record.pairingUrl.trim()
        ? record.pairingUrl.trim()
        : typeof record.url === 'string' && record.url.trim()
          ? record.url.trim()
          : null
    if (!rawLink) continue
    const urls = Array.isArray(record.urls)
      ? record.urls.filter((u): u is string => typeof u === 'string' && u.trim().length > 0)
      : []
    const hit = { link: rawLink, urls }
    if (/^codync(?:-dev)?:\/\//i.test(rawLink)) return hit
    fallback ??= hit
  }
  return fallback
}

function extractPairingCandidate(trimmed: string): { link: string; extraUrls: string[] } | null {
  const fromJson = parseEmbeddedJsonPairing(trimmed)
  if (fromJson && /^codync(?:-dev)?:\/\//i.test(fromJson.link)) {
    return { link: fromJson.link, extraUrls: fromJson.urls }
  }

  const unwrapped = unwrapOuter(trimmed)
  if (/^codync(?:-dev)?:\/\//i.test(unwrapped) && !/[\r\n]/.test(unwrapped)) {
    return { link: unwrapped, extraUrls: [] }
  }

  const embedded = EMBEDDED_PAIR_URL_RE.exec(trimmed)
  if (embedded?.[1]) {
    return { link: embedded[1].replace(/[,.;]+$/, ''), extraUrls: [] }
  }

  if (fromJson) return { link: fromJson.link, extraUrls: fromJson.urls }
  return null
}

function parsePairingCandidate(
  candidate: string,
  extraUrls: readonly string[],
  addressOverride?: string,
): { ok: true; value: DirectPairingPreview } | { ok: false; message: string; reason?: 'networkInvite' } {
  let url: URL
  try {
    url = new URL(candidate)
  } catch {
    return { ok: false, message: "That doesn't look like a Codync pairing link or pair --json output." }
  }
  const scheme = url.protocol.toLowerCase()
  if (scheme === 'codync-network:') {
    return { ok: false, message: NETWORK_INVITE_ERROR, reason: 'networkInvite' }
  }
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
  const urls = normalizeDirectURLs([...overrideList, ...rawUrls, ...extraUrls])
  if (urls.length === 0) {
    return { ok: false, message: 'No direct network address found. Enter the remote host address (e.g. 192.168.1.10:19222).' }
  }
  const cloud = url.searchParams.get('cloud')?.trim() || null
  return { ok: true, value: { computerId, name, signKey, boxKey, code, urls, cloud } }
}

/**
 * Parses a v3 pairing link (`codync://pair?v=3&name=...&id=...&sk=...&bk=...&code=...&urls=...`)
 * or raw `codync-host pair --json` output (tolerating surrounding quotes, newlines, or terminal text).
 * Matches `apps/ios/Kit/Sources/CodyncKit/Client/Pairing.swift` (cryptographic id↔sk binding is
 * additionally verified in the main process before dialing).
 */
export function parsePairingLink(
  raw: string,
  addressOverride?: string,
): { ok: true; value: DirectPairingPreview } | { ok: false; message: string; reason?: 'networkInvite' } {
  const trimmed = raw.trim()
  if (!trimmed) {
    return { ok: false, message: 'Paste a pairing link or codync-host pair --json output from the remote computer.' }
  }

  const extracted = extractPairingCandidate(trimmed)
  const candidate = extracted ? extracted.link : unwrapOuter(trimmed)
  const extraUrls = extracted?.extraUrls ?? []

  if (/^codync-network:/i.test(candidate) || (!extracted && NETWORK_INVITE_RE.test(trimmed))) {
    return { ok: false, message: NETWORK_INVITE_ERROR, reason: 'networkInvite' }
  }

  const primary = parsePairingCandidate(candidate, extraUrls, addressOverride)
  if (primary.ok) return primary

  // Retry once without trailing sentence punctuation (e.g. a bare link copied with a trailing period).
  const stripped = candidate.replace(/[,.;]+$/, '')
  if (stripped !== candidate) {
    const retried = parsePairingCandidate(stripped, extraUrls, addressOverride)
    if (retried.ok) return retried
  }

  return primary
}

/** Merges host-reported URLs into saved URLs while keeping user-pinned addresses first. */
export function mergeDirectURLs(saved: readonly string[], reported: readonly string[]): string[] {
  return normalizeDirectURLs([...saved, ...reported])
}
