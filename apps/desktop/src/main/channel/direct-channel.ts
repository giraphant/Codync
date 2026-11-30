import { toChannelURL } from '../../shared/direct.ts'
import { b64url, computerIdRaw, deviceHello, FrameCodec, pairCheckCode, unb64url, type DeviceKey } from './crypto.ts'
import { unreachable, type ChannelError, type Socket } from './relay-channel.ts'

// Direct end-to-end encrypted channel to a paired codync-host over LAN or Tailscale
// (`ws(s)://<host>:<port>/channel?v=1`), matching iOS `ChannelTransport` direct mode and
// `host/src/remote/channel.rs` (`serve_direct`).
//
// Wire differences from `RelayChannel`:
// - No relay presence message: the client sends `hello` immediately on WebSocket `open`.
// - No `{"t":"ping"}` text frames: `serve_direct` feeds every post-handshake text frame into
//   `FrameCodec` and closes with 4002 on non-`f` JSON; the host sends RFC 6455 Ping frames instead.
// - Multiple direct addresses (LAN IP, Tailscale IP, etc.) are raced in parallel; the first
//   socket whose `welcome` verifies wins.

export interface DirectChannelSetup {
  computerId: string
  /** The computer's Ed25519 signing public key (b64url, 32 bytes). */
  signKey: string
  device: DeviceKey
  /** Returns current candidate direct HTTP(S) base URLs (e.g. `http://192.168.1.10:19222`). */
  urls: () => string[]
  /** Opens a WebSocket to a candidate `ws(s)://.../channel?v=1` URL. */
  dial: (wsURL: string) => Socket
  /** Called once the host turns this device away permanently (revoked / incompatible). */
  onRefused: () => void
  /** Called when a candidate URL wins the handshake. */
  onConnected?: (baseURL: string) => void
  handshakeTimeoutMs?: number
  idleTimeoutMs?: number
  retryDelayMs?: (attempt: number) => number
}

type Inner = { id: number; ok?: unknown; err?: { status?: number; message?: string }; ev?: unknown; end?: boolean }

interface Call {
  method: string
  body: unknown
  id: number | null
  resolve: (value: unknown) => void
  reject: (error: ChannelError) => void
  timer: ReturnType<typeof setTimeout>
}

interface Sub {
  sub: 'events' | 'term'
  body: unknown
  id: number | null
  onEvent: (event: unknown) => void
  onEnd: (error: ChannelError | null) => void
}

interface Attempt {
  baseURL: string
  socket: Socket
  hello: ReturnType<typeof deviceHello> | null
  timer: ReturnType<typeof setTimeout>
  closed: boolean
}

const DEFAULT_HANDSHAKE_MS = 10_000
const DEFAULT_IDLE_MS = 15_000
const BROKEN = 4000
const WS_OPEN = 1

const defaultRetryDelay = (attempt: number) => Math.random() * Math.min(30_000, 1000 * 2 ** attempt)

export const directUnreachable = (): ChannelError => ({
  status: 0,
  message: "Can't reach this computer on your local network or Tailscale. Check that it is on and its address hasn't changed.",
})

export class DirectChannel {
  state: 'idle' | 'connecting' | 'ready' | 'refused' = 'idle'
  private socket: Socket | null = null
  private codec: FrameCodec | null = null
  private attempts = new Set<Attempt>()
  private nextId = 0
  private calls = new Set<Call>()
  private subs = new Set<Sub>()
  private refusal: ChannelError | null = null
  private pendingRefusal: ChannelError | null = null
  private dialing = false
  private backoff = 0
  private retry: ReturnType<typeof setTimeout> | null = null
  private idle: ReturnType<typeof setTimeout> | null = null
  private closedPermanently = false
  private readonly setup: DirectChannelSetup
  private readonly hostSignPub: Buffer

  constructor(setup: DirectChannelSetup) {
    this.setup = setup
    this.hostSignPub = unb64url(setup.signKey)
  }

  get signKey() {
    return this.setup.signKey
  }

  call(method: string, body: unknown, timeoutMs: number): Promise<unknown> {
    if (this.refusal) return Promise.reject(this.refusal)
    return new Promise((resolve, reject) => {
      const call: Call = {
        method,
        body,
        id: null,
        resolve,
        reject,
        timer: setTimeout(() => {
          if (!this.calls.delete(call)) return
          if (call.id !== null) this.sendInner({ id: call.id, cancel: true })
          reject(directUnreachable())
          this.settle()
        }, timeoutMs),
      }
      this.calls.add(call)
      this.use()
      if (this.codec && call.id === null) this.sendCall(call)
    })
  }

  subscribe(sub: Sub['sub'], body: unknown, onEvent: (event: unknown) => void, onEnd: (error: ChannelError | null) => void): () => void {
    const s: Sub = { sub, body, id: null, onEvent, onEnd }
    if (this.refusal) {
      onEnd(this.refusal)
      return () => {}
    }
    this.subs.add(s)
    this.use()
    if (this.codec && s.id === null) this.sendSub(s)
    return () => {
      if (!this.subs.delete(s)) return
      if (s.id !== null) this.sendInner({ id: s.id, cancel: true })
      this.settle()
    }
  }

  /** Drops any current link or refusal and dials again immediately while there is demand. */
  reconnect() {
    if (this.closedPermanently) return
    this.refusal = null
    this.backoff = 0
    if (this.retry) clearTimeout(this.retry)
    this.retry = null
    this.cancelAttempts()
    const socket = this.socket
    this.socket = null
    this.drop(directUnreachable())
    this.state = 'idle'
    if (socket) {
      try { socket.close(1000) } catch {}
    }
    if (this.calls.size || this.subs.size) this.open()
  }

  /** Closes the channel for good (computer removed or app quitting). */
  close() {
    this.closedPermanently = true
    this.refuse({ status: 0, message: 'Disconnected.' }, false)
  }

  // MARK: demand

  private use() {
    if (this.idle) clearTimeout(this.idle)
    this.idle = null
    if (!this.socket && this.attempts.size === 0 && !this.retry && !this.refusal) this.open()
  }

  private settle() {
    if (this.calls.size || this.subs.size || this.idle || (!this.socket && this.attempts.size === 0)) return
    const wait = this.setup.idleTimeoutMs ?? DEFAULT_IDLE_MS
    this.idle = setTimeout(() => {
      this.idle = null
      if (this.calls.size || this.subs.size) return
      this.cancelAttempts()
      const socket = this.socket
      this.socket = null
      this.codec = null
      this.state = 'idle'
      if (socket) {
        try { socket.close(1000) } catch {}
      }
    }, wait)
  }

  // MARK: direct dialing / racing

  private open() {
    if (this.closedPermanently || this.refusal) return
    const candidates = this.setup
      .urls()
      .map((baseURL) => ({ baseURL, wsURL: toChannelURL(baseURL) }))
      .filter((c): c is { baseURL: string; wsURL: string } => c.wsURL !== null)
    if (candidates.length === 0) {
      this.state = 'idle'
      if (this.calls.size || this.subs.size) this.again()
      return
    }
    this.state = 'connecting'
    this.pendingRefusal = null
    this.dialing = true
    const handshakeMs = this.setup.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_MS

    try {
      for (const { baseURL, wsURL } of candidates) {
        let socket: Socket
        try {
          socket = this.setup.dial(wsURL)
        } catch {
          continue
        }
        const attempt: Attempt = {
          baseURL,
          socket,
          hello: null,
          closed: false,
          timer: setTimeout(() => this.failAttempt(attempt, 1006), handshakeMs),
        }
        this.attempts.add(attempt)

        const sendHello = () => {
          if (!this.attempts.has(attempt) || attempt.hello) return
          attempt.hello = deviceHello(this.setup.device, this.hostSignPub)
          try {
            socket.send(JSON.stringify(attempt.hello.hello))
          } catch {
            this.failAttempt(attempt, BROKEN)
          }
        }

        socket.addEventListener('open', () => sendHello())
        socket.addEventListener('message', (e) => {
          if (this.attempts.has(attempt)) {
            this.receiveHandshake(attempt, String(e.data))
          } else if (this.socket === socket) {
            try {
              this.receive(String(e.data))
            } catch (error) {
              console.warn('direct channel:', error)
              socket.close(BROKEN)
            }
          }
        })
        socket.addEventListener('close', (e) => {
          const code = e.code ?? 1006
          if (this.attempts.has(attempt)) this.failAttempt(attempt, code)
          else if (this.socket === socket) this.closed(code)
        })
        socket.addEventListener('error', () => {
          if (this.attempts.has(attempt)) this.failAttempt(attempt, BROKEN)
          else if (this.socket === socket) {
            try { socket.close(BROKEN) } catch {}
          }
        })

        if (socket.readyState === WS_OPEN) sendHello()
        if (this.socket || this.refusal) break
      }
    } finally {
      this.dialing = false
    }

    this.finishEmptyRace()
  }

  private finishEmptyRace() {
    if (this.dialing || this.attempts.size > 0 || this.socket || this.refusal) return
    if (this.pendingRefusal) {
      const refusal = this.pendingRefusal
      this.pendingRefusal = null
      return this.refuse(refusal)
    }
    this.state = 'idle'
    if (this.calls.size || this.subs.size) this.again()
  }

  private receiveHandshake(attempt: Attempt, text: string) {
    let wire: Record<string, unknown>
    try {
      wire = JSON.parse(text) as Record<string, unknown>
    } catch {
      return
    }
    if (wire.t === 'reject') {
      return this.rejected(String(wire.code ?? ''), typeof wire.message === 'string' ? wire.message : null, attempt)
    }
    if (wire.t !== 'welcome') return
    const hello = attempt.hello
    if (!hello) return
    let codec: FrameCodec
    try {
      codec = new FrameCodec(hello.finish(wire as { ek: string; sig: string }))
    } catch {
      // Another racing candidate (e.g. Tailscale) may still be the real host; only refuse if all candidates fail.
      this.pendingRefusal ??= { status: 401, message: "This computer's identity changed. Remove it and pair again." }
      return this.failAttempt(attempt, 1000)
    }
    // Winner! Adopt this socket before closing racing losers so synchronous close events cannot re-enter failAttempt.
    clearTimeout(attempt.timer)
    this.attempts.delete(attempt)
    this.pendingRefusal = null
    this.socket = attempt.socket
    this.codec = codec
    this.state = 'ready'
    this.backoff = 0
    this.cancelAttempts()
    this.setup.onConnected?.(attempt.baseURL)
    for (const call of this.calls) if (call.id === null) this.sendCall(call)
    for (const sub of this.subs) if (sub.id === null) this.sendSub(sub)
    this.settle()
  }

  private failAttempt(attempt: Attempt, code: number) {
    if (!this.attempts.delete(attempt)) return
    clearTimeout(attempt.timer)
    if (!attempt.closed) {
      attempt.closed = true
      try { attempt.socket.close(1000) } catch {}
    }
    if (code === 4001 || code === 4003) {
      this.pendingRefusal ??= { status: 401, message: "This device isn't allowed on that computer anymore." }
    } else if (code === 4400) {
      this.pendingRefusal ??= { status: 426, message: 'Update Codync to keep using this computer.' }
    }
    this.finishEmptyRace()
  }

  private cancelAttempts() {
    const losers = [...this.attempts]
    this.attempts.clear()
    for (const attempt of losers) {
      clearTimeout(attempt.timer)
      attempt.closed = true
      try { attempt.socket.close(1000) } catch {}
    }
  }

  private receive(text: string) {
    let wire: Record<string, unknown>
    try {
      wire = JSON.parse(text) as Record<string, unknown>
    } catch {
      return
    }
    switch (wire.t) {
      case 'reject':
        return this.rejected(String(wire.code ?? ''), typeof wire.message === 'string' ? wire.message : null)
      case 'f':
        return this.frame(wire as { c: number; d: string })
    }
  }

  private rejected(code: string, message: string | null, attempt?: Attempt) {
    let refusal: ChannelError | null = null
    if (code === 'unauthorized' || code === 'revoked') {
      refusal = { status: 401, message: message ?? "This device isn't allowed on that computer anymore." }
    } else if (code === 'unsupportedVersion') {
      refusal = { status: 426, message: 'Update Codync to keep using this computer.' }
    }
    if (attempt) {
      // Pre-welcome rejects are unauthenticated: defer refusal until all racing candidates have failed.
      if (refusal) this.pendingRefusal ??= refusal
      return this.failAttempt(attempt, 1000)
    }
    if (refusal) return this.refuse(refusal)
    this.socket?.close(1000)
  }

  private frame(wire: { c: number; d: string }) {
    let inner: Inner | undefined
    try {
      inner = this.codec?.open(wire) as Inner | undefined
    } catch {
      this.socket?.close(4002)
      return
    }
    if (!inner || typeof inner.id !== 'number') return
    for (const call of this.calls) {
      if (call.id !== inner.id) continue
      if (!('ok' in inner) && !inner.err) return
      this.calls.delete(call)
      clearTimeout(call.timer)
      if (inner.err) call.reject({ status: inner.err.status ?? 500, message: inner.err.message ?? `Host error ${inner.err.status ?? 500}` })
      else call.resolve(inner.ok)
      return this.settle()
    }
    for (const sub of this.subs) {
      if (sub.id !== inner.id) continue
      if ('ev' in inner) return sub.onEvent(inner.ev)
      if (inner.end || inner.err) {
        this.subs.delete(sub)
        sub.onEnd(inner.err ? { status: inner.err.status ?? 500, message: inner.err.message ?? 'Host error' } : null)
        this.settle()
      }
      return
    }
  }

  private closed(code: number) {
    this.socket = null
    if (this.idle) clearTimeout(this.idle)
    this.idle = null
    if (code === 4001 || code === 4003) {
      return this.refuse({ status: 401, message: "This device isn't allowed on that computer anymore." })
    }
    if (code === 4400) {
      return this.refuse({ status: 426, message: 'Update Codync to keep using this computer.' })
    }
    this.drop(directUnreachable())
    this.state = 'idle'
    if (this.calls.size || this.subs.size) {
      if (code === 4011) {
        // Rekey requested by host: reconnect immediately.
        this.backoff = 0
        this.open()
      } else {
        this.again()
      }
    }
  }

  private again() {
    if (this.closedPermanently || this.retry || this.refusal) return
    const delay = (this.setup.retryDelayMs ?? defaultRetryDelay)(this.backoff++)
    this.retry = setTimeout(() => {
      this.retry = null
      if (!this.socket && this.attempts.size === 0 && !this.refusal && (this.calls.size || this.subs.size)) this.open()
    }, delay)
  }

  private drop(error: ChannelError) {
    this.codec = null
    for (const call of this.calls) {
      if (call.id === null) continue
      this.calls.delete(call)
      clearTimeout(call.timer)
      call.reject(error)
    }
    for (const sub of this.subs) {
      if (sub.id === null) continue
      this.subs.delete(sub)
      sub.onEnd(error)
    }
  }

  private refuse(error: ChannelError, report = true) {
    this.refusal = error
    this.state = 'refused'
    if (this.retry) clearTimeout(this.retry)
    if (this.idle) clearTimeout(this.idle)
    this.retry = this.idle = null
    this.cancelAttempts()
    const socket = this.socket
    this.socket = null
    if (socket) {
      try { socket.close(1000) } catch {}
    }
    this.codec = null
    for (const call of this.calls) {
      clearTimeout(call.timer)
      call.reject(error)
    }
    for (const sub of this.subs) sub.onEnd(error)
    this.calls.clear()
    this.subs.clear()
    if (report) this.setup.onRefused()
  }

  // MARK: inner RPC

  private sendCall(call: Call) {
    call.id = this.id()
    this.sendInner({ id: call.id, m: call.method, b: call.body ?? null })
  }

  private sendSub(sub: Sub) {
    sub.id = this.id()
    this.sendInner({ id: sub.id, sub: sub.sub, b: sub.body })
  }

  private id() {
    this.nextId = this.nextId >= 0xffff_ffff ? 1 : this.nextId + 1
    return this.nextId
  }

  private sendInner(message: unknown) {
    if (!this.codec || !this.socket) return
    for (const frame of this.codec.seal(message)) this.socket.send(JSON.stringify(frame))
  }
}

// ---- Direct pairing handshake (Caller::Device, no cloud account) ----

export interface DirectPairOptions {
  computerId: string
  signKey: string
  code: string
  urls: string[]
  device: DeviceKey
  deviceName: string
  /** Unmodified host/src/remote/channel/pairing.rs accepts "ios" | "macos" | "android". */
  devicePlatform?: 'macos' | 'ios' | 'android'
  dial: (wsURL: string) => Socket
  onWaitingApproval?: (checkCode: string) => void
  signal?: AbortSignal
  connectTimeoutMs?: number
  approvalTimeoutMs?: number
}

export interface DirectPairResult {
  computerId: string
  name: string
  url: string
}

/**
 * Completes direct E2E pairing against a remote `codync-host`'s `/channel?v=1` without cloud or SSH.
 * Races all direct URLs, verifies the host's Ed25519 signature on `welcome`, computes the 6-digit
 * verification code (`pairCheckCode`), sends the encrypted `pair` RPC, and waits for host approval.
 */
export function pairDirect(options: DirectPairOptions): Promise<DirectPairResult> {
  const hostSignPub = unb64url(options.signKey)
  if (hostSignPub.length !== 32) return Promise.reject(new Error('Invalid remote computer signing key.'))
  if (b64url(computerIdRaw(hostSignPub)) !== options.computerId) {
    return Promise.reject(new Error('The pairing link identity does not match its signing key.'))
  }
  const candidates = options.urls
    .map((baseURL) => ({ baseURL, wsURL: toChannelURL(baseURL) }))
    .filter((c): c is { baseURL: string; wsURL: string } => c.wsURL !== null)
  if (candidates.length === 0) {
    return Promise.reject(new Error('No valid direct address to connect to.'))
  }
  if (options.signal?.aborted) return Promise.reject(new Error('Pairing cancelled.'))

  const checkCode = pairCheckCode(options.device.pub, hostSignPub)
  const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_HANDSHAKE_MS
  const approvalTimeoutMs = options.approvalTimeoutMs ?? 115_000
  const platform = options.devicePlatform ?? 'macos'

  return new Promise<DirectPairResult>((resolve, reject) => {
    let settled = false
    let winner: { baseURL: string; socket: Socket; codec: FrameCodec } | null = null
    const pending = new Set<{ baseURL: string; socket: Socket; hello: ReturnType<typeof deviceHello> | null }>()
    let connectTimer: ReturnType<typeof setTimeout> | null = null
    let approvalTimer: ReturnType<typeof setTimeout> | null = null

    const cleanup = () => {
      if (connectTimer) clearTimeout(connectTimer)
      if (approvalTimer) clearTimeout(approvalTimer)
      connectTimer = approvalTimer = null
      options.signal?.removeEventListener('abort', onAbort)
      for (const p of pending) {
        try { p.socket.close(1000) } catch {}
      }
      pending.clear()
      if (winner) {
        const s = winner.socket
        winner = null
        try { s.close(1000) } catch {}
      }
    }

    const done = (result: DirectPairResult) => {
      if (settled) return
      settled = true
      cleanup()
      resolve(result)
    }

    const fail = (message: string) => {
      if (settled) return
      settled = true
      cleanup()
      reject(new Error(message))
    }

    const onAbort = () => fail('Pairing cancelled.')
    options.signal?.addEventListener('abort', onAbort, { once: true })

    connectTimer = setTimeout(() => {
      if (!winner) fail("Couldn't reach the remote computer. Check that it is on the same Wi-Fi or Tailscale network and that its port is reachable.")
    }, connectTimeoutMs)

    const rejectMessage = (code: string, message: string | null) => {
      if (message) return message
      if (code === 'rateLimited') return 'Too many pairing attempts. Wait a moment and try again.'
      if (code === 'unsupportedVersion') return 'Update Codync to pair with this computer.'
      if (code === 'pairingClosed') return 'Pairing is not open on the remote computer.'
      if (code === 'unauthorized' || code === 'revoked') return 'The remote computer rejected pairing.'
      return unreachable().message
    }

    let pendingError: string | null = null
    let dialing = true

    const finishEmptyRace = () => {
      if (dialing || pending.size > 0 || winner || settled) return
      fail(pendingError ?? "Couldn't reach the remote computer. Check its address and network connection.")
    }

    const dropPending = (p: { baseURL: string; socket: Socket; hello: ReturnType<typeof deviceHello> | null }, code?: number, reason?: string) => {
      if (!pending.delete(p)) return
      try { p.socket.close(1000) } catch {}
      if (settled || winner) return
      if (reason) pendingError ??= reason
      else if (code === 4410) pendingError ??= 'This pairing code expired. Show a new one on the computer.'
      else if (code === 4001 || code === 4003) pendingError ??= 'The remote computer rejected pairing.'
      else if (code === 4400) pendingError ??= 'Update Codync to pair with this computer.'
      finishEmptyRace()
    }

    try {
      for (const { baseURL, wsURL } of candidates) {
        let socket: Socket
        try {
          socket = options.dial(wsURL)
        } catch {
          continue
        }
        const entry: { baseURL: string; socket: Socket; hello: ReturnType<typeof deviceHello> | null } = { baseURL, socket, hello: null }
        pending.add(entry)

        const sendHello = () => {
          if (settled || winner || !pending.has(entry) || entry.hello) return
          entry.hello = deviceHello(options.device, hostSignPub, undefined, undefined, true)
          try {
            socket.send(JSON.stringify(entry.hello.hello))
          } catch {
            dropPending(entry)
          }
        }

        socket.addEventListener('open', () => sendHello())
        socket.addEventListener('message', (e) => {
          if (settled) return
          let wire: Record<string, unknown>
          try {
            wire = JSON.parse(String(e.data)) as Record<string, unknown>
          } catch {
            return
          }
          if (winner) {
            // Once an authenticated host won the race, ignore late frames from losing candidate sockets.
            if (winner.socket !== socket) return
            if (wire.t === 'reject') {
              return fail(rejectMessage(String(wire.code ?? ''), typeof wire.message === 'string' ? wire.message : null))
            }
            if (wire.t !== 'f') return
            let inner: Inner | undefined
            try {
              inner = winner.codec.open(wire as { c: number; d: string }) as Inner | undefined
            } catch {
              return fail('Encrypted channel error while pairing.')
            }
            if (!inner || inner.id !== 1) return
            if (inner.err) {
              return fail(inner.err.message ?? `Pairing failed (${inner.err.status ?? 403}).`)
            }
            if ('ok' in inner && inner.ok && typeof inner.ok === 'object') {
              const ok = inner.ok as { computerId?: unknown; name?: unknown }
              const cid = typeof ok.computerId === 'string' ? ok.computerId : options.computerId
              if (cid !== options.computerId) return fail('The remote computer returned an unexpected identity.')
              const name = typeof ok.name === 'string' && ok.name.trim() ? ok.name.trim() : ''
              return done({ computerId: cid, name, url: winner.baseURL })
            }
            return
          }

          if (!pending.has(entry)) return
          if (wire.t === 'reject') {
            return dropPending(entry, undefined, rejectMessage(String(wire.code ?? ''), typeof wire.message === 'string' ? wire.message : null))
          }
          if (wire.t !== 'welcome' || !entry.hello) return
          let codec: FrameCodec
          try {
            codec = new FrameCodec(entry.hello.finish(wire as { ek: string; sig: string }))
          } catch {
            return dropPending(entry, undefined, "The remote computer's signing key didn't match the pairing link.")
          }
          if (connectTimer) clearTimeout(connectTimer)
          connectTimer = null
          pending.delete(entry)
          winner = { baseURL, socket, codec }
          const losers = [...pending]
          pending.clear()
          for (const other of losers) {
            try { other.socket.close(1000) } catch {}
          }
          approvalTimer = setTimeout(() => fail('Timed out waiting for approval on the remote computer.'), approvalTimeoutMs)
          options.onWaitingApproval?.(checkCode)
          try {
            const frames = codec.seal({
              id: 1,
              m: 'pair',
              b: {
                code: options.code,
                name: options.deviceName.trim().slice(0, 100) || 'Codync Desktop',
                platform,
              },
            })
            for (const frame of frames) socket.send(JSON.stringify(frame))
          } catch {
            fail('Lost connection while sending the pairing request.')
          }
        })
        socket.addEventListener('close', (e) => {
          const code = e.code ?? 1006
          if (settled) return
          if (pending.has(entry)) return dropPending(entry, code)
          if (winner?.socket === socket) {
            if (code === 4410) return fail('This pairing code expired. Show a new one on the computer.')
            if (code === 4001 || code === 4003) return fail('Pairing was declined or rejected by the remote computer.')
            if (code === 4400) return fail('Update Codync to pair with this computer.')
            return fail('Connection closed before pairing completed.')
          }
        })
        socket.addEventListener('error', () => {
          if (settled) return
          if (pending.has(entry)) dropPending(entry, BROKEN)
          else if (winner?.socket === socket) fail('Lost connection to the remote computer while pairing.')
        })

        if (socket.readyState === WS_OPEN) sendHello()
        if (winner || settled) break
      }
    } finally {
      dialing = false
    }

    finishEmptyRace()
  })
}
