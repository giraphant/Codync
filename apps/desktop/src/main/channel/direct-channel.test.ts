import assert from 'node:assert/strict'
import { createHash, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, sign } from 'node:crypto'
import { test } from 'node:test'
import { b64url, computerIdRaw, FrameCodec, pairCheckCode, privateKey, rawPublic, unb64url } from './crypto.ts'
import { DirectChannel, pairDirect } from './direct-channel.ts'
import type { Socket } from './relay-channel.ts'

const hostKey = privateKey('ed25519', Buffer.alloc(32, 1))
const hostPub = rawPublic(hostKey)
const hostId = b64url(computerIdRaw(hostPub))
const deviceKey = privateKey('ed25519', Buffer.alloc(32, 3))
const device = { key: deviceKey, pub: rawPublic(deviceKey) }

type Listener = (event: { data?: unknown; code?: number }) => void
const publicX25519 = (raw: Buffer) => createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64url(raw) }, format: 'jwk' })
const tick = () => new Promise((r) => setImmediate(r))

/** Fake direct `/channel?v=1` WebSocket endpoint (no relay presence, no JSON ping). */
class FakeDirectSocket implements Socket {
  readyState: number = WebSocket.CONNECTING
  rawSent: Record<string, unknown>[] = []
  sent: Record<string, unknown>[] = []
  closedWith: number | null = null
  codec: FrameCodec | null = null
  url: string
  autoWelcome: boolean
  private listeners = new Map<string, Listener[]>()
  lastHello: { dk: string; ek: string; n: string; pair?: boolean } | null = null

  constructor(url: string, options: { openNow?: boolean; autoWelcome?: boolean } = {}) {
    this.url = url
    this.autoWelcome = options.autoWelcome ?? true
    if (options.openNow) this.readyState = WebSocket.OPEN
  }

  addEventListener(type: string, listener: Listener) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener])
  }

  open() {
    this.readyState = WebSocket.OPEN
    this.emit('open', {})
  }

  send(text: string) {
    if (this.readyState !== WebSocket.OPEN) throw new Error('InvalidStateError: socket not open')
    const wire = JSON.parse(text) as Record<string, unknown>
    this.rawSent.push(wire)
    if (wire.t === 'hello') {
      this.lastHello = wire as { dk: string; ek: string; n: string; pair?: boolean }
      if (this.autoWelcome) this.sendWelcome()
      return
    }
    this.sent.push(wire.t === 'f' && this.codec ? (this.codec.open(wire as { c: number; d: string }) as Record<string, unknown>) : wire)
  }

  sendWelcome(signingKey = hostKey) {
    const hello = this.lastHello
    if (!hello) throw new Error('No hello received yet')
    const eph = generateKeyPairSync('x25519').privateKey
    const ekH = rawPublic(eph)
    const th = createHash('sha256')
      .update(Buffer.concat([Buffer.from('codync/hs2/v1'), computerIdRaw(hostPub), unb64url(hello.dk), unb64url(hello.ek), unb64url(hello.n), ekH]))
      .digest()
    const ss = diffieHellman({ privateKey: eph, publicKey: publicX25519(unb64url(hello.ek)) })
    const key = (info: string) => Buffer.from(hkdfSync('sha256', ss, th, info, 32))
    this.codec = new FrameCodec({ d2h: key('codync/h2d/v1'), h2d: key('codync/d2h/v1') })
    this.push({ t: 'welcome', v: 1, ek: b64url(ekH), sig: b64url(sign(null, th, signingKey)) })
  }

  close(code = 1000) {
    if (this.closedWith !== null) return
    this.readyState = WebSocket.CLOSED
    this.closedWith = code
    this.emit('close', { code })
  }

  emit(type: string, event: { data?: unknown; code?: number }) {
    for (const l of this.listeners.get(type) ?? []) l(event)
  }

  push(message: unknown) {
    this.emit('message', { data: JSON.stringify(message) })
  }

  answer(inner: unknown) {
    for (const f of this.codec!.seal(inner)) this.push(f)
  }
}

test('DirectChannel sends hello immediately on open, races multiple URLs, closes losers, and never sends JSON pings', async () => {
  const sockets: FakeDirectSocket[] = []
  let connectedURL: string | null = null
  const ch = new DirectChannel({
    computerId: hostId,
    signKey: b64url(hostPub),
    device,
    urls: () => ['http://192.168.1.10:19222', 'http://100.64.0.2:19222'],
    dial: (wsURL) => {
      const s = new FakeDirectSocket(wsURL, { autoWelcome: false })
      sockets.push(s)
      return s
    },
    onRefused: () => {
      assert.fail('should not be refused')
    },
    onConnected: (url) => {
      connectedURL = url
    },
  })

  const callPromise = ch.call('hello', {}, 5000)
  assert.equal(sockets.length, 2)
  assert.equal(sockets[0]!.url, 'ws://192.168.1.10:19222/channel?v=1')
  assert.equal(sockets[1]!.url, 'ws://100.64.0.2:19222/channel?v=1')

  // Second candidate opens and finishes handshake first.
  sockets[0]!.open()
  sockets[1]!.open()
  assert.equal(sockets[0]!.rawSent[0]?.t, 'hello')
  assert.equal(sockets[1]!.rawSent[0]?.t, 'hello')
  sockets[1]!.sendWelcome()
  await tick()

  assert.equal(ch.state, 'ready')
  assert.equal(connectedURL, 'http://100.64.0.2:19222')
  assert.equal(sockets[0]!.closedWith, 1000)
  assert.equal(sockets[1]!.rawSent.some((m) => m.t === 'ping'), false)
  assert.deepEqual(sockets[1]!.sent[0], { id: 1, m: 'hello', b: {} })

  sockets[1]!.answer({ id: 1, ok: { name: 'Mac mini' } })
  assert.deepEqual(await callPromise, { name: 'Mac mini' })
  ch.close()
})

test('DirectChannel streams events and immediately reconnects on host rekey (4011)', async () => {
  const sockets: FakeDirectSocket[] = []
  const ch = new DirectChannel({
    computerId: hostId,
    signKey: b64url(hostPub),
    device,
    urls: () => ['http://100.64.0.2:19222'],
    dial: (wsURL) => {
      const s = new FakeDirectSocket(wsURL, { openNow: true })
      sockets.push(s)
      return s
    },
    onRefused: () => {},
  })

  const events: unknown[] = []
  let endError: unknown = 'open'
  const stop = ch.subscribe('events', { since: 0, client: 'desktop' }, (e) => events.push(e), (err) => { endError = err })
  await tick()

  assert.equal(sockets.length, 1)
  sockets[0]!.answer({ id: 1, ev: { type: 'hello', rev: 7 } })
  assert.deepEqual(events, [{ type: 'hello', rev: 7 }])

  // Also queue an in-flight call and trigger 4011 rekey while a subscription is active.
  const sub2Events: unknown[] = []
  ch.subscribe('events', { since: 7, client: 'desktop' }, (e) => sub2Events.push(e), () => {})
  sockets[0]!.close(4011)
  await tick()

  assert.ok(endError && typeof endError === 'object')
  // Wait for a fresh call to re-dial immediately (backoff reset to 0).
  const hello = ch.call('hello', {}, 5000)
  await tick()
  assert.equal(sockets.length, 2)
  const helloReq = sockets[1]!.sent.find((m) => m.m === 'hello')
  assert.ok(helloReq && typeof helloReq.id === 'number')
  sockets[1]!.answer({ id: helloReq.id, ok: { name: 'Mac mini' } })
  assert.deepEqual(await hello, { name: 'Mac mini' })
  stop()
  ch.close()
})

test('DirectChannel permanently refuses on 4001/4003/4400 until explicit reconnect()', async () => {
  const sockets: FakeDirectSocket[] = []
  let refusedCount = 0
  const ch = new DirectChannel({
    computerId: hostId,
    signKey: b64url(hostPub),
    device,
    urls: () => ['http://100.64.0.2:19222'],
    dial: (wsURL) => {
      const s = new FakeDirectSocket(wsURL, { openNow: true })
      sockets.push(s)
      return s
    },
    onRefused: () => { refusedCount++ },
  })

  const p1 = ch.call('hello', {}, 5000)
  await tick()
  sockets[0]!.close(4003)
  await assert.rejects(p1, { status: 401 })
  assert.equal(ch.state, 'refused')
  assert.equal(refusedCount, 1)

  // Subsequent calls reject immediately without dialing.
  await assert.rejects(ch.call('hello', {}, 5000), { status: 401 })
  assert.equal(sockets.length, 1)

  // Explicit reconnect() clears refusal and allows dialing again.
  ch.reconnect()
  assert.equal(ch.state, 'idle')
  const p2 = ch.call('hello', {}, 5000)
  await tick()
  assert.equal(sockets.length, 2)
  const req2 = sockets[1]!.sent.find((m) => m.m === 'hello')
  assert.ok(req2 && typeof req2.id === 'number')
  sockets[1]!.answer({ id: req2.id, ok: { ok: true } })
  assert.deepEqual(await p2, { ok: true })
  ch.close()
})

test('pairDirect rejects mismatched computerId/signKey before dialing any socket', async () => {
  let dialed = 0
  await assert.rejects(
    pairDirect({
      computerId: 'AAAAAAAAAAAAAAAAAAAAAA',
      signKey: b64url(hostPub),
      code: 'CAgICAgICAgICAgICAgICA',
      urls: ['http://100.64.0.2:19222'],
      device,
      deviceName: 'Test Mac',
      dial: (wsURL) => {
        dialed++
        return new FakeDirectSocket(wsURL, { openNow: true })
      },
    }),
    /does not match/i,
  )
  assert.equal(dialed, 0)
})

test('pairDirect completes pairing handshake, emits 6-digit pairCheckCode, and handles approval or cancellation', async () => {
  const sockets: FakeDirectSocket[] = []
  let shownCode: string | null = null
  const pairPromise = pairDirect({
    computerId: hostId,
    signKey: b64url(hostPub),
    code: 'CAgICAgICAgICAgICAgICA',
    urls: ['http://192.168.1.10:19222', 'http://100.64.0.2:19222'],
    device,
    deviceName: 'My MacBook',
    dial: (wsURL) => {
      const s = new FakeDirectSocket(wsURL, { autoWelcome: false })
      sockets.push(s)
      return s
    },
    onWaitingApproval: (code) => {
      shownCode = code
    },
  })

  assert.equal(sockets.length, 2)
  sockets[1]!.open()
  assert.equal(sockets[1]!.lastHello?.pair, true)
  sockets[1]!.sendWelcome()
  await tick()

  assert.equal(shownCode, pairCheckCode(device.pub, hostPub))
  assert.equal(sockets[0]!.closedWith, 1000)
  assert.deepEqual(sockets[1]!.sent[0], {
    id: 1,
    m: 'pair',
    b: { code: 'CAgICAgICAgICAgICAgICA', name: 'My MacBook', platform: 'macos' },
  })

  sockets[1]!.answer({ id: 1, ok: { computerId: hostId, name: 'Mac mini' } })
  const res = await pairPromise
  assert.deepEqual(res, { computerId: hostId, name: 'Mac mini', url: 'http://100.64.0.2:19222' })
  assert.equal(sockets[1]!.closedWith, 1000)

  // Cancellation closes open socket cleanly.
  const ac = new AbortController()
  let cancelSocket: FakeDirectSocket | null = null
  const cancelled = pairDirect({
    computerId: hostId,
    signKey: b64url(hostPub),
    code: 'CAgICAgICAgICAgICAgICA',
    urls: ['http://100.64.0.2:19222'],
    device,
    deviceName: 'My MacBook',
    signal: ac.signal,
    dial: (wsURL) => {
      cancelSocket = new FakeDirectSocket(wsURL, { openNow: true })
      return cancelSocket
    },
  })
  await tick()
  ac.abort()
  await assert.rejects(cancelled, /cancelled/i)
  assert.equal(cancelSocket!.closedWith, 1000)
})

test('DirectChannel ignores stale LAN pre-welcome unauthorized/wrong-key when a racing Tailscale host verifies', async () => {
  const sockets: FakeDirectSocket[] = []
  let connectedURL: string | null = null
  let refused = 0
  const ch = new DirectChannel({
    computerId: hostId,
    signKey: b64url(hostPub),
    device,
    urls: () => ['http://192.168.1.10:19222', 'http://100.64.0.2:19222'],
    dial: (wsURL) => {
      const s = new FakeDirectSocket(wsURL, { autoWelcome: false })
      sockets.push(s)
      return s
    },
    onRefused: () => { refused++ },
    onConnected: (u) => { connectedURL = u },
  })

  const call = ch.call('hello', {}, 5000)
  assert.equal(sockets.length, 2)
  // Stale LAN host immediately rejects without authenticating itself.
  sockets[0]!.open()
  sockets[0]!.push({ t: 'reject', code: 'unauthorized' })
  assert.equal(refused, 0)
  assert.equal(ch.state, 'connecting')

  // Real Tailscale host verifies its Ed25519 signature and wins.
  sockets[1]!.open()
  sockets[1]!.sendWelcome()
  await tick()
  assert.equal(connectedURL, 'http://100.64.0.2:19222')
  assert.equal(ch.state, 'ready')
  const req = sockets[1]!.sent.find((m) => m.m === 'hello')
  assert.ok(req && typeof req.id === 'number')
  sockets[1]!.answer({ id: req.id, ok: { ok: true } })
  assert.deepEqual(await call, { ok: true })
  assert.equal(refused, 0)
  ch.close()
})

test('pairDirect ignores stale LAN pairingClosed and late loser rejects once the real Tailscale host wins', async () => {
  const sockets: FakeDirectSocket[] = []
  const pairPromise = pairDirect({
    computerId: hostId,
    signKey: b64url(hostPub),
    code: 'CAgICAgICAgICAgICAgICA',
    urls: ['http://192.168.1.10:19222', 'http://192.168.1.11:19222', 'http://100.64.0.2:19222'],
    device,
    deviceName: 'My MacBook',
    dial: (wsURL) => {
      const s = new FakeDirectSocket(wsURL, { autoWelcome: false })
      sockets.push(s)
      return s
    },
  })

  assert.equal(sockets.length, 3)
  // Candidate 0 (stale LAN) rejects pre-welcome with pairingClosed.
  sockets[0]!.open()
  sockets[0]!.push({ t: 'reject', code: 'pairingClosed' })
  // Candidate 2 (Tailscale) verifies and wins.
  sockets[2]!.open()
  sockets[2]!.sendWelcome()
  await tick()
  // Candidate 1 delivers a late reject frame after winner was chosen: must be ignored.
  sockets[1]!.push({ t: 'reject', code: 'unauthorized' })
  sockets[2]!.answer({ id: 1, ok: { computerId: hostId, name: 'Mac mini' } })
  const res = await pairPromise
  assert.deepEqual(res, { computerId: hostId, name: 'Mac mini', url: 'http://100.64.0.2:19222' })
})

