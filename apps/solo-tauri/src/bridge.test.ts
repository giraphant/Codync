import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { base64ToBytes, bytesToBase64 } from './base64.ts'
import { createTauriBridge, type TauriRuntime } from './bridge.ts'
import { shouldStartWindowDrag, type DragTargetLike } from './drag-region.ts'

function createMockRuntime() {
  const calls: { cmd: string; args?: Record<string, unknown> }[] = []
  const handlers = new Map<string, ((payload: unknown) => void)[]>()
  const invokeReplies = new Map<string, (args?: Record<string, unknown>) => unknown>()
  let pageHideCb: (() => void) | null = null

  const runtime: TauriRuntime = {
    async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
      calls.push({ cmd, args })
      const reply = invokeReplies.get(cmd)
      return (reply ? reply(args) : undefined) as T
    },
    async listen<T>(event: string, handler: (payload: T) => void) {
      const list = handlers.get(event) ?? []
      list.push(handler as (payload: unknown) => void)
      handlers.set(event, list)
      return () => {
        const cur = handlers.get(event) ?? []
        handlers.set(
          event,
          cur.filter((h) => h !== handler),
        )
      }
    },
    onPageHide(cb) {
      pageHideCb = cb
      return () => {
        pageHideCb = null
      }
    },
  }

  return {
    runtime,
    calls,
    reply(cmd: string, fn: (args?: Record<string, unknown>) => unknown) {
      invokeReplies.set(cmd, fn)
    },
    emit(event: string, payload: unknown) {
      for (const h of handlers.get(event) ?? []) h(payload)
    },
    triggerPageHide() {
      pageHideCb?.()
    },
  }
}

describe('base64 helpers', () => {
  it('round-trips empty, small, and large (>128 KiB) binary payloads without stack overflow', () => {
    assert.deepEqual(base64ToBytes(bytesToBase64(new Uint8Array(0))), new Uint8Array(0))

    const small = new TextEncoder().encode('hello Codync Solo!')
    assert.deepEqual(base64ToBytes(bytesToBase64(small)), small)

    const large = new Uint8Array(200_000)
    for (let i = 0; i < large.length; i++) large[i] = (i * 31) & 0xff
    const encoded = bytesToBase64(large)
    assert.deepEqual(base64ToBytes(encoded), large)
  })
})

describe('createTauriBridge', () => {
  it('enforces clientOnly synchronous properties and safe disabled stubs', async () => {
    const mock = createMockRuntime()
    const bridge = createTauriBridge(mock.runtime, {
      computerName: 'Alice MacBook',
      appVersion: '2.55.0',
      platform: 'linux',
    })

    assert.equal(bridge.platform, 'darwin')
    assert.equal(bridge.appName, 'Codync Solo')
    assert.equal(bridge.clientOnly, true)
    assert.equal(bridge.hostPort, 0)
    assert.equal(bridge.computerName, 'Alice MacBook')
    assert.equal(bridge.openedAtLogin, false)
    assert.equal(bridge.debugOpen, null)

    const snap = await bridge.host.snapshot()
    assert.deepEqual(snap.state, { kind: 'disabled' })
    assert.equal(snap.local, null)

    const acct = await bridge.account.state()
    assert.equal(acct.configured, false)
    assert.equal(acct.user, null)

    const cloud = await bridge.cloud.request('GET', '/v1/me', null, false)
    assert.equal(cloud.ok, false)

    const updates = await bridge.updates.state()
    assert.equal(updates.supported, false)

    assert.equal(await bridge.app.saveExport(), null)

    await assert.rejects(() => bridge.channel.call('cid', 'sk', 'hello', {}, 5000))
    await assert.rejects(() => bridge.host.call('http://127.0.0.1:19222', 'tok', 'hello', {}, 5000))
  })

  it('unwraps direct.call ok/err results and streams data/end with clean pagehide teardown', async () => {
    const mock = createMockRuntime()
    mock.reply('direct_call', (args) => {
      if (args?.method === 'hello') return { ok: true, value: { name: 'Mac Mini' } }
      return { ok: false, error: { status: 401, message: 'Revoked' } }
    })

    const defaultBridge = createTauriBridge(mock.runtime)
    assert.equal(defaultBridge.appVersion, '2.63.0')
    assert.doesNotThrow(() => defaultBridge.island.track({ event: 'island_composition_reset' }))

    const bridge = createTauriBridge(mock.runtime)
    const hello = await bridge.direct.call('cid-1', 'hello', {}, 5000)
    assert.deepEqual(hello, { name: 'Mac Mini' })

    await assert.rejects(
      () => bridge.direct.call('cid-1', 'bots', {}, 5000),
      (err: unknown) => (err as { status?: number }).status === 401,
    )

    const received: string[] = []
    let endedWith: unknown = 'pending'
    const unsub = bridge.direct.stream(
      'cid-1',
      '/events?since=0',
      (line) => received.push(line),
      (err) => {
        endedWith = err
      },
    )

    // Allow microtask queue for streamsReady -> direct_stream_open invoke.
    await new Promise((r) => setTimeout(r, 10))
    const openCall = mock.calls.find((c) => c.cmd === 'direct_stream_open')
    assert.ok(openCall)
    const streamId = openCall.args?.id as string

    mock.emit('direct:stream:data', { id: streamId, line: '{"type":"hello"}' })
    assert.deepEqual(received, ['{"type":"hello"}'])

    mock.emit('direct:stream:end', { id: streamId, error: null })
    assert.equal(endedWith, null)
    unsub()

    // Second stream closed on pagehide.
    bridge.direct.stream('cid-1', '/events?since=1', () => {}, () => {})
    await new Promise((r) => setTimeout(r, 10))
    mock.triggerPageHide()
    assert.ok(mock.calls.some((c) => c.cmd === 'direct_stream_close'))
    assert.ok(mock.calls.some((c) => c.cmd === 'previews_clear'))
  })

  it('forwards notification levels and PDF preview IPC payloads cleanly', async () => {
    const mock = createMockRuntime()
    mock.reply('notifications_level', () => 'off')
    mock.reply('notifications_set_level', (args) => args?.level)
    mock.reply('previews_show', (args) => `codync-preview://${String(args?.id ?? '')}`)

    const bridge = createTauriBridge(mock.runtime)
    assert.equal(await bridge.notifications.level(), 'off')
    assert.equal(await bridge.notifications.setLevel('important'), 'important')
    bridge.notifications.show({
      ref: 'c1/b1',
      kind: 'done',
      title: 'Bot',
      body: 'Finished',
      rings: ['all', 'important'],
    })
    const showNotif = mock.calls.find((c) => c.cmd === 'notifications_show')
    assert.deepEqual((showNotif?.args?.alert as { rings?: string[] })?.rings, ['all', 'important'])

    const pdf = new TextEncoder().encode('%PDF-1.4\n%%EOF')
    const previewId = '00000000-0000-4000-8000-000000000002'
    const url = await bridge.previews.show(previewId, pdf)
    assert.equal(url, `codync-preview://${previewId}`)
    const previewShowCall = mock.calls.find((c) => c.cmd === 'previews_show')
    assert.equal(previewShowCall?.args?.pdfBase64, bytesToBase64(pdf))

    await bridge.previews.hide(previewId)
    assert.ok(mock.calls.some((c) => c.cmd === 'previews_hide' && c.args?.id === previewId))
  })

  it('encodes binary payloads for artifacts and files via base64 and flags oversized selections', async () => {
    const mock = createMockRuntime()
    mock.reply('app_pick_files', () => [
      { name: 'note.txt', dataBase64: bytesToBase64(new TextEncoder().encode('abc')) },
      { name: 'huge.zip', dataBase64: '', oversized: true },
    ])
    const bridge = createTauriBridge(mock.runtime)

    const html = new TextEncoder().encode('<h1>hi</h1>')
    await bridge.artifacts.show('00000000-0000-4000-8000-000000000001', html)
    const showCall = mock.calls.find((c) => c.cmd === 'artifacts_show')
    assert.equal(showCall?.args?.htmlBase64, bytesToBase64(html))

    const picked = await bridge.app.pickFiles()
    assert.equal(picked.length, 2)
    assert.equal(picked[0]?.name, 'note.txt')
    assert.equal(new TextDecoder().decode(picked[0]?.data), 'abc')
    assert.equal(picked[1]?.name, 'huge.zip')
    assert.ok(picked[1]!.data.length > 100 * 1024 * 1024)

    bridge.app.remoteKeyboard(true)
    bridge.app.remoteKeyboard(true)
    bridge.app.remoteKeyboard(false)
    const rkCalls = mock.calls.filter((c) => c.cmd === 'app_set_remote_keyboard')
    assert.deepEqual(
      rkCalls.map((c) => c.args?.active),
      [true, false],
    )
  })

  it('orders direct_stream_close after in-flight direct_stream_open when unsubscribed mid-open', async () => {
    const order: string[] = []
    let releaseOpen!: () => void
    const mock = createMockRuntime()
    mock.reply('direct_stream_open', () => {
      order.push('open-start')
      return new Promise<void>((resolve) => {
        releaseOpen = () => {
          order.push('open-done')
          resolve()
        }
      })
    })
    mock.reply('direct_stream_close', () => {
      order.push('close')
    })

    const bridge = createTauriBridge(mock.runtime)
    const unsub = bridge.direct.stream('cid-1', '/events?since=0', () => {}, () => {})
    await new Promise((r) => setTimeout(r, 10))
    assert.deepEqual(order, ['open-start'])

    unsub()
    await new Promise((r) => setTimeout(r, 10))
    assert.deepEqual(order, ['open-start'])

    releaseOpen()
    await new Promise((r) => setTimeout(r, 10))
    assert.deepEqual(order, ['open-start', 'open-done', 'close'])
  })

  it('sends direct_stream_close immediately on pagehide when direct_stream_open is in flight', async () => {
    const order: string[] = []
    let releaseOpen!: () => void
    const mock = createMockRuntime()
    mock.reply('direct_stream_open', () => {
      order.push('open-start')
      return new Promise<void>((resolve) => {
        releaseOpen = () => {
          order.push('open-done')
          resolve()
        }
      })
    })
    mock.reply('direct_stream_close', () => {
      order.push('close')
    })

    const bridge = createTauriBridge(mock.runtime)
    bridge.direct.stream('cid-1', '/events?since=0', () => {}, () => {})
    await new Promise((r) => setTimeout(r, 10))
    assert.deepEqual(order, ['open-start'])

    mock.triggerPageHide()
    assert.deepEqual(order, ['open-start', 'close'])

    releaseOpen()
    await new Promise((r) => setTimeout(r, 10))
    assert.deepEqual(order, ['open-start', 'close', 'open-done'])
  })

  it('flushes direct_stream_close on pagehide after mid-open unsubscribe without duplicating close', async () => {
    const order: string[] = []
    let releaseOpen!: () => void
    const mock = createMockRuntime()
    mock.reply('direct_stream_open', () => {
      order.push('open-start')
      return new Promise<void>((resolve) => {
        releaseOpen = () => {
          order.push('open-done')
          resolve()
        }
      })
    })
    mock.reply('direct_stream_close', () => {
      order.push('close')
    })

    const bridge = createTauriBridge(mock.runtime)
    const unsub = bridge.direct.stream('cid-1', '/events?since=0', () => {}, () => {})
    await new Promise((r) => setTimeout(r, 10))
    unsub()
    assert.deepEqual(order, ['open-start'])

    mock.triggerPageHide()
    assert.deepEqual(order, ['open-start', 'close'])

    releaseOpen()
    await new Promise((r) => setTimeout(r, 10))
    assert.deepEqual(order, ['open-start', 'close', 'open-done'])
  })

  it('assigns non-colliding stream IDs across bridge instances (page reloads)', async () => {
    const mock = createMockRuntime()
    const firstBridge = createTauriBridge(mock.runtime)
    const secondBridge = createTauriBridge(mock.runtime)

    firstBridge.direct.stream('cid-1', '/events?since=0', () => {}, () => {})
    secondBridge.direct.stream('cid-1', '/events?since=0', () => {}, () => {})
    await new Promise((r) => setTimeout(r, 10))

    const ids = mock.calls
      .filter((c) => c.cmd === 'direct_stream_open')
      .map((c) => c.args?.id as string)
    assert.equal(ids.length, 2)
    assert.notEqual(ids[0], ids[1])
  })

  it('forwards matching pairing attemptId across immediate cancelPair', async () => {
    let releasePair!: () => void
    const mock = createMockRuntime()
    mock.reply('direct_pair', () => new Promise((resolve) => {
      releasePair = () => resolve({ ok: false, message: 'Pairing cancelled.' })
    }))

    const bridge = createTauriBridge(mock.runtime)
    const pending = bridge.direct.pair({ link: 'codync://pair?v=4&id=c1' })
    bridge.direct.cancelPair()
    await new Promise((r) => setTimeout(r, 10))

    const pairCall = mock.calls.find((c) => c.cmd === 'direct_pair')
    const cancelCall = mock.calls.find((c) => c.cmd === 'direct_cancel_pair')
    assert.ok(typeof pairCall?.args?.attemptId === 'string' && pairCall.args.attemptId.length > 0)
    assert.equal(cancelCall?.args?.attemptId, pairCall.args.attemptId)

    releasePair()
    await pending
  })

  it('ignores duplicate or post-completion cancelPair calls without sending unscoped cancellation', async () => {
    let releasePair!: () => void
    const mock = createMockRuntime()
    mock.reply('direct_pair', () => new Promise((resolve) => {
      releasePair = () => resolve({ ok: false, message: 'Pairing cancelled.' })
    }))

    const bridge = createTauriBridge(mock.runtime)
    bridge.direct.cancelPair()
    assert.equal(mock.calls.filter((c) => c.cmd === 'direct_cancel_pair').length, 0)

    const p1 = bridge.direct.pair({ link: 'codync://pair?v=4&id=c1' })
    bridge.direct.cancelPair()
    bridge.direct.cancelPair()
    await new Promise((r) => setTimeout(r, 10))

    const cancelCalls = mock.calls.filter((c) => c.cmd === 'direct_cancel_pair')
    assert.equal(cancelCalls.length, 1)

    releasePair()
    await p1

    const p2 = bridge.direct.pair({ link: 'codync://pair?v=4&id=c2' })
    releasePair()
    await p2
    bridge.direct.cancelPair()
    await new Promise((r) => setTimeout(r, 10))

    assert.equal(mock.calls.filter((c) => c.cmd === 'direct_cancel_pair').length, 1)
  })
})

describe('shouldStartWindowDrag (WKWebView drag region shim)', () => {
  function node(matchedSelectors: string[], parentElement: DragTargetLike | null = null): DragTargetLike {
    return {
      parentElement,
      matches(selector: string) {
        const parts = selector.split(',').map((s) => s.trim())
        return parts.some((p) => matchedSelectors.includes(p))
      },
    }
  }

  it('allows dragging on .window-bar / .drag empty space and blocks on buttons / .no-drag / overlays', () => {
    const windowBar = node(['.window-bar', '.drag'])
    const spacer = node([], windowBar)
    const button = node(['button'], windowBar)
    const noDrag = node(['.no-drag'], windowBar)
    const insideNoDrag = node([], noDrag)

    assert.equal(shouldStartWindowDrag(spacer, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), true)
    assert.equal(shouldStartWindowDrag(spacer, { button: 2, clientX: 200, clientY: 16, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(button, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(insideNoDrag, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(spacer, { button: 0, clientX: 200, clientY: 16, detail: 1 }, true), false)
  })

  it('blocks dragging on call bar, overlay backdrops, update badge, work path chip, and panel thread top chrome', () => {
    const windowBar = node(['.window-bar', '.drag'])
    const callBar = node(['.call'], windowBar)
    const modalDim = node(['.modal-dim'], windowBar)
    const updateBadge = node(['.update-badge'], windowBar)
    const whereCopy = node(['.work-where-copy'], windowBar)
    const panelThreadChrome = node(['.panel-pane .thread-chat .top-chrome'], windowBar)

    assert.equal(shouldStartWindowDrag(callBar, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(modalDim, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(updateBadge, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(whereCopy, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(panelThreadChrome, { button: 0, clientX: 200, clientY: 16, detail: 1 }, false), false)
  })

  it('supports .workflow-viewport.chrome-hidden top strip away from traffic lights', () => {
    const viewport = node(['.workflow-viewport.chrome-hidden'])
    assert.equal(shouldStartWindowDrag(viewport, { button: 0, clientX: 120, clientY: 12, detail: 1 }, false), true)
    assert.equal(shouldStartWindowDrag(viewport, { button: 0, clientX: 40, clientY: 12, detail: 1 }, false), false)
    assert.equal(shouldStartWindowDrag(viewport, { button: 0, clientX: 120, clientY: 40, detail: 1 }, false), false)
  })
})
