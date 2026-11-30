import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import * as crypto from 'node:crypto'
import * as path from 'node:path'
import { test } from 'node:test'
import { maySendSetupFailure, trackBody } from './analytics.ts'
import { environmentProfile, hostEnvironmentError } from './environment.ts'
import { loadMainModule, settle } from './test-support/main-module.ts'

test('HostController in clientOnly mode stays disabled and never spawns, installs, or polls localhost', async () => {
  const identity = environmentProfile('main')
  const spawned: unknown[] = []
  const fetched: string[] = []
  const module = loadMainModule<typeof import('../main/host-controller.ts')>('host-controller', {
    'node:events': { EventEmitter },
    'node:crypto': crypto,
    'node:path': path,
    'node:fs': {
      existsSync: () => true,
      realpathSync: (p: string) => p,
      readFileSync: () => '{}',
      rmSync: () => {},
      mkdirSync: () => {},
      writeFileSync: () => {},
      promises: { readFile: async () => 'token' },
    },
    'node:os': { homedir: () => '/home/test', platform: () => 'darwin', tmpdir: () => '/tmp' },
    'node:child_process': {
      execFileSync: (...args: unknown[]) => { spawned.push(args); return '' },
      execFile: (...args: unknown[]) => { spawned.push(args) },
    },
    electron: { app: { isPackaged: true, getPath: () => '/prefs' } },
    './environment': { identity },
    '../shared/environment': { hostEnvironmentError },
    './screen': { unregisterScreenAgent: () => { spawned.push(['unregisterScreen']) } },
  }, {
    __dirname: '/app/out/main',
    process: { env: {}, resourcesPath: '/bundle' },
    fetch: async (url: string) => { fetched.push(url); throw new Error('unexpected fetch') },
  })

  const host = new module.HostController({ clientOnly: true })
  assert.equal(host.clientOnly, true)
  assert.equal(host.state.kind, 'disabled')
  assert.equal(host.binary, null)
  assert.equal(host.local, null)

  host.start()
  host.install()
  host.restart()
  await host.refresh()
  await host.uninstall()
  await host.prepareForUpdate()
  host.resumeAfterCancelledUpdate()
  assert.equal(await host.isIdleForUpdate(), false)
  await assert.rejects(host.call('hello', {}), /client-only/i)
  await settle()

  assert.deepEqual(spawned, [])
  assert.deepEqual(fetched, [])
})

test('Updates in clientOnly mode never touches autoUpdater, timers, or ShipIt', async () => {
  const calls: string[] = []
  const timers: unknown[] = []
  const updater = Object.assign(new EventEmitter(), {
    autoDownload: true,
    autoInstallOnAppQuit: false,
    checkForUpdates: async () => { calls.push('checkForUpdates') },
    downloadUpdate: async () => { calls.push('downloadUpdate') },
    quitAndInstall: () => { calls.push('quitAndInstall') },
  })
  const app = Object.assign(new EventEmitter(), {
    isPackaged: true,
    quit: () => { calls.push('quit') },
    getPath: () => '/Applications/Codync.app/Contents/MacOS/Codync',
    getVersion: () => '2.55.0',
  })
  const ipc = { handle: () => {}, on: () => {} }
  const host = new EventEmitter()

  const { Updates, yieldsToInstall } = loadMainModule<typeof import('../main/updates.ts')>('updates', {
    'node:child_process': {
      execFile: (...args: unknown[]) => { calls.push(`execFile:${String(args[0])}`) },
      execFileSync: (...args: unknown[]) => { calls.push(`execFileSync:${String(args[0])}`); return '' },
      spawn: (...args: unknown[]) => { calls.push(`spawn:${String(args[0])}`); return { unref() {} } },
    },
    'node:events': { EventEmitter },
    'node:fs': { existsSync: () => true },
    'node:os': { homedir: () => '/Users/me' },
    'node:path': path,
    electron: { app, BrowserWindow: {}, ipcMain: ipc, powerMonitor: { getSystemIdleTime: () => 0 }, shell: { openExternal: () => {} } },
    'electron-updater': {
      get autoUpdater() {
        calls.push('autoUpdater:init')
        return updater
      },
    },
    './account': { isMainEnvironment: () => true },
    './environment': { identity: environmentProfile('main') },
    './host-controller': { prefs: { get: () => true, set: () => {} } },
  }, {
    setTimeout: (...args: unknown[]) => { timers.push(args); return 1 },
    clearTimeout: () => {},
  })

  assert.equal(yieldsToInstall(true), false)
  const u = new Updates(host as never, { clientOnly: true })
  assert.equal(u.state.supported, false)
  u.register(() => [])
  u.check()
  u.setAutoCheck(true)
  u.setAutoDownload(true)
  await settle()

  assert.deepEqual(calls, [])
  assert.deepEqual(timers, [])
})

test('AccountService in clientOnly mode stays unconfigured and makes zero network requests', async () => {
  const fetched: string[] = []
  const mod = loadMainModule<typeof import('../main/account.ts')>('account', {
    'node:events': { EventEmitter },
    'node:fs': { promises: { readFile: async () => { throw new Error('ENOENT') }, writeFile: async () => {}, mkdir: async () => {}, unlink: async () => {} } },
    'node:path': path,
    electron: {
      app: { getPath: () => '/tmp/test-user-data', getVersion: () => '2.55.0' },
      BrowserWindow: {},
      ipcMain: { handle: () => {}, on: () => {} },
      safeStorage: { isEncryptionAvailable: () => false },
    },
    './auth': { authenticate: async () => { throw new Error('unexpected browser auth') }, AuthenticationEnded: class extends Error {} },
    './cloud': { dropDeviceKey: async () => {}, revokeThisDevice: async () => {} },
    './environment': { buildConfig: () => ({ clerkPublishableKey: 'pk_test', cloudURL: 'https://api.codync.dev' }), identity: environmentProfile('main') },
  }, {
    fetch: async (url: string) => { fetched.push(url); throw new Error('unexpected fetch') },
  })

  const acct = new mod.AccountService({ clientOnly: true })
  assert.equal(acct.state.ready, true)
  assert.equal(acct.state.configured, false)
  assert.equal(acct.state.user, null)
  assert.equal(acct.state.cloudURL, null)
  assert.equal(await acct.signIn('github'), 'error')
  await assert.rejects(acct.sessionToken(), /sign in/i)
  assert.deepEqual(fetched, [])
})

test('analytics in clientOnly mode blocks all PostHog outbound requests', async () => {
  const fetched: string[] = []
  const mod = loadMainModule<typeof import('../main/analytics.ts')>('analytics', {
    'node:crypto': crypto,
    'node:fs': { existsSync: () => false },
    'node:path': path,
    electron: { app: { getPath: () => '/tmp/test-user-data', getVersion: () => '2.55.0' } },
    '../shared/analytics': { maySendSetupFailure, trackBody },
    './environment': { identity: environmentProfile('main') },
    './host-controller': { baseURL: () => 'http://127.0.0.1:19222', dataDir: () => '/tmp/no-host', prefs: { get: () => true, set: () => {} } },
  }, {
    fetch: async (url: string) => { fetched.push(url); return { ok: true } },
  })

  mod.setAnalyticsClientOnly(true)
  mod.noteAnalyticsSetting('http://127.0.0.1:19222', 'hello', { analytics: true })
  mod.track({ clientOnly: true, call: async () => { fetched.push('host:track') } } as never, { event: 'app_opened' } as never)
  mod.reportHostSetupFailure('install')
  await settle()
  assert.deepEqual(fetched, [])
})
