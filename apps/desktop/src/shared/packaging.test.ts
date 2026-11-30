import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
const require = createRequire(import.meta.url)
const dev = require('../../tools/dev-builder.cjs')
const clientOnly = require('../../tools/client-only-builder.cjs')
const { AppInfo } = require('app-builder-lib/out/appInfo')
const { getWindowsInstallationDirName, getWindowsInstallationAppPackageName } = require('app-builder-lib/out/targets/targetUtil')
const { parse } = require('yaml')
const prod = parse(readFileSync(new URL('../../electron-builder.yml', import.meta.url), 'utf8'))
const metadata = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'))

test('Linux packages and Windows installation resources have separate development names', () => {
  const mainInfo = new AppInfo({ config: prod, metadata })
  const devInfo = new AppInfo({ config: dev, metadata: { ...metadata, ...dev.extraMetadata } })
  assert.equal(mainInfo.linuxPackageName, 'codync-desktop')
  assert.equal(devInfo.linuxPackageName, 'codync-desktop-dev')
  assert.notEqual(devInfo.updaterCacheDirName, mainInfo.updaterCacheDirName)
  assert.notEqual(getWindowsInstallationDirName(devInfo, true), getWindowsInstallationDirName(mainInfo, true))
  assert.notEqual(getWindowsInstallationAppPackageName(devInfo.name), getWindowsInstallationAppPackageName(mainInfo.name))
  assert.equal(dev.extraMetadata.desktopName, 'codync-dev.desktop')
})

test('macOS packaging declares local network access', () => {
  for (const config of [prod, dev, clientOnly]) assert.ok(config.mac.extendInfo.NSLocalNetworkUsageDescription)
})

test('development packaging registers only development callbacks and background helpers', () => {
  assert.equal(dev.appId, 'com.pokai.Codync.dev')
  assert.equal(dev.productName, 'Codync Dev')
  assert.equal(dev.publish, null)
  assert.ok(new RegExp(dev.mac.signIgnore[0]).test('CodyncDevScreen.app/Contents/Helpers/cua-driver'))
  assert.deepEqual(dev.protocols.flatMap((p: { schemes: string[] }) => p.schemes), ['codync-dev', 'com.pokai.Codync.dev'])
  assert.deepEqual(dev.mac.extraFiles.map((f: { to: string }) => f.to), [
    'Library/LoginItems/CodyncDevScreen.app',
    'Library/LaunchAgents/com.pokai.Codync.dev.screen.plist',
  ])
  assert.ok(dev.win.extraResources.some((f: { to: string }) => f.to === 'codync-dev-hostw.exe'))
  assert.ok(!dev.win.extraResources.some((f: { to: string }) => f.to === 'codync-hostw.exe'))
  assert.equal(dev.linux.executableName, 'codync-dev')
})

test('client-only macOS packaging builds Codync Solo and physically excludes host, screen, cloud publish, and leaked binaries', async (t) => {
  assert.equal(clientOnly.appId, 'com.pokai.Codync.solo')
  assert.equal(clientOnly.productName, 'Codync Solo')
  assert.equal(clientOnly.extraMetadata.name, 'codync-solo')
  assert.equal(clientOnly.extraMetadata.productName, 'Codync Solo')
  assert.equal(clientOnly.mac.artifactName, 'Codync-Solo-${arch}.${ext}')
  assert.equal(clientOnly.dmg.artifactName, 'Codync-Solo-${arch}.dmg')
  assert.equal(clientOnly.publish, null)
  assert.equal(clientOnly.mac.notarize, false)
  assert.deepEqual(clientOnly.mac.extraResources, [])
  assert.deepEqual(clientOnly.mac.extraFiles, [])
  assert.deepEqual(clientOnly.protocols, [{ name: 'Codync Solo', schemes: ['codync'] }])
  assert.deepEqual(clientOnly.extraResources.map((f: { to: string }) => f.to), ['account-config.json', 'tray'])

  const outDir = mkdtempSync(join(tmpdir(), 'codync-solo-pack-'))
  t.after(() => rmSync(outDir, { recursive: true, force: true }))
  mkdirSync(join(outDir, 'Codync Solo.app/Contents/Resources/tray'), { recursive: true })
  writeFileSync(join(outDir, 'Codync Solo.app/Contents/Resources/account-config.json'), '{}')
  await assert.doesNotReject(clientOnly.afterPack({ appOutDir: outDir }))

  writeFileSync(join(outDir, 'Codync Solo.app/Contents/Resources/codync-host'), 'binary')
  await assert.rejects(clientOnly.afterPack({ appOutDir: outDir }), /must not contain host or screen binaries/)
  rmSync(join(outDir, 'Codync Solo.app/Contents/Resources/codync-host'))

  mkdirSync(join(outDir, 'Codync Solo.app/Contents/Library/LoginItems/CodyncScreen.app'), { recursive: true })
  await assert.rejects(clientOnly.afterPack({ appOutDir: outDir }), /must not contain host or screen binaries/)
})
