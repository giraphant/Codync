// Builds and packages a standalone macOS pure remote client-only app (.app + .dmg).
// Compiles with CODYNC_DEFAULT_CLIENT_ONLY=1 and physically excludes codync-host and CodyncScreen.app.
//
// Usage:
//   node tools/package-client-only.mjs [--arch arm64|x64]
//
// Optional signing environment variables (defaults to ad-hoc signing when omitted):
//   CSC_NAME or APPLE_SIGN_IDENTITY  Developer ID Application identity ("Name (TEAMID)", full name, or SHA-1 hash)
//   CSC_LINK (+ CSC_KEY_PASSWORD)    Base64/path .p12 signing certificate for CI
//
// Optional notarization environment variables (requires signing):
//   NOTARY_KEYCHAIN_PROFILE          Keychain profile created via `xcrun notarytool store-credentials`
//     (alias: APPLE_KEYCHAIN_PROFILE; optional NOTARY_KEYCHAIN / APPLE_KEYCHAIN)
//   APPLE_API_KEY + APPLE_API_KEY_ID (+ optional APPLE_API_ISSUER)
//   APPLE_ID + APPLE_APP_SPECIFIC_PASSWORD + APPLE_TEAM_ID
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

if (process.platform !== 'darwin') {
  throw new Error('package-client-only.mjs currently supports macOS only.')
}

const require = createRequire(import.meta.url)
const {
  buildNotaryAuthArgs,
  matchValidCodesignHash,
  parseCodesignAuthority,
  parseNotarySubmitJson,
  resolveNotaryAuth,
  resolveSigningMode,
} = require('./client-only-signing.cjs')

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = resolve(root, '../..')

function parseArch(argv) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--arch' && argv[i + 1]) return argv[i + 1]
    if (argv[i].startsWith('--arch=')) return argv[i].slice('--arch='.length)
  }
  return process.env.CODYNC_CLIENT_ONLY_ARCH || process.arch
}

function verifySignedApp(appPath) {
  execFileSync('codesign', ['--verify', '--deep', '--strict', '--verbose=2', appPath], { stdio: 'inherit' })

  const details = spawnSync('codesign', ['-dvv', appPath], { encoding: 'utf8' })
  if (details.status !== 0) {
    throw new Error(`Failed to inspect signature on ${appPath}: ${details.stderr || details.stdout}`)
  }
  const combined = `${details.stdout}\n${details.stderr}`
  if (!combined.includes('runtime')) {
    throw new Error(`Signed app ${appPath} is missing the macOS hardened runtime flag.`)
  }
  const authority = parseCodesignAuthority(combined)
  if (!authority) {
    throw new Error(`Signed app ${appPath} has no signing Authority (expected Developer ID certificate).`)
  }

  const ent = spawnSync('codesign', ['-d', '--entitlements', ':-', appPath], { encoding: 'utf8' })
  if (ent.status !== 0) {
    throw new Error(`Failed to inspect entitlements on ${appPath}: ${ent.stderr || ent.stdout}`)
  }
  const entitlementsXml = `${ent.stdout}\n${ent.stderr}`
  for (const required of ['com.apple.security.cs.allow-jit', 'com.apple.security.device.audio-input']) {
    if (!entitlementsXml.includes(required)) {
      throw new Error(`Signed app ${appPath} is missing required entitlement ${required}.`)
    }
  }

  return authority
}

function resolveDmgSignIdentity(appAuthority, signing) {
  const probe = spawnSync('security', ['find-identity', '-v', '-p', 'codesigning'], { encoding: 'utf8' })
  if (probe.status === 0) {
    const hash =
      matchValidCodesignHash(probe.stdout, appAuthority) ||
      matchValidCodesignHash(probe.stdout, signing.rawIdentity)
    if (hash) return hash
  }
  return appAuthority || signing.rawIdentity
}

function notarizeAndStaple({ dmgPath, appDir, notaryAuth }) {
  const authArgs = buildNotaryAuthArgs(notaryAuth)
  console.log(`\nSubmitting DMG to Apple Notary service (auth: ${notaryAuth.method})...`)

  const submit = spawnSync(
    'xcrun',
    ['notarytool', 'submit', dmgPath, ...authArgs, '--wait', '--output-format', 'json'],
    { encoding: 'utf8', maxBuffer: 20 * 1024 * 1024 },
  )

  const parsed = parseNotarySubmitJson(submit.stdout)
  const submissionId = parsed?.id || null
  const status = parsed?.status || null

  if (submit.status !== 0 || status !== 'Accepted') {
    if (submissionId) {
      console.error(`Notarization did not succeed (id=${submissionId}, status=${status || 'unknown'}). Fetching notary log...`)
      const logResult = spawnSync('xcrun', ['notarytool', 'log', submissionId, ...authArgs], {
        encoding: 'utf8',
        maxBuffer: 20 * 1024 * 1024,
      })
      if (logResult.stdout) console.error(logResult.stdout)
      if (logResult.stderr) console.error(logResult.stderr)
    } else if (submit.stderr) {
      console.error(submit.stderr)
    }
    throw new Error(
      `Apple notarization failed${submissionId ? ` (submission ${submissionId})` : ''}${status ? `: ${status}` : ''}.`,
    )
  }

  console.log(`Notarization Accepted (submission id: ${submissionId}). Stapling ticket...`)
  execFileSync('xcrun', ['stapler', 'staple', dmgPath], { stdio: 'inherit' })
  execFileSync('xcrun', ['stapler', 'validate', dmgPath], { stdio: 'inherit' })

  if (existsSync(appDir)) {
    execFileSync('xcrun', ['stapler', 'staple', appDir], { stdio: 'inherit' })
    execFileSync('xcrun', ['stapler', 'validate', appDir], { stdio: 'inherit' })
  }

  return { submissionId, status }
}

const arch = parseArch(process.argv.slice(2))
if (!['arm64', 'x64'].includes(arch)) {
  throw new Error(`Unsupported macOS architecture "${arch}"; expected arm64 or x64.`)
}

const signing = resolveSigningMode(process.env)
const notaryAuth = resolveNotaryAuth(process.env)
if (notaryAuth && !signing.enabled) {
  throw new Error(
    'Notarization requires a Developer ID signing identity; set CSC_NAME or APPLE_SIGN_IDENTITY.',
  )
}

const stageDir = join(root, 'build/client-only')
mkdirSync(stageDir, { recursive: true })

// Write a clean main-environment account config with null cloud credentials.
const accountConfigPath = join(stageDir, 'account-config.json')
writeFileSync(
  accountConfigPath,
  `${JSON.stringify({ environment: 'main', clerkPublishableKey: null, cloudURL: null }, null, 2)}\n`,
)

// Render the DMG window background if Swift + the background script are available.
const backgroundScript = join(repoRoot, 'packaging/dmg/background.swift')
const dmgBackground = join(stageDir, 'dmg-background.tiff')
if (existsSync(backgroundScript)) {
  execFileSync(
    'swift',
    [backgroundScript, dmgBackground, 'Codync Solo', 'Then open Codync Solo and pair a remote computer.'],
    { cwd: root, stdio: 'inherit' },
  )
}

const bin = (name) => join(root, 'node_modules/.bin', name)

// Build main/preload/renderer with compile-time default client-only mode enabled.
execFileSync(bin('electron-vite'), ['build'], {
  cwd: root,
  stdio: 'inherit',
  env: {
    ...process.env,
    CODYNC_DEFAULT_CLIENT_ONLY: '1',
  },
})

// Package macOS .app + .dmg using ad-hoc signing unless an explicit signing identity is provided.
const builderEnv = {
  ...process.env,
  CODYNC_CLIENT_ONLY_ARCH: arch,
  CSC_IDENTITY_AUTO_DISCOVERY: signing.enabled ? 'true' : 'false',
  ...(signing.builderIdentity ? { CSC_NAME: signing.builderIdentity } : {}),
}

execFileSync(bin('electron-builder'), ['--mac', `--${arch}`, '--config', 'tools/client-only-builder.cjs'], {
  cwd: root,
  stdio: 'inherit',
  env: builderEnv,
})

const outDir = join(root, 'dist/client-only')
const dmgPath = join(outDir, `Codync-Solo-${arch}.dmg`)
const blockmapPath = `${dmgPath}.blockmap`
const appDir = join(outDir, arch === 'arm64' ? 'mac-arm64' : 'mac', 'Codync Solo.app')

if (!existsSync(dmgPath)) {
  throw new Error(`Expected DMG was not created at ${dmgPath}`)
}
if (existsSync(blockmapPath)) {
  rmSync(blockmapPath, { force: true })
}

let signedAuthority = null
let notarization = null

if (signing.enabled) {
  signedAuthority = verifySignedApp(appDir)
  const dmgIdentity = resolveDmgSignIdentity(signedAuthority, signing)
  console.log(`\nSigning DMG with timestamp (${signedAuthority})...`)
  execFileSync('codesign', ['--force', '--timestamp', '--sign', dmgIdentity, dmgPath], { stdio: 'inherit' })
  execFileSync('codesign', ['--verify', '--verbose=2', dmgPath], { stdio: 'inherit' })

  if (notaryAuth) {
    notarization = notarizeAndStaple({ dmgPath, appDir, notaryAuth })
  }
}

const sizeBytes = statSync(dmgPath).size
const sha256 = createHash('sha256').update(readFileSync(dmgPath)).digest('hex')
console.log('')
console.log('Client-only macOS package ready:')
console.log(`  DMG:         ${dmgPath}`)
console.log(`  App:         ${appDir}`)
console.log(`  Arch:        ${arch}`)
console.log(`  Signing:     ${signedAuthority || 'ad-hoc'}`)
console.log(`  Notarized:   ${notarization ? `${notarization.status} (${notarization.submissionId})` : 'no'}`)
console.log(`  Size:        ${(sizeBytes / (1024 * 1024)).toFixed(2)} MiB (${sizeBytes} bytes)`)
console.log(`  SHA256:      ${sha256}`)
