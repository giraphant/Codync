// Builds and packages a standalone macOS pure remote client-only app (.app + .dmg).
// Compiles with CODYNC_DEFAULT_CLIENT_ONLY=1 and physically excludes codync-host and CodyncScreen.app.
// Usage: node tools/package-client-only.mjs [--arch arm64|x64]
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

if (process.platform !== 'darwin') {
  throw new Error('package-client-only.mjs currently supports macOS only.')
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = resolve(root, '../..')

function parseArch(argv) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--arch' && argv[i + 1]) return argv[i + 1]
    if (argv[i].startsWith('--arch=')) return argv[i].slice('--arch='.length)
  }
  return process.env.CODYNC_CLIENT_ONLY_ARCH || process.arch
}

const arch = parseArch(process.argv.slice(2))
if (!['arm64', 'x64'].includes(arch)) {
  throw new Error(`Unsupported macOS architecture "${arch}"; expected arm64 or x64.`)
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
  execFileSync('swift', [backgroundScript, dmgBackground], { cwd: root, stdio: 'inherit' })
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
const explicitSign = Boolean(process.env.CSC_NAME?.trim() || process.env.CSC_LINK?.trim())
const builderEnv = {
  ...process.env,
  CODYNC_CLIENT_ONLY_ARCH: arch,
  ...(explicitSign ? {} : { CSC_IDENTITY_AUTO_DISCOVERY: 'false' }),
}

execFileSync(bin('electron-builder'), ['--mac', `--${arch}`, '--config', 'tools/client-only-builder.cjs'], {
  cwd: root,
  stdio: 'inherit',
  env: builderEnv,
})

const outDir = join(root, 'dist/client-only')
const dmgPath = join(outDir, `Codync-Client-Only-${arch}.dmg`)
const appDir = join(outDir, arch === 'arm64' ? 'mac-arm64' : 'mac', 'Codync Client.app')

if (!existsSync(dmgPath)) {
  throw new Error(`Expected DMG was not created at ${dmgPath}`)
}

const sizeBytes = statSync(dmgPath).size
const sha256 = createHash('sha256').update(readFileSync(dmgPath)).digest('hex')
console.log('')
console.log('Client-only macOS package ready:')
console.log(`  DMG:    ${dmgPath}`)
console.log(`  App:    ${appDir}`)
console.log(`  Arch:   ${arch}`)
console.log(`  Size:   ${(sizeBytes / (1024 * 1024)).toFixed(2)} MiB (${sizeBytes} bytes)`)
console.log(`  SHA256: ${sha256}`)
