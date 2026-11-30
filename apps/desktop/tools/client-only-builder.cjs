// Pure remote client-only electron-builder config (no local host, no Codync Screen, no cloud keys, no auto-update feed).
// Composes electron-builder.yml directly so variant-owned arrays replace instead of merging.
const { execFileSync } = require('node:child_process')
const { accessSync, existsSync, readdirSync, readFileSync } = require('node:fs')
const { join } = require('node:path')
const { parse } = require('yaml')
const { createClientOnlyMacSigningConfig, resolveSigningMode } = require('./client-only-signing.cjs')

const root = join(__dirname, '..')
const base = parse(readFileSync(join(root, 'electron-builder.yml'), 'utf8'))

const FORBIDDEN_BUNDLE_ENTRIES = [
  /^codync-host(?:\.exe)?$/i,
  /^codync-hostw\.exe$/i,
  /^codync-dev-hostw\.exe$/i,
  /^Codync(?:Dev)?Screen\.app$/i,
  /^cua-driver(?:-uia)?(?:\.exe)?$/i,
  /^com\.pokai\.Codync(?:\.dev)?\.screen\.plist$/i,
  /^LoginItems$/,
  /^LaunchAgents$/,
]

const APPLE_WEIGHTS = ['light', 'regular', 'medium', 'semibold', 'bold', 'black']

function findForbiddenEntries(dir, rel = '') {
  const hits = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const entryRel = rel ? `${rel}/${entry.name}` : entry.name
    if (FORBIDDEN_BUNDLE_ENTRIES.some((pattern) => pattern.test(entry.name))) {
      hits.push(entryRel)
    }
    if (entry.isDirectory()) {
      hits.push(...findForbiddenEntries(join(dir, entry.name), entryRel))
    }
  }
  return hits
}

async function verifyClientOnlyBeforePack(context) {
  const projectDir = context.packager.projectDir
  const configPath = join(projectDir, 'build/client-only/account-config.json')
  const config = JSON.parse(readFileSync(configPath, 'utf8'))
  if (config.environment !== 'main' || config.clerkPublishableKey !== null || config.cloudURL !== null) {
    throw new Error('Client-only packaging requires build/client-only/account-config.json with environment=main and null cloud credentials.')
  }
  if (context.electronPlatformName === 'darwin') {
    const symbols = join(projectDir, 'out/renderer/symbols')
    const manifest = JSON.parse(readFileSync(join(symbols, 'manifest.json'), 'utf8'))
    if (!manifest['apple.logo']) throw new Error('The macOS client-only build is missing the Apple logo; rebuild on macOS.')
    for (const weight of APPLE_WEIGHTS) {
      accessSync(join(symbols, `apple.logo.${weight}.png`))
    }
  }
}

const targetArch = process.env.CODYNC_CLIENT_ONLY_ARCH || process.arch
const signing = resolveSigningMode(process.env)
const dmgBackground = join(root, 'build/client-only/dmg-background.tiff')

async function verifyClientOnlyAfterPack(context) {
  const hits = findForbiddenEntries(context.appOutDir)
  if (hits.length > 0) {
    throw new Error(`Client-only bundle must not contain host or screen binaries: ${hits.join(', ')}`)
  }
  // When signing with a Developer ID certificate, electron-builder runs @electron/osx-sign right after afterPack
  // so every nested framework, helper, dylib and the outer .app gets signed inside-out with hardened runtime.
  if (context.electronPlatformName === 'darwin' && !signing.enabled) {
    const productName = context.packager?.appInfo?.productFilename || 'Codync Client'
    const appPath = join(context.appOutDir, `${productName}.app`)
    if (existsSync(join(appPath, 'Contents/MacOS'))) {
      // Seal Info.plist, resources and bundle identifier with a clean ad-hoc signature so macOS arm64 accepts the app after quarantine removal.
      execFileSync('codesign', ['--force', '--deep', '--sign', '-', appPath], { stdio: 'inherit' })
      execFileSync('codesign', ['--verify', '--deep', '--strict', appPath], { stdio: 'inherit' })
    }
  }
}

module.exports = {
  ...base,
  beforePack: verifyClientOnlyBeforePack,
  afterPack: verifyClientOnlyAfterPack,
  appId: 'com.pokai.Codync.client',
  productName: 'Codync Client',
  extraMetadata: {
    name: 'codync-client',
    productName: 'Codync Client',
  },
  directories: {
    output: 'dist/client-only',
    buildResources: 'resources',
  },
  extraResources: [
    { from: 'build/client-only/account-config.json', to: 'account-config.json' },
    { from: 'resources/tray', to: 'tray' },
  ],
  protocols: [
    { name: 'Codync Client', schemes: ['codync'] },
  ],
  publish: null,
  mac: {
    ...base.mac,
    ...createClientOnlyMacSigningConfig(base.mac, process.env),
    target: [{ target: 'dmg', arch: [targetArch] }],
    artifactName: 'Codync-Client-Only-${arch}.${ext}',
    signIgnore: [],
    extraResources: [],
    extraFiles: [],
  },
  dmg: {
    ...base.dmg,
    artifactName: 'Codync-Client-Only-${arch}.dmg',
    background: existsSync(dmgBackground) ? 'build/client-only/dmg-background.tiff' : undefined,
    sign: false,
    writeUpdateInfo: false,
  },
}
