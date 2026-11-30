// Shared macOS code signing and notarization configuration helpers for pure client-only packaging.
// All signing identities and notarization credentials come strictly from environment variables.

const APPLE_CERT_PREFIX_NAMES = [
  'Developer ID Application',
  'Developer ID Installer',
  '3rd Party Mac Developer Application',
  '3rd Party Mac Developer Installer',
  'Apple Distribution',
  'Apple Development',
  'Mac Developer',
]

function trimEnv(env, name) {
  const value = env?.[name]
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : null
}

// electron-builder rejects identities prefixed with "Developer ID Application: " etc.
// Strip known certificate type prefixes so both full names and short "Name (TEAMID)" / SHA-1 hashes work.
function normalizeMacSigningIdentity(rawIdentity) {
  if (typeof rawIdentity !== 'string') return null
  const trimmed = rawIdentity.trim()
  if (!trimmed) return null
  for (const prefixName of APPLE_CERT_PREFIX_NAMES) {
    const colonPrefix = `${prefixName}:`
    if (trimmed.startsWith(colonPrefix)) {
      const stripped = trimmed.slice(colonPrefix.length).trim()
      return stripped || null
    }
  }
  return trimmed
}

function resolveSigningMode(env = process.env) {
  const rawIdentity = trimEnv(env, 'CSC_NAME') || trimEnv(env, 'APPLE_SIGN_IDENTITY')
  const cscLink = trimEnv(env, 'CSC_LINK')
  if (rawIdentity) {
    const builderIdentity = normalizeMacSigningIdentity(rawIdentity)
    if (!builderIdentity) {
      throw new Error('Signing identity is empty after removing the certificate prefix.')
    }
    return {
      enabled: true,
      mode: 'identity',
      rawIdentity,
      builderIdentity,
    }
  }
  if (cscLink) {
    return {
      enabled: true,
      mode: 'csc-link',
      rawIdentity: null,
      builderIdentity: undefined,
    }
  }
  return {
    enabled: false,
    mode: 'ad-hoc',
    rawIdentity: null,
    builderIdentity: null,
  }
}

function createClientOnlyMacSigningConfig(baseMac, env = process.env) {
  const signing = resolveSigningMode(env)
  if (!signing.enabled) {
    return {
      identity: null,
      hardenedRuntime: false,
      timestamp: 'none',
      gatekeeperAssess: false,
      notarize: false,
    }
  }
  return {
    identity: signing.builderIdentity,
    hardenedRuntime: true,
    entitlements: baseMac?.entitlements || 'resources/entitlements.mac.plist',
    entitlementsInherit: baseMac?.entitlementsInherit || 'resources/entitlements.mac.plist',
    timestamp: undefined,
    gatekeeperAssess: false,
    notarize: false,
  }
}

function resolveNotaryAuth(env = process.env) {
  const keychainProfile = trimEnv(env, 'NOTARY_KEYCHAIN_PROFILE') || trimEnv(env, 'APPLE_KEYCHAIN_PROFILE')
  const keychain = trimEnv(env, 'NOTARY_KEYCHAIN') || trimEnv(env, 'APPLE_KEYCHAIN')
  if (keychainProfile) {
    return {
      method: 'keychain-profile',
      keychainProfile,
      keychain,
    }
  }

  const apiKey = trimEnv(env, 'APPLE_API_KEY')
  const apiKeyId = trimEnv(env, 'APPLE_API_KEY_ID')
  const apiIssuer = trimEnv(env, 'APPLE_API_ISSUER')
  if (apiKey || apiKeyId || apiIssuer) {
    const missing = []
    if (!apiKey) missing.push('APPLE_API_KEY')
    if (!apiKeyId) missing.push('APPLE_API_KEY_ID')
    if (missing.length > 0) {
      throw new Error(`Incomplete App Store Connect API notarization config; missing: ${missing.join(', ')}.`)
    }
    return {
      method: 'api-key',
      key: apiKey,
      keyId: apiKeyId,
      issuer: apiIssuer,
    }
  }

  const appleId = trimEnv(env, 'APPLE_ID')
  const password = trimEnv(env, 'APPLE_APP_SPECIFIC_PASSWORD')
  const teamId = trimEnv(env, 'APPLE_TEAM_ID')
  if (appleId || password || teamId) {
    const missing = []
    if (!appleId) missing.push('APPLE_ID')
    if (!password) missing.push('APPLE_APP_SPECIFIC_PASSWORD')
    if (!teamId) missing.push('APPLE_TEAM_ID')
    if (missing.length > 0) {
      throw new Error(`Incomplete Apple ID notarization config; missing: ${missing.join(', ')}.`)
    }
    return {
      method: 'apple-id',
      appleId,
      password,
      teamId,
    }
  }

  return null
}

function buildNotaryAuthArgs(auth) {
  if (!auth) return []
  switch (auth.method) {
    case 'keychain-profile':
      return [
        '--keychain-profile',
        auth.keychainProfile,
        ...(auth.keychain ? ['--keychain', auth.keychain] : []),
      ]
    case 'api-key':
      return [
        '--key',
        auth.key,
        '--key-id',
        auth.keyId,
        ...(auth.issuer ? ['--issuer', auth.issuer] : []),
      ]
    case 'apple-id':
      return [
        '--apple-id',
        auth.appleId,
        '--password',
        auth.password,
        '--team-id',
        auth.teamId,
      ]
    default:
      throw new Error(`Unsupported notarization auth method: ${String(auth.method)}`)
  }
}

function parseCodesignAuthority(codesignStderr) {
  const match = String(codesignStderr || '').match(/^Authority=(.+)$/m)
  return match ? match[1].trim() : null
}

function matchValidCodesignHash(findIdentityOutput, query) {
  if (!query) return null
  const needle = query.trim()
  if (!needle) return null
  for (const line of String(findIdentityOutput || '').split(/\r?\n/)) {
    const match = line.match(/^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"([^"]+)"/)
    if (!match) continue
    const [, hash, name] = match
    if (hash.toUpperCase() === needle.toUpperCase() || name === needle) {
      return hash.toUpperCase()
    }
  }
  return null
}

function parseNotarySubmitJson(stdout) {
  const text = String(stdout || '').trim()
  if (!text) return null
  try {
    const parsed = JSON.parse(text)
    return {
      id: typeof parsed.id === 'string' ? parsed.id : null,
      status: typeof parsed.status === 'string' ? parsed.status : null,
      message: typeof parsed.message === 'string' ? parsed.message : null,
    }
  } catch {
    return null
  }
}

module.exports = {
  APPLE_CERT_PREFIX_NAMES,
  normalizeMacSigningIdentity,
  resolveSigningMode,
  createClientOnlyMacSigningConfig,
  resolveNotaryAuth,
  buildNotaryAuthArgs,
  parseCodesignAuthority,
  matchValidCodesignHash,
  parseNotarySubmitJson,
}
