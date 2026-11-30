import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { test } from 'node:test'

const require = createRequire(import.meta.url)
const {
  buildNotaryAuthArgs,
  createClientOnlyMacSigningConfig,
  matchValidCodesignHash,
  normalizeMacSigningIdentity,
  parseCodesignAuthority,
  parseNotarySubmitJson,
  resolveNotaryAuth,
  resolveSigningMode,
} = require('./client-only-signing.cjs')

test('normalizeMacSigningIdentity strips certificate prefixes while keeping names and SHA-1 hashes', () => {
  assert.equal(
    normalizeMacSigningIdentity('Developer ID Application: Example Developer (ABCDE12345)'),
    'Example Developer (ABCDE12345)',
  )
  assert.equal(normalizeMacSigningIdentity('Example Developer (ABCDE12345)'), 'Example Developer (ABCDE12345)')
  assert.equal(
    normalizeMacSigningIdentity('0123456789ABCDEF0123456789ABCDEF01234567'),
    '0123456789ABCDEF0123456789ABCDEF01234567',
  )
  assert.equal(normalizeMacSigningIdentity('   '), null)
})

test('createClientOnlyMacSigningConfig toggles between ad-hoc fallback and hardened Developer ID signing', () => {
  const baseMac = {
    entitlements: 'resources/entitlements.mac.plist',
    entitlementsInherit: 'resources/entitlements.mac.plist',
  }

  const unsigned = createClientOnlyMacSigningConfig(baseMac, {})
  assert.equal(unsigned.identity, null)
  assert.equal(unsigned.hardenedRuntime, false)
  assert.equal(unsigned.timestamp, 'none')
  assert.equal(unsigned.notarize, false)

  const fromAppleSign = createClientOnlyMacSigningConfig(baseMac, {
    APPLE_SIGN_IDENTITY: 'Developer ID Application: Example Developer (ABCDE12345)',
  })
  assert.equal(fromAppleSign.identity, 'Example Developer (ABCDE12345)')
  assert.equal(fromAppleSign.hardenedRuntime, true)
  assert.equal(fromAppleSign.timestamp, undefined)
  assert.equal(fromAppleSign.entitlements, 'resources/entitlements.mac.plist')
  assert.equal(fromAppleSign.entitlementsInherit, 'resources/entitlements.mac.plist')
  assert.equal(fromAppleSign.notarize, false)

  const fromCscLink = createClientOnlyMacSigningConfig(baseMac, {
    CSC_LINK: '/tmp/example.p12',
  })
  assert.equal(fromCscLink.identity, undefined)
  assert.equal(fromCscLink.hardenedRuntime, true)
  assert.equal(fromCscLink.timestamp, undefined)
})

test('resolveSigningMode prefers CSC_NAME over APPLE_SIGN_IDENTITY and rejects empty prefix-only identity', () => {
  const mode = resolveSigningMode({
    CSC_NAME: 'Developer ID Application: Primary Dev (TEAM111111)',
    APPLE_SIGN_IDENTITY: 'Developer ID Application: Secondary Dev (TEAM222222)',
  })
  assert.equal(mode.enabled, true)
  assert.equal(mode.builderIdentity, 'Primary Dev (TEAM111111)')

  assert.throws(
    () => resolveSigningMode({ APPLE_SIGN_IDENTITY: 'Developer ID Application:   ' }),
    /empty after removing the certificate prefix/,
  )
})

test('resolveNotaryAuth supports keychain profile, API key, and Apple ID while rejecting partial configs', () => {
  assert.equal(resolveNotaryAuth({}), null)

  const keychainAuth = resolveNotaryAuth({
    NOTARY_KEYCHAIN_PROFILE: 'example-profile',
    NOTARY_KEYCHAIN: '/tmp/login.keychain-db',
  })
  assert.deepEqual(buildNotaryAuthArgs(keychainAuth), [
    '--keychain-profile',
    'example-profile',
    '--keychain',
    '/tmp/login.keychain-db',
  ])

  const apiKeyAuth = resolveNotaryAuth({
    APPLE_API_KEY: '/tmp/AuthKey.p8',
    APPLE_API_KEY_ID: 'KEY1234567',
    APPLE_API_ISSUER: '00000000-0000-0000-0000-000000000000',
  })
  assert.deepEqual(buildNotaryAuthArgs(apiKeyAuth), [
    '--key',
    '/tmp/AuthKey.p8',
    '--key-id',
    'KEY1234567',
    '--issuer',
    '00000000-0000-0000-0000-000000000000',
  ])

  const individualApiKeyAuth = resolveNotaryAuth({
    APPLE_API_KEY: '/tmp/AuthKey.p8',
    APPLE_API_KEY_ID: 'KEY1234567',
  })
  assert.deepEqual(buildNotaryAuthArgs(individualApiKeyAuth), [
    '--key',
    '/tmp/AuthKey.p8',
    '--key-id',
    'KEY1234567',
  ])

  const appleIdAuth = resolveNotaryAuth({
    APPLE_ID: 'dev@example.com',
    APPLE_APP_SPECIFIC_PASSWORD: 'xxxx-xxxx-xxxx-xxxx',
    APPLE_TEAM_ID: 'ABCDE12345',
  })
  assert.deepEqual(buildNotaryAuthArgs(appleIdAuth), [
    '--apple-id',
    'dev@example.com',
    '--password',
    'xxxx-xxxx-xxxx-xxxx',
    '--team-id',
    'ABCDE12345',
  ])

  assert.throws(() => resolveNotaryAuth({ APPLE_API_KEY: '/tmp/AuthKey.p8' }), /APPLE_API_KEY_ID/)
  assert.throws(() => resolveNotaryAuth({ APPLE_ID: 'dev@example.com' }), /APPLE_APP_SPECIFIC_PASSWORD/)
})

test('codesign and notarytool output parsers extract authority, identity hash, and submission status', () => {
  const stderr = [
    'Executable=/tmp/Codync Client.app/Contents/MacOS/Codync Client',
    'Authority=Developer ID Application: Example Developer (ABCDE12345)',
    'Authority=Developer ID Certification Authority',
  ].join('\n')
  assert.equal(parseCodesignAuthority(stderr), 'Developer ID Application: Example Developer (ABCDE12345)')

  const findIdentityOut = [
    '  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Developer ID Application: Example Developer (ABCDE12345)"',
    '     1 valid identities found',
  ].join('\n')
  assert.equal(
    matchValidCodesignHash(findIdentityOut, 'Developer ID Application: Example Developer (ABCDE12345)'),
    '0123456789ABCDEF0123456789ABCDEF01234567',
  )

  assert.deepEqual(
    parseNotarySubmitJson('{"id":"sub-123","status":"Accepted","message":"Processing complete"}'),
    { id: 'sub-123', status: 'Accepted', message: 'Processing complete' },
  )
})
