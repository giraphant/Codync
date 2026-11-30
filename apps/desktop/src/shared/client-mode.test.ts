import assert from 'node:assert/strict'
import { test } from 'node:test'
import { resolveClientOnly } from './client-mode.ts'

test('defaults to false when no CLI flag, env var or persisted pref is set', () => {
  assert.deepEqual(resolveClientOnly({ argv: [], env: {}, persisted: false }), { active: false, persisted: false, source: 'default' })
})

test('persisted pref enables client-only mode when neither CLI nor env overrides it', () => {
  assert.deepEqual(resolveClientOnly({ argv: [], env: {}, persisted: true }), { active: true, persisted: true, source: 'pref' })
})

test('CODYNC_CLIENT_ONLY env var accepts truthy and falsy values and overrides persisted pref', () => {
  for (const val of ['1', 'true', 'TRUE', 'yes', 'on']) {
    assert.deepEqual(resolveClientOnly({ argv: [], env: { CODYNC_CLIENT_ONLY: val }, persisted: false }), { active: true, persisted: false, source: 'env' })
  }
  for (const val of ['0', 'false', 'FALSE', 'no', 'off']) {
    assert.deepEqual(resolveClientOnly({ argv: [], env: { CODYNC_CLIENT_ONLY: val }, persisted: true }), { active: false, persisted: true, source: 'env' })
  }
  // Unrecognized env values fall through to persisted pref.
  assert.deepEqual(resolveClientOnly({ argv: [], env: { CODYNC_CLIENT_ONLY: 'maybe' }, persisted: true }), { active: true, persisted: true, source: 'pref' })
})

test('CLI flags override env var and persisted pref, with the last flag winning', () => {
  assert.deepEqual(resolveClientOnly({ argv: ['--client-only'], env: { CODYNC_CLIENT_ONLY: '0' }, persisted: false }), { active: true, persisted: false, source: 'cli' })
  assert.deepEqual(resolveClientOnly({ argv: ['--no-client-only'], env: { CODYNC_CLIENT_ONLY: '1' }, persisted: true }), { active: false, persisted: true, source: 'cli' })
  assert.deepEqual(resolveClientOnly({ argv: ['--client-only', '--no-client-only'], env: {}, persisted: true }), { active: false, persisted: true, source: 'cli' })
  assert.deepEqual(resolveClientOnly({ argv: ['--no-client-only', '--client-only'], env: {}, persisted: false }), { active: true, persisted: false, source: 'cli' })
})
