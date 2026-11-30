import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  formatCheckCode,
  isBase64UrlOfLength,
  mergeDirectURLs,
  normalizeDirectURL,
  normalizeDirectURLs,
  parsePairingLink,
  toChannelURL,
} from './direct.ts'

const VALID_ID = 'NHUPmL1Z_PyUbaRaqr6TOw'
const VALID_SIGN_KEY = 'iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w'
const VALID_BOX_KEY = 'zo060cy2M-x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk'
const VALID_CODE = 'CAgICAgICAgICAgICAgICA'

const sampleLink = (scheme = 'codync', extra = '') =>
  `${scheme}://pair?v=3&name=Mac%20mini&id=${VALID_ID}&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}&urls=${encodeURIComponent('http://192.168.1.10:19222,http://100.64.0.2:19222')}${extra}`

test('normalizes direct URLs to origin and rejects unsafe schemes', () => {
  assert.equal(normalizeDirectURL('192.168.1.10:19222'), 'http://192.168.1.10:19222')
  assert.equal(normalizeDirectURL('http://100.64.0.5:19222/'), 'http://100.64.0.5:19222')
  assert.equal(normalizeDirectURL('https://mini.ts.net/path/'), 'https://mini.ts.net')
  assert.equal(normalizeDirectURL('ws://192.168.1.10:19222/channel?v=1'), 'http://192.168.1.10:19222')
  assert.equal(normalizeDirectURL('wss://mini.example.com/channel?v=1'), 'https://mini.example.com')
  assert.equal(normalizeDirectURL('javascript:alert(1)'), null)
  assert.equal(normalizeDirectURL('file:///etc/passwd'), null)
  assert.equal(normalizeDirectURL(''), null)
  assert.deepEqual(
    normalizeDirectURLs(['192.168.1.10:19222', 'http://192.168.1.10:19222/', 'bad://x']),
    ['http://192.168.1.10:19222'],
  )
})

test('converts normalized HTTP(S) URLs to /channel?v=1 WebSocket URLs', () => {
  assert.equal(toChannelURL('http://192.168.1.10:19222'), 'ws://192.168.1.10:19222/channel?v=1')
  assert.equal(toChannelURL('https://mini.ts.net'), 'wss://mini.ts.net/channel?v=1')
  assert.equal(toChannelURL('https://mini.ts.net/sub'), 'wss://mini.ts.net/channel?v=1')
  assert.equal(toChannelURL('ftp://nope'), null)
})

test('parses valid v3 pairing links for codync:// and codync-dev:// and prepends addressOverride', () => {
  const parsed = parsePairingLink(sampleLink('codync'))
  assert.equal(parsed.ok, true)
  if (!parsed.ok) return
  assert.equal(parsed.value.computerId, VALID_ID)
  assert.equal(parsed.value.signKey, VALID_SIGN_KEY)
  assert.equal(parsed.value.boxKey, VALID_BOX_KEY)
  assert.equal(parsed.value.code, VALID_CODE)
  assert.equal(parsed.value.name, 'Mac mini')
  assert.deepEqual(parsed.value.urls, ['http://192.168.1.10:19222', 'http://100.64.0.2:19222'])

  const devParsed = parsePairingLink(sampleLink('codync-dev'), '100.99.0.1:19222')
  assert.equal(devParsed.ok, true)
  if (!devParsed.ok) return
  assert.deepEqual(devParsed.value.urls, [
    'http://100.99.0.1:19222',
    'http://192.168.1.10:19222',
    'http://100.64.0.2:19222',
  ])
})

test('rejects invalid pairing links with actionable messages', () => {
  assert.equal(parsePairingLink('').ok, false)
  assert.equal(parsePairingLink('https://example.com/pair').ok, false)
  assert.equal(parsePairingLink('codync://other?v=3').ok, false)
  assert.equal(parsePairingLink(`codync://pair?v=2&name=Mac&id=${VALID_ID}&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}&urls=http://1.2.3.4:19222`).ok, false)
  assert.equal(parsePairingLink(`codync://pair?v=3&name=Mac&id=short&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}&urls=http://1.2.3.4:19222`).ok, false)
  assert.equal(parsePairingLink(`codync://pair?v=3&name=Mac&id=${VALID_ID}&sk=short&bk=${VALID_BOX_KEY}&code=${VALID_CODE}&urls=http://1.2.3.4:19222`).ok, false)
  assert.equal(parsePairingLink(`codync://pair?v=3&name=Mac&id=${VALID_ID}&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}`).ok, false)
  assert.equal(parsePairingLink(sampleLink('codync'), 'ftp://bad').ok, false)
})

test('formats 6-digit check code, validates base64url byte lengths, and merges URLs without duplicates', () => {
  assert.equal(formatCheckCode('275411'), '275 411')
  assert.equal(formatCheckCode('12345'), '12345')
  assert.equal(isBase64UrlOfLength(VALID_ID, 16), true)
  assert.equal(isBase64UrlOfLength(VALID_SIGN_KEY, 32), true)
  assert.equal(isBase64UrlOfLength(VALID_SIGN_KEY, 16), false)
  assert.deepEqual(
    mergeDirectURLs(['http://100.64.0.1:19222'], ['http://100.64.0.1:19222/', 'http://192.168.1.2:19222']),
    ['http://100.64.0.1:19222', 'http://192.168.1.2:19222'],
  )
})
