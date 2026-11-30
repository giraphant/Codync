import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  formatCheckCode,
  isBase64UrlOfLength,
  mergeDirectURLs,
  NETWORK_INVITE_ERROR,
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

test('parses raw codync-host pair --json output, url-field JSON, and links with surrounding terminal noise', () => {
  const pairJson = JSON.stringify({
    name: 'Mac mini',
    computerId: VALID_ID,
    signKey: VALID_SIGN_KEY,
    boxKey: VALID_BOX_KEY,
    urls: ['http://192.168.1.10:19222', 'http://100.64.0.2:19222'],
    cloud: null,
    pairingUrl: sampleLink('codync'),
    expiresAt: 1700000000,
    shortCode: 'ABCD-EFGH',
  })

  // Exact single-line output from `codync-host pair --json`
  const fromPairJson = parsePairingLink(pairJson)
  assert.equal(fromPairJson.ok, true)
  if (!fromPairJson.ok) return
  assert.equal(fromPairJson.value.name, 'Mac mini')
  assert.deepEqual(fromPairJson.value.urls, ['http://192.168.1.10:19222', 'http://100.64.0.2:19222'])

  // Pretty-printed JSON with `url` field and fallback `urls` array
  const linkWithoutUrls = `codync://pair?v=3&name=Mac%20mini&id=${VALID_ID}&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}`
  const fromUrlJson = parsePairingLink(
    JSON.stringify({ url: linkWithoutUrls, urls: ['http://100.64.0.9:19222'] }, null, 2),
  )
  assert.equal(fromUrlJson.ok, true)
  if (!fromUrlJson.ok) return
  assert.deepEqual(fromUrlJson.value.urls, ['http://100.64.0.9:19222'])

  // Pasted with terminal prompt before and stderr note after (both with and without newlines)
  const withNoise = `$ codync-host pair --json\n${pairJson}\nThis computer isn't in an account, so it asks before a phone comes in.`
  const fromNoisy = parsePairingLink(withNoise)
  assert.equal(fromNoisy.ok, true)

  const collapsedByInput = `${pairJson}This computer isn't in an account, so it asks before a phone comes in.`
  const fromCollapsed = parsePairingLink(collapsedByInput)
  assert.equal(fromCollapsed.ok, true)

  // Quoted, backticked, or embedded in plain `codync-host pair` terminal text
  for (const wrapped of [
    `"${sampleLink('codync')}"`,
    `'${sampleLink('codync')}'`,
    `\`${sampleLink('codync')}\``,
    `<${sampleLink('codync')}>`,
    `Scan with the Codync app within 10 minutes, or open this link on the phone:\n${sampleLink('codync')}\n`,
    `Pair here (${sampleLink('codync-dev')}).`,
  ]) {
    const parsed = parsePairingLink(wrapped)
    assert.equal(parsed.ok, true, `expected to parse: ${wrapped}`)
  }

  // Raw link with unencoded space in name, trailing sentence period, preceding unrelated JSON, or codync-network in host name
  const withSpace = `codync://pair?v=3&name=Mac mini&id=${VALID_ID}&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}&urls=http://192.168.1.10:19222`
  const parsedSpace = parsePairingLink(withSpace)
  assert.equal(parsedSpace.ok, true)
  if (parsedSpace.ok) assert.equal(parsedSpace.value.name, 'Mac mini')

  const withTrailingPeriod = `codync://pair?v=3&name=Mac%20mini&id=${VALID_ID}&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}&urls=http://192.168.1.10:19222.`
  const parsedPeriod = parsePairingLink(withTrailingPeriod)
  assert.equal(parsedPeriod.ok, true)
  if (parsedPeriod.ok) assert.deepEqual(parsedPeriod.value.urls, ['http://192.168.1.10:19222'])

  const afterOtherJson = `{"url":"https://api.example.com/status"}\n${pairJson}`
  assert.equal(parsePairingLink(afterOtherJson).ok, true)

  const withNetworkInName = `codync://pair?v=3&name=codync-network:lab&id=${VALID_ID}&sk=${VALID_SIGN_KEY}&bk=${VALID_BOX_KEY}&code=${VALID_CODE}&urls=http://192.168.1.10:19222`
  const parsedNetworkName = parsePairingLink(withNetworkInName)
  assert.equal(parsedNetworkName.ok, true)
  if (parsedNetworkName.ok) assert.equal(parsedNetworkName.value.name, 'codync-network:lab')
})

test('detects codync-network: invites and returns a clear actionable error', () => {
  for (const invite of [
    'codync-network:eyJ2IjoxLCJuYW1lIjoibXktbmV0In0',
    '"codync-network:eyJ2IjoxfQ"',
    'Run join with: codync-network:eyJ2IjoxfQ',
    '{"invite":"codync-network:eyJ2IjoxfQ"}',
    '{"url":"codync-network:eyJ2IjoxfQ"}',
  ]) {
    const res = parsePairingLink(invite)
    assert.equal(res.ok, false)
    if (res.ok) continue
    assert.equal(res.reason, 'networkInvite')
    assert.equal(res.message, NETWORK_INVITE_ERROR)
    assert.match(res.message, /codync-host pair --json/)
  }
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
