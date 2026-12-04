import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const solo = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const repo = resolve(solo, '../..')
const mode = process.argv[2]
if (!['dev', 'build', 'typecheck'].includes(mode)) {
  throw new Error('Expected renderer mode dev, build or typecheck')
}
const staging = join(solo, '.renderer', mode)
const desktop = join(staging, 'apps/desktop')
const upstream = join(repo, 'apps/desktop')
const catalogs = 'apps/ios/Kit/Sources/CodyncKit/Resources/Languages'

// Keep the repo's Electron renderer and IPC contract pristine. Apply the Solo entry points
// only to generated renderer sources, and fail the build if a later upstream edit overlaps.
rmSync(staging, { recursive: true, force: true })
const trackedFiles = execFileSync('git', [
  'ls-files', '-z', '--',
  'apps/desktop/src/renderer', 'apps/desktop/src/shared', 'apps/desktop/resources/icon.png',
  `:(glob)${catalogs}/*.json`,
  'apps/ios/Kit/Sources/CodyncUI/Resources/Announcements/announcements.json',
], { cwd: repo, encoding: 'utf8' }).split('\0').filter(Boolean)
for (const path of trackedFiles) {
  const destination = join(staging, path)
  mkdirSync(dirname(destination), { recursive: true })
  copyFileSync(join(repo, path), destination)
}

// Only the staged catalogs get Solo's direct-pairing phrases. Upstream phrases take precedence.
const locales = JSON.parse(readFileSync(join(solo, 'src/renderer-locales.json'), 'utf8'))
for (const [locale, phrases] of Object.entries(locales)) {
  const path = join(staging, catalogs, `${locale}.json`)
  const upstreamPhrases = JSON.parse(readFileSync(path, 'utf8'))
  writeFileSync(path, JSON.stringify({ ...phrases, ...upstreamPhrases }))
}

execFileSync('git', [
  'apply', '--whitespace=nowarn', `--directory=${relative(repo, staging)}`,
  join(solo, 'src/renderer.patch'),
], { cwd: repo, stdio: 'inherit' })

if (process.platform === 'darwin' && mode !== 'typecheck') {
  execFileSync('swift', [join(upstream, 'tools/export-symbols.swift'), desktop], { stdio: 'inherit' })
}
