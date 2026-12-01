import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

if (process.platform === 'darwin') {
  const soloRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const desktopRoot = resolve(soloRoot, '../desktop')
  const manifest = resolve(desktopRoot, 'src/renderer/public/symbols/manifest.json')
  if (!existsSync(manifest) || process.env.CODYNC_FORCE_ICONS === '1') {
    execFileSync('swift', [resolve(desktopRoot, 'tools/export-symbols.swift'), desktopRoot], { stdio: 'inherit' })
  }
}
