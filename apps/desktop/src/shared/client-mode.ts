// Pure resolution of pure remote client-only mode: CLI flag > environment variable > persisted preference.

export type ClientOnlySource = 'cli' | 'env' | 'pref' | 'default'

export interface ClientOnlyInput {
  argv?: readonly string[]
  env?: Readonly<Record<string, string | undefined>>
  persisted?: unknown
}

export interface ClientOnlyResolution {
  active: boolean
  persisted: boolean
  source: ClientOnlySource
}

const TRUE_VALUES = new Set(['1', 'true', 'yes', 'on'])
const FALSE_VALUES = new Set(['0', 'false', 'no', 'off'])

function cliClientOnly(argv: readonly string[] | undefined): boolean | null {
  if (!argv) return null
  let flag: boolean | null = null
  for (const arg of argv) {
    if (arg === '--client-only' || arg === '--client-only=true' || arg === '--client-only=1') flag = true
    else if (arg === '--no-client-only' || arg === '--client-only=false' || arg === '--client-only=0') flag = false
  }
  return flag
}

function envClientOnly(env: Readonly<Record<string, string | undefined>> | undefined): boolean | null {
  const raw = env?.CODYNC_CLIENT_ONLY?.trim().toLowerCase()
  if (!raw) return null
  if (TRUE_VALUES.has(raw)) return true
  if (FALSE_VALUES.has(raw)) return false
  return null
}

/** Resolves whether Desktop runs as a pure remote client (no local host, no telemetry, no auto-updater, no cloud). */
export function resolveClientOnly(input: ClientOnlyInput): ClientOnlyResolution {
  const persisted = input.persisted === true
  const fromCli = cliClientOnly(input.argv)
  if (fromCli !== null) return { active: fromCli, persisted, source: 'cli' }
  const fromEnv = envClientOnly(input.env)
  if (fromEnv !== null) return { active: fromEnv, persisted, source: 'env' }
  if (persisted) return { active: true, persisted, source: 'pref' }
  return { active: false, persisted: false, source: 'default' }
}
