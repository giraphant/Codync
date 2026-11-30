// Pure resolution of pure remote client-only mode: CLI flag > environment variable > persisted preference > build default.

export type ClientOnlySource = 'cli' | 'env' | 'pref' | 'default'

export interface ClientOnlyInput {
  argv?: readonly string[]
  env?: Readonly<Record<string, string | undefined>>
  persisted?: unknown
  /** Compile-time build default (e.g. `CODYNC_DEFAULT_CLIENT_ONLY=1` for pure client packages). Defaults to `false`. */
  defaultActive?: boolean
}

export interface ClientOnlyResolution {
  active: boolean
  persisted: boolean
  source: ClientOnlySource
}

const TRUE_VALUES = new Set(['1', 'true', 'yes', 'on'])
const FALSE_VALUES = new Set(['0', 'false', 'no', 'off'])

/** Parses a build-time flag like `CODYNC_DEFAULT_CLIENT_ONLY`. Defaults to `false` when unset or unrecognized. */
export function parseBuildDefaultClientOnly(raw: string | undefined): boolean {
  const normalized = raw?.trim().toLowerCase()
  return normalized ? TRUE_VALUES.has(normalized) : false
}

/** Resolves the effective persisted preference, falling back to `defaultActive` when not explicitly saved yet. */
export function persistedClientOnly(raw: unknown, defaultActive = false): boolean {
  return typeof raw === 'boolean' ? raw : defaultActive
}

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
  const defaultActive = input.defaultActive === true
  const persisted = persistedClientOnly(input.persisted, defaultActive)
  const fromCli = cliClientOnly(input.argv)
  if (fromCli !== null) return { active: fromCli, persisted, source: 'cli' }
  const fromEnv = envClientOnly(input.env)
  if (fromEnv !== null) return { active: fromEnv, persisted, source: 'env' }
  if (typeof input.persisted === 'boolean' && input.persisted !== defaultActive) {
    return { active: input.persisted, persisted: input.persisted, source: 'pref' }
  }
  return { active: defaultActive, persisted: defaultActive, source: 'default' }
}

