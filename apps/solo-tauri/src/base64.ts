const CHUNK_SIZE = 0x8000

/** Encodes raw bytes to standard base64 without blowing the JS call stack on large payloads. */
export function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.length === 0) return ''
  const parts: string[] = []
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK_SIZE, bytes.length))
    let chunk = ''
    for (let j = 0; j < slice.length; j++) chunk += String.fromCharCode(slice[j]!)
    parts.push(chunk)
  }
  return btoa(parts.join(''))
}

/** Decodes standard base64 back into a Uint8Array. */
export function base64ToBytes(encoded: string): Uint8Array {
  if (!encoded) return new Uint8Array(0)
  const binary = atob(encoded)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}
