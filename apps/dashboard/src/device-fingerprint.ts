// Device fingerprint for the one-free-scan anonymous trial. The server
// only ever stores an HMAC hash of this value; it is not an account ID and
// carries no personal data beyond a random per-browser token plus coarse
// browser characteristics.
const STORAGE_KEY = 'mergevet.device-token'

function deviceToken(): string {
  try {
    const existing = window.localStorage.getItem(STORAGE_KEY)
    if (existing) return existing
    const fresh =
      typeof crypto !== 'undefined' && 'randomUUID' in crypto
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random()}`
    window.localStorage.setItem(STORAGE_KEY, fresh)
    return fresh
  } catch {
    return 'no-storage'
  }
}

// Synchronous 256-bit-ish mixing (cyrb53 lanes) so callers never wait on
// WebCrypto; collision resistance is not a security boundary here because
// the server also keys the trial by hashed IP.
function mixHex(input: string): string {
  let out = ''
  for (let lane = 0; lane < 4; lane += 1) {
    let h1 = 0xdeadbeef ^ lane
    let h2 = 0x41c6ce57 ^ lane
    for (let i = 0; i < input.length; i += 1) {
      const ch = input.charCodeAt(i)
      h1 = Math.imul(h1 ^ ch, 2654435761)
      h2 = Math.imul(h2 ^ ch, 1597334677)
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909)
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909)
    out += (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0')
  }
  return out
}

export function deviceFingerprint(): string {
  const parts = [
    deviceToken(),
    navigator.userAgent,
    navigator.language,
    `${window.screen?.width ?? 0}x${window.screen?.height ?? 0}`,
    Intl.DateTimeFormat().resolvedOptions().timeZone ?? '',
  ].join('|')
  return mixHex(parts)
}

export function deviceFingerprintHeader(): Record<string, string> {
  try {
    return { 'X-Device-Fingerprint': deviceFingerprint() }
  } catch {
    return {}
  }
}
