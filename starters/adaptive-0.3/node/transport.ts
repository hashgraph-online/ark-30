// The local starter has no network fallback. A transport failure after a write
// requires a lookup against the original authority before any new work.
export class DecisionError extends Error {
  readonly code: string
  constructor(code: string) {
    super(code)
    this.code = code
  }
}

function matches(value: unknown, type: string | string[]): boolean {
  if (Array.isArray(type)) return type.some(t => matches(value, t))
  switch (type) {
    case "null": return value === null
    case "array": return Array.isArray(value) && value.every(v => typeof v === "string")
    case "integer": return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    case "string": return typeof value === "string"
    case "boolean": return typeof value === "boolean"
    default: return false
  }
}

export async function call<T>(origin: string, token: string, path: string, input: object,
  codes: string[], fields: Record<string, string | string[]>): Promise<T> {
  if (!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(origin) ||
      !/^\/app\/v1\/[a-z]+$/.test(path) || !/^[0-9a-f]{64}$/.test(token)) {
    throw new DecisionError("InvalidBinding")
  }
  const response = await fetch(origin + path, {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(15000),
    headers: { authorization: "Bearer " + token, "content-type": "application/json" },
    body: JSON.stringify(input),
  }).catch(() => { throw new DecisionError("CommitUncertain") })
  // Axum returns a single bounded JSON response with a content length.
  const length = Number(response.headers.get("content-length"))
  if (!Number.isSafeInteger(length) || length <= 0 || length > 262144)
    throw new DecisionError("CommitUncertain")
  const text = await response.text().catch(() => { throw new DecisionError("CommitUncertain") })
  let data: Record<string, unknown>
  try { data = JSON.parse(text) } catch { throw new DecisionError("CommitUncertain") }
  if (data === null || typeof data !== "object" || typeof data.code !== "string")
    throw new DecisionError("CommitUncertain")
  if (!response.ok) {
    throw new DecisionError(/^[A-Za-z]{1,40}$/.test(data.code) ? data.code : "Unknown")
  }
  if (!codes.includes(data.code) || Object.keys(data).length !== Object.keys(fields).length + 1 ||
      !Object.entries(fields).every(([key, type]) => matches(data[key], type))) {
    throw new DecisionError("CommitUncertain")
  }
  return data as T
}
