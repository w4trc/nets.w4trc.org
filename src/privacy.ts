// src/privacy.ts
//
// Error reports go to Sentry, a third party. Take out what identifies a visitor or lets someone in:
// the Cloudflare Access token, cookies, IP addresses, and everything after "?" in an address
// (the sign-up email key, and the QRZ login on lookups).

const KEEP_HEADERS = new Set(["accept", "content-length", "content-type", "host", "user-agent", "cf-ray"]);
const HEADER_ATTRIBUTE = /^http\.(request|response)\.header\./;
const DROP_KEYS = new Set(["cookies", "query_string", "url.query", "http.query", "ip_address", "client.address", "user.ip_address", "http.client_ip"]);

function keepHeader(name: string) {
  return KEEP_HEADERS.has(name.toLowerCase().replace(/_/g, "-"));
}

function scrub(value: unknown, depth: number): unknown {
  if (typeof value === "string") return value.replace(/(https?:\/\/[^\s"'?]*)\?[^\s"']*/g, "$1");
  if (!value || typeof value !== "object" || depth > 12) return value;
  if (Array.isArray(value)) return value.map((v) => scrub(v, depth + 1));
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return value; // class instances are the SDK's own
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value)) {
    if (DROP_KEYS.has(key)) continue;
    if (HEADER_ATTRIBUTE.test(key) && !keepHeader(key.replace(HEADER_ATTRIBUTE, ""))) continue;
    if (key === "headers" && v && typeof v === "object" && !Array.isArray(v)) {
      out[key] = Object.fromEntries(Object.entries(v).filter(([name]) => keepHeader(name)));
      continue;
    }
    out[key] = scrub(v, depth + 1);
  }
  return out;
}

/** Clean one Sentry event or transaction before it is sent. */
export function scrubEvent<T extends object>(event: T): T {
  // sdkProcessingMetadata holds live objects and is never sent
  const { sdkProcessingMetadata, ...rest } = event as T & { sdkProcessingMetadata?: unknown };
  return { ...(scrub(rest, 0) as object), ...(sdkProcessingMetadata ? { sdkProcessingMetadata } : {}) } as T;
}
