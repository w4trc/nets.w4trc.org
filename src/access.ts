// src/access.ts
//
// Officer sign-in for /signup/admin and /net/:id. Cloudflare Access sits in front of those paths, handles
// the club Google login, and adds a signed token to each request it lets through. The token is checked here
// as well, so the pages stay closed if the Access application is changed, removed or bypassed (for example
// through a workers.dev address). With ACCESS_TEAM_DOMAIN or ACCESS_AUD empty, nobody gets in.

import { createRemoteJWKSet, jwtVerify } from "jose";

export interface AccessEnv {
  ACCESS_TEAM_DOMAIN?: string; // var: "w4trc.cloudflareaccess.com"
  ACCESS_AUD?: string;         // var: Application Audience (AUD) tag of the nets Access application
}

// Holds public signing keys only, so it is safe to keep between requests
const jwksByTeam = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function jwksFor(team: string) {
  let jwks = jwksByTeam.get(team);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(`https://${team}/cdn-cgi/access/certs`));
    jwksByTeam.set(team, jwks);
  }
  return jwks;
}

/** The signed-in person's email, or null when the request has no valid Access token. */
export async function accessEmail(request: Request, env: AccessEnv): Promise<string | null> {
  const team = env.ACCESS_TEAM_DOMAIN?.trim();
  const audience = env.ACCESS_AUD?.trim();
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!team || !audience || !token) return null;
  try {
    const { payload } = await jwtVerify(token, jwksFor(team), { issuer: `https://${team}`, audience });
    return typeof payload.email === "string" && payload.email ? payload.email : null;
  } catch (err) {
    console.warn("Access token rejected:", err instanceof Error ? err.message : String(err));
    return null;
  }
}

/** True when a form post came from this site. The Access cookie alone doesn't stop another site posting here. */
export function isSameOrigin(request: Request): boolean {
  return request.headers.get("origin") === new URL(request.url).origin;
}
