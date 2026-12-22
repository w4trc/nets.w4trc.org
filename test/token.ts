import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { vi } from 'vitest';

export const TEAM = 'team.test';
export const AUD = 'nets-aud';
export const accessEnv = { ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD };

const club = await generateKeyPair('RS256', { extractable: true });
const stranger = await generateKeyPair('RS256', { extractable: true });

/** Answers the Access signing-key request with the test key. */
export async function mockAccessKeys() {
	const jwk = { ...(await exportJWK(club.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
	vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
		const url = input instanceof Request ? input.url : String(input);
		if (url === `https://${TEAM}/cdn-cgi/access/certs`) return Response.json({ keys: [jwk] });
		throw new Error(`Unexpected fetch: ${url}`);
	});
}

export async function accessToken(o: { aud?: string; iss?: string; exp?: string | number; forged?: boolean; claims?: Record<string, unknown> } = {}) {
	return new SignJWT(o.claims ?? { email: 'officer@w4trc.org' })
		.setProtectedHeader({ alg: 'RS256', kid: 'k1' })
		.setIssuer(o.iss ?? `https://${TEAM}`)
		.setAudience(o.aud ?? AUD)
		.setIssuedAt()
		.setExpirationTime(o.exp ?? '1h')
		.sign(o.forged ? stranger.privateKey : club.privateKey);
}
