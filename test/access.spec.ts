import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker';
import { accessEnv, accessToken, mockAccessKeys } from './token';

const BASE = 'https://nets.w4trc.org';
const EMAIL = 'pat@example.com';
const COMMENT = 'Private comment';
let signupId: number;
let netId: number;

async function call(path: string, init: RequestInit = {}, envOverride: Record<string, unknown> = accessEnv) {
	const ctx = createExecutionContext();
	const res = await worker.fetch(new Request(BASE + path, { redirect: 'manual', ...init }) as any, { ...env, ...envOverride } as any, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}
const signedIn = async (o?: Parameters<typeof accessToken>[0]) => ({ 'cf-access-jwt-assertion': await accessToken(o) });
const signups = async () => (await env.DB.prepare('SELECT count(*) AS n FROM net_signups').first<{ n: number }>())!.n;
const deletion = (headers: Record<string, string>) => ({
	method: 'POST', headers: { origin: BASE, ...headers }, body: new URLSearchParams({ id: String(signupId) }),
});

beforeEach(async () => {
	await env.DB.batch(['net_checkins', 'nets', 'net_signups'].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
	signupId = (await env.DB.prepare(
		`INSERT INTO net_signups (net_date, role, operator_name, operator_email, operator_callsign) VALUES ('2099-01-01', 'primary', 'Pat', ?1, 'K4XYZ') RETURNING id`
	).bind(EMAIL).first<{ id: number }>())!.id;
	netId = (await env.DB.prepare(
		`INSERT INTO nets (net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list, comments) VALUES ('2026-12-20', 'W4TRC', 'Club', 1, 'K4XYZ', ?1) RETURNING id`
	).bind(COMMENT).first<{ id: number }>())!.id;
	await mockAccessKeys();
});
afterEach(() => vi.restoreAllMocks());

async function expectClosed(headers: Record<string, string>, envOverride?: Record<string, unknown>) {
	for (const path of ['/signup/admin', `/net/${netId}`]) {
		const res = await call(path, { headers }, envOverride);
		expect(res.status, path).toBe(403);
		const html = await res.text();
		expect(html).not.toContain(EMAIL);
		expect(html).not.toContain(COMMENT);
	}
	expect((await call('/signup/admin/delete', deletion(headers), envOverride)).status).toBe(403);
	expect(await signups()).toBe(1);
}

describe('officer pages', () => {
	it('stay closed without a login, and to the old passcode cookies', async () => {
		await expectClosed({});
		await expectClosed({ cookie: 'net_auth=1; signup_admin=1' });
		await expectClosed({ 'cf-access-authenticated-user-email': 'officer@w4trc.org' });
	});

	it('refuse forged, expired, and wrong-application tokens', async () => {
		await expectClosed({ 'cf-access-jwt-assertion': 'junk' });
		await expectClosed(await signedIn({ forged: true }));
		await expectClosed(await signedIn({ exp: 1 }));
		await expectClosed(await signedIn({ aud: 'coverage-aud' }));
		await expectClosed(await signedIn({ iss: 'https://other.cloudflareaccess.com' }));
		await expectClosed(await signedIn({ claims: {} }));
	});

	it('stay closed until the Access application is configured', async () => {
		await expectClosed(await signedIn(), { ...accessEnv, ACCESS_AUD: '' });
		await expectClosed(await signedIn(), { ...accessEnv, ACCESS_TEAM_DOMAIN: '' });
	});

	it('open for a signed-in officer', async () => {
		const headers = await signedIn();
		const admin = await call('/signup/admin', { headers });
		expect(admin.status).toBe(200);
		expect(admin.headers.get('cache-control')).toBe('no-store');
		const html = await admin.text();
		expect(html).toContain(EMAIL);
		expect(html).toContain('Signed in as officer@w4trc.org');
		expect(await (await call(`/net/${netId}`, { headers })).text()).toContain(COMMENT);
	});

	it('delete a sign-up only from our own page', async () => {
		const headers = await signedIn();
		expect((await call('/signup/admin/delete', deletion({ ...headers, origin: 'https://evil.test' }))).status).toBe(403);
		expect(await signups()).toBe(1);
		expect((await call('/signup/admin/delete', deletion(headers))).headers.get('location')).toContain('ok=');
		expect(await signups()).toBe(0);
	});
});

it('public pages need no login', async () => {
	const nextNet = (await (await call('/api/upcoming')).text()).split('\n')[0]; // sign-ups are for scheduled nets only
	for (const path of ['/signup', `/signup/new?net_date=${nextNet}&role=backup`, '/submit', '/live', '/watch', '/view', '/api/stats', '/api/nets', '/api/upcoming']) {
		expect((await call(path)).status, path).toBe(200);
	}
});
