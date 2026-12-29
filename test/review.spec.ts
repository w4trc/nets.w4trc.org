import { env, createExecutionContext, waitOnExecutionContext, runInDurableObject } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker';
import { normalizeLookupCallsign } from '../src/lookup';
import { LIVE_NET_NAME } from '../src/livenet';

const BASE = 'https://nets.w4trc.org';

async function call(path: string, init: RequestInit = {}, envOverride: Record<string, unknown> = {}) {
	const ctx = createExecutionContext();
	const res = await worker.fetch(new Request(BASE + path, { redirect: 'manual', ...init }) as any, { ...env, ...envOverride } as any, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}
const form = (o: Record<string, string>) => ({ method: 'POST', body: new URLSearchParams(o) });
const post = (o: unknown) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(o) });
const signups = async () => (await env.DB.prepare('SELECT * FROM net_signups').all<any>()).results;

beforeEach(async () => {
	vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-12-28T17:00:00Z') });
	await env.DB.batch(['net_checkins', 'nets', 'net_signups'].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
	await env.DB.prepare(`INSERT INTO nets (net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list) VALUES ('2026-12-27', 'W4TRC', 'Club', 1, 'K4XYZ Pat Lee')`).run();
	await runInDurableObject(env.LIVE_NET.get(env.LIVE_NET.idFromName(LIVE_NET_NAME)), async (_o, state) => { await state.storage.deleteAll(); });
});
afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
});

describe('signing up', () => {
	const ann = { net_date: '2027-01-03', role: 'primary', operator_name: 'Ann "AB" Baker', operator_email: 'ann@example.com', operator_callsign: 'kn4abc' };

	it('saves a slot on the schedule', async () => {
		expect((await call('/signup/new', form(ann))).headers.get('location')).toBe('/signup?ok=1');
		expect(await signups()).toMatchObject([{ net_date: '2027-01-03', operator_callsign: 'KN4ABC' }]);
	});

	it.each(['2019-01-06', '2026-12-30', '2026-99-99', '2030-01-06'])('refuses %s, which is not on the schedule', async (net_date) => {
		expect((await call('/signup/new', form({ ...ann, net_date }))).headers.get('location')).toContain('/signup?err=');
		expect(await signups()).toEqual([]);
	});

	it('keeps what was typed when something is wrong', async () => {
		const res = await call('/signup/new', form({ ...ann, operator_callsign: 'NOT A CALL' }));
		expect(res.status).toBe(400);
		const html = await res.text();
		expect(html).toContain('look like a callsign');
		expect(html).toContain('value="Ann &quot;AB&quot; Baker"');
		expect(html).toContain('value="ann@example.com"');
	});

	it('needs the human check', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ success: false }));
		expect((await call('/signup/new', form(ann), { TURNSTILE_SECRET_KEY: 'secret' })).status).toBe(400);
		expect(await signups()).toEqual([]);
	});

	it('tells the second of two people that the slot is taken', async () => {
		const res = await Promise.all(['a@example.com', 'b@example.com'].map((operator_email) => call('/signup/new', form({ ...ann, operator_email }))));
		expect(res.map((r) => r.status)).toEqual([302, 302]);
		expect(res.filter((r) => r.headers.get('location')!.includes('already%20taken'))).toHaveLength(1);
		expect(await signups()).toHaveLength(1);
	});
});

describe('public data', () => {
	it('leaves who checked in out of /api/nets, whatever the limit says', async () => {
		for (const limit of ['', 'abc', '-1', '1.5']) {
			const rows = await (await call(`/api/nets?limit=${limit}`)).json<any[]>();
			expect(rows).toHaveLength(1);
			expect(JSON.stringify(rows)).not.toContain('Pat Lee');
			expect(rows[0].check_ins_count).toBe(1);
		}
	});

	it('limits callsign lookups', async () => {
		const res = await call('/api/callsign?calls=K4XYZ', {}, { LOOKUP_LIMIT: { limit: async () => ({ success: false }) } });
		expect(res.status).toBe(429);
	});

	it.each(['-50', '2.5', 'lots', ''])('refuses %j check-ins on the past net form', async (check_ins_count) => {
		const res = await call('/submit', form({ net_date: '2026-12-20', net_control_callsign: 'W4TRC', net_control_name: 'Club', check_ins_count }));
		expect(res.status).toBe(400);
	});
});

describe('Follow live keys', () => {
	const claim_key = 'ab'.repeat(24);
	const push = (o: Record<string, unknown> = {}) => call('/api/live/push', post({ uid: 'review-uid-0001', claim_key, state: { net_date: '2026-12-27', checkins: [{ callsign: 'K4XYZ' }] }, ...o }));

	it('carries on when the first answer was lost', async () => {
		await push();
		expect(await (await push()).json()).toMatchObject({ ok: true, key: claim_key });
		expect((await push({ claim_key: 'cd'.repeat(24) })).status).toBe(403);
	});

	it('a late update does not reopen a submitted net', async () => {
		await push();
		await call('/live/submit', post({ uid: 'review-uid-0001', net_date: '2026-12-27', net_control_callsign: 'W4TRC', net_control_name: 'Club', checkins: [{ callsign: 'K4XYZ' }] }));
		expect((await push({ key: claim_key })).status).toBe(200);
		expect((await (await call('/api/live/now')).json<any>()).net).toMatchObject({ status: 'ended', net_id: expect.any(Number) });
		expect((await push({ uid: 'review-uid-0002' })).status).toBe(200); // the next net can start
	});
});

it('reads the callsign out of portable forms', () => {
	expect(['K4ABC/MOBILE', 'VE3/K1ABC', 'K4ABC/QRP', 'W4T/P', 'MOBILE'].map(normalizeLookupCallsign)).toEqual(['K4ABC', 'K1ABC', 'K4ABC', 'W4T', null]);
});

describe('every page', () => {
	it.each([['/live', 'Live net log'], ['/watch', 'Follow the net live'], ['/submit', 'W4TRC Net Submission'], ['/signup', 'W4TRC Net Operator Sign Up']])('%s has its own title, a main area and safe headers', async (path, title) => {
		const res = await call(path);
		const html = await res.text();
		expect(html).toContain(`<title>${title} | W4TRC Nets</title>`);
		expect(html).toContain('<main id="main">');
		expect(res.headers.get('x-content-type-options')).toBe('nosniff');
		expect(res.headers.get('content-security-policy')).toContain('frame-ancestors');
	});

	it('answers HEAD without a body, and never sends mail for it', async () => {
		const res = await call('/view', { method: 'HEAD' });
		expect([res.status, await res.text()]).toEqual([200, '']);
		expect((await call('/signup/notify/upcoming?key=tok', { method: 'HEAD' }, { SIGNUP_NOTIFY_TOKEN: 'tok' })).status).toBe(405);
	});
});
