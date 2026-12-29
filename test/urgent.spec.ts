import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker';
import { addDays, clubToday, isNetDate } from '../src/dates';
import { scrubEvent } from '../src/privacy';
import { accessEnv, accessToken, mockAccessKeys } from './token';

const BASE = 'https://nets.w4trc.org';
const MAIL_ON = { DISTRO: 'netcontrol@example.com' };
const SCRIPT = '<img src=x onerror=alert(1)>';

async function call(path: string, init: RequestInit = {}, envOverride: Record<string, unknown> = {}) {
	const ctx = createExecutionContext();
	const res = await worker.fetch(new Request(BASE + path, { redirect: 'manual', ...init }) as any, { ...env, ...envOverride } as any, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}
const form = (o: Record<string, string>) => ({ method: 'POST', body: new URLSearchParams(o) });
const post = (o: unknown) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(o) });
const count = async (table: string) => (await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first<{ n: number }>())!.n;

const pastNet = { net_date: '2026-12-20', net_control_callsign: 'W4TRC', net_control_name: 'Club', check_ins_count: '3', check_ins_list: 'K4XYZ', comments: '' };
const liveNet = (o: Record<string, unknown> = {}) => ({
	uid: 'urgent-uid-0001', net_date: '2026-12-20', net_control_callsign: 'W4TRC', net_control_name: 'Club',
	checkins: [{ callsign: 'K4XYZ', name: 'Pat Lee', source: 'manual' }], ...o,
});

beforeEach(async () => {
	await env.DB.batch(['net_checkins', 'nets', 'net_signups'].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
});
afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
});

describe('net dates', () => {
	it('takes real days only', () => {
		expect(['2026-12-20', '2028-02-29'].map(isNetDate)).toEqual([true, true]);
		expect([SCRIPT, '2026-99-99', '2026-02-31', '2027-02-29', '', null].map(isNetDate)).toEqual([false, false, false, false, false, false]);
	});

	it('uses the day in Kingsport, in winter and summer', () => {
		expect(clubToday(new Date('2026-12-28T01:30:00Z'))).toBe('2026-12-27'); // Sunday 8:30 PM EST
		expect(clubToday(new Date('2027-07-05T00:30:00Z'))).toBe('2027-07-04'); // Sunday 8:30 PM EDT
		expect(addDays('2027-01-03', -90)).toBe('2026-10-05');
	});

	it('refuses a net date that is not a date, on both forms', async () => {
		expect((await call('/submit', form({ ...pastNet, net_date: SCRIPT }))).status).toBe(400);
		expect((await call('/live/submit', post(liveNet({ net_date: '2026-99-99' })))).status).toBe(400);
		expect(await count('nets')).toBe(0);
	});

	it('escapes a bad date that is already in the database', async () => {
		await env.DB.prepare(`INSERT INTO nets (id, net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list) VALUES (7, ?1, 'W4TRC', 'Club', 1, '')`)
			.bind(SCRIPT).run();
		await mockAccessKeys();
		const detail = await call('/net/7', { headers: { 'cf-access-jwt-assertion': await accessToken() } }, accessEnv);
		expect(detail.status).toBe(200);
		for (const html of [await (await call('/view')).text(), await detail.text()]) {
			expect(html).not.toContain(SCRIPT);
			expect(html).toContain('&lt;img src=x');
		}
	});

	it('still shows tonight during the Sunday net', async () => {
		await env.DB.prepare(`INSERT INTO nets (net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list) VALUES ('2026-12-20', 'W4TRC', 'Club', 1, '')`).run();
		vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-12-28T01:30:00Z') });
		expect(await (await call('/submit')).text()).toContain('value="2026-12-27"');
		expect(await (await call('/api/upcoming')).text()).toMatch(/^2026-12-27\n/);
		expect(await (await call('/signup')).text()).toContain('Sun, Dec 27, 2026');
	});
});

describe('submitting again', () => {
	it('stores what net control added since the first try, on the same net', async () => {
		const first = await (await call('/live/submit', post(liveNet()))).json<any>();
		const more = liveNet({ comments: 'Late ones', checkins: [{ callsign: 'K4XYZ', name: 'Pat Lee', source: 'manual' }, { callsign: 'KD4NEW' }, { callsign: 'KD4TWO' }] });
		const second = await (await call('/live/submit', post(more))).json<any>();
		expect(second).toMatchObject({ ok: true, id: first.id, duplicate: true, check_ins_count: 3 });
		expect([await count('nets'), await count('net_checkins')]).toEqual([1, 3]);
		expect(await env.DB.prepare('SELECT check_ins_count, comments FROM nets').first()).toEqual({ check_ins_count: 3, comments: 'Late ones' });
	});

	it('emails once for a double tap, and again when the log changed', async () => {
		const sent: string[] = [];
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url: any, init?: any) => { sent.push(JSON.parse(init.body).subject); return Response.json({}); });
		await call('/live/submit', post(liveNet()), MAIL_ON);
		await call('/live/submit', post(liveNet()), MAIL_ON);
		expect(sent).toHaveLength(1);
		await call('/live/submit', post(liveNet({ comments: 'One more thing' })), MAIL_ON);
		expect(sent).toHaveLength(2);
		expect(sent[1]).toContain('(updated)');
	});

	it('answers both of two saves sent at the same moment', async () => {
		const res = await Promise.all([1, 2].map(() => call('/live/submit', post(liveNet()))));
		expect(res.map((r) => r.status)).toEqual([200, 200]);
		expect([await count('nets'), await count('net_checkins')]).toEqual([1, 1]);
	});
});

describe('when email fails', () => {
	it.each([
		['is unreachable', () => Promise.reject(new Error('down'))],
		['refuses the message', () => Promise.resolve(new Response('no', { status: 401 }))],
	])('still reports the net as saved when the mail service %s', async (_name, answer) => {
		vi.spyOn(globalThis, 'fetch').mockImplementation(answer as any);
		const past = await call('/submit', form(pastNet), MAIL_ON);
		expect(past.status).toBe(200);
		const html = await past.text();
		expect(html).toContain('Saved!');
		expect(html).toContain('report email didn\'t go out');
		expect(await (await call('/live/submit', post(liveNet()), MAIL_ON)).json()).toMatchObject({ ok: true, mailed: false });
		expect(await count('nets')).toBe(2);
	});
});

it('shows a plain error page when a handler breaks', async () => {
	const broken = { DB: { prepare() { throw new Error('D1 is down'); } } };
	const page = await call('/view', {}, broken);
	expect(page.status).toBe(500);
	expect(await page.text()).toContain('Something went wrong');
	expect(await (await call('/api/stats', {}, broken)).json()).toMatchObject({ ok: false });
});

it('takes sign-in details, addresses and keys out of error reports', () => {
	const clean = JSON.stringify(scrubEvent({
		request: { url: `${BASE}/signup/notify/upcoming?key=SECRET`, query_string: 'key=SECRET', cookies: { CF_Authorization: 'SECRET' }, headers: { 'cf-access-jwt-assertion': 'SECRET', 'cf-connecting-ip': 'SECRET', 'user-agent': 'Firefox' } },
		user: { ip_address: 'SECRET' },
		contexts: { trace: { data: { 'http.request.header.cookie': 'SECRET', 'http.request.header.user_agent': 'Firefox', 'url.query': '?key=SECRET', 'url.full': `${BASE}/x?key=SECRET` } } },
		breadcrumbs: [{ data: { url: 'https://xmldata.qrz.com/xml/current/?username=SECRET;password=SECRET' } }],
	}));
	expect(clean).not.toContain('SECRET');
	expect(clean).toContain('/signup/notify/upcoming');
	expect(clean.match(/Firefox/g)).toHaveLength(2);
});
