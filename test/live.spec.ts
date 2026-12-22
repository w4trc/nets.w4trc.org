import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker';
import { lookupCallsigns, normalizeLookupCallsign, tidyName } from '../src/lookup';
import { accessEnv, accessToken, mockAccessKeys } from './token';
import { parseLiveSubmission, checkinsListText } from '../src/live';

const BASE = 'https://nets.w4trc.org';

async function call(path: string, init: RequestInit = {}, envOverride: Record<string, unknown> = {}) {
	const ctx = createExecutionContext();
	const res = await worker.fetch(new Request(BASE + path, init) as any, { ...env, ...envOverride } as any, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}

function submission(overrides: Record<string, unknown> = {}) {
	return {
		uid: 'test-uid-0001',
		net_date: '2026-12-20',
		start_time: '2026-12-21T01:00:00.000Z',
		end_time: '2026-12-21T01:45:00.000Z',
		net_control_callsign: 'w4trc',
		net_control_name: 'Club Station',
		backup_control_callsign: 'KN4ABC',
		backup_control_name: 'Ann Baker',
		comments: 'Quiet night',
		checkins: [
			{ callsign: 'K4XYZ', name: 'Pat Lee', source: 'member', is_member: true, echolink: false, in_at: '2026-12-21T01:02:00.000Z', out_at: null, notes: '' },
			{ callsign: 'KQ4EL', name: 'Eli Link', source: 'hamdb', is_member: false, echolink: true, in_at: '2026-12-21T01:05:00.000Z', out_at: '2026-12-21T01:20:00.000Z', checkin_type: 'comment', notes: 'has traffic' },
			{ callsign: 'KQ4EL', name: 'dupe', source: 'hamdb', echolink: false, in_at: '2026-12-21T01:06:00.000Z' },
			{ callsign: 'KD4NO', name: '', source: 'not_found', echolink: false, checkin_type: 'announcement', in_at: '2026-12-21T01:07:00.000Z', notes: '' },
			{ callsign: 'KB4BAD', name: '', source: 'manual', echolink: false, checkin_type: 'nonsense', in_at: '2026-12-21T01:08:00.000Z' },
		],
		...overrides,
	};
}

function post(path: string, body: unknown) {
	return { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
}

beforeEach(async () => {
	await env.DB.batch([
		env.DB.prepare('DELETE FROM net_checkins'),
		env.DB.prepare('DELETE FROM nets'),
		env.DB.prepare('DELETE FROM net_signups'),
		env.DB.prepare('DELETE FROM callsign_cache'),
	]);
});
afterEach(() => vi.restoreAllMocks());

describe('callsign helpers', () => {
	it('normalizes callsigns and drops portable indicators', () => {
		expect(normalizeLookupCallsign(' kn4abc ')).toBe('KN4ABC');
		expect(normalizeLookupCallsign('KN4ABC/P')).toBe('KN4ABC');
		expect(normalizeLookupCallsign('VE3/K1ABC')).toBe('K1ABC');
		expect(normalizeLookupCallsign('HELLO')).toBeNull();
		expect(normalizeLookupCallsign('12345')).toBeNull();
	});

	it('title-cases all-caps names only', () => {
		expect(tidyName('JOHN Q DOE')).toBe('John Q Doe');
		expect(tidyName("mary o'neil-smith")).toBe("Mary O'Neil-Smith");
		expect(tidyName('McDonald')).toBe('McDonald');
		expect(tidyName('  ')).toBeNull();
	});
});

describe('lookupCallsigns', () => {
	const lookupEnv = () => ({ DB: env.DB, MEMBERSHIP_LOOKUP_URL: 'https://members.test/api/nets/resolve', NETS_LOOKUP_TOKEN: 'tok' });

	it('asks the membership system first, then callook for what it could not find, and caches hits', async () => {
		const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: any, init?: any) => {
			const url = String(input instanceof Request ? input.url : input);
			if (url.startsWith('https://members.test')) {
				expect(init?.headers?.authorization).toBe('Bearer tok');
				return Response.json({ results: [
					{ callsign: 'KN4ABC', source: 'member', is_member: true, name: 'Ann Baker' },
					{ callsign: 'K9ZZZ', source: 'not_found', is_member: false, name: null },
				] });
			}
			if (url.startsWith('https://callook.info/K9ZZZ')) return Response.json({ status: 'VALID', name: 'ZED Z ZULU' });
			return new Response('nope', { status: 404 });
		});

		const first = await lookupCallsigns(lookupEnv(), ['kn4abc', 'K9ZZZ', 'not-a-call']);
		expect(first).toEqual([
			{ callsign: 'KN4ABC', name: 'Ann Baker', source: 'member', is_member: true },
			{ callsign: 'K9ZZZ', name: 'Zed Z Zulu', source: 'callook', is_member: false },
		]);
		// HamDB is skipped: the membership system already asked it
		expect(fetchSpy.mock.calls.some(([u]) => String(u).includes('hamdb'))).toBe(false);

		fetchSpy.mockClear();
		const second = await lookupCallsigns(lookupEnv(), ['KN4ABC', 'K9ZZZ']);
		expect(second.map((r) => r.source)).toEqual(['member', 'callook']);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it('uses HamDB directly when the membership system is not set up or down', async () => {
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: any) => {
			const url = String(input instanceof Request ? input.url : input);
			if (url.startsWith('https://members.test')) return new Response('down', { status: 502 });
			if (url.startsWith('https://api.hamdb.org/v1/KQ4EL')) {
				return Response.json({ hamdb: { callsign: { call: 'KQ4EL', fname: 'ELI', mi: '', name: 'LINK' } } });
			}
			return new Response('nope', { status: 404 });
		});
		const [r] = await lookupCallsigns(lookupEnv(), ['KQ4EL']);
		expect(r).toEqual({ callsign: 'KQ4EL', name: 'Eli Link', source: 'hamdb', is_member: false });
	});

	it('reports not_found when every source misses, and does not cache it', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('nope', { status: 404 }));
		const [r] = await lookupCallsigns({ DB: env.DB }, ['KD4NO']);
		expect(r.source).toBe('not_found');
		const row = await env.DB.prepare('SELECT * FROM callsign_cache WHERE callsign = ?').bind('KD4NO').first();
		expect(row).toBeNull();
	});

	it('caps one request at 10 callsigns', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('nope', { status: 404 }));
		const calls = Array.from({ length: 15 }, (_, i) => `K${i}AB`);
		expect(await lookupCallsigns({ DB: env.DB }, calls)).toHaveLength(10);
	});
});

describe('parseLiveSubmission', () => {
	it('normalizes, drops duplicate callsigns, and keeps not-checked-in rows', () => {
		const r = parseLiveSubmission(submission());
		if ('error' in r) throw new Error(r.error);
		expect(r.value.net_control_callsign).toBe('W4TRC');
		expect(r.value.checkins.map((c) => [c.callsign, c.checkin_type])).toEqual([
			['K4XYZ', 'in_out'], ['KQ4EL', 'comment'], ['KD4NO', 'announcement'], ['KB4BAD', 'in_out'],
		]);
		expect(checkinsListText(r.value.checkins)).toBe('K4XYZ Pat Lee\nKQ4EL Eli Link (EchoLink, comment)\nKD4NO (announcement)\nKB4BAD');
	});

	it.each([
		[{ net_control_callsign: '' }, 'Net control callsign is required'],
		[{ net_control_name: ' ' }, 'Net control name is required'],
		[{ net_date: 'yesterday' }, 'Net date is required'],
		[{ uid: '' }, 'Missing submission id; reload the page'],
		[{ backup_control_callsign: 'nope' }, 'Backup net control callsign is not valid'],
		[{ end_time: '2026-12-21T00:00:00.000Z' }, 'Net end time is before the start time'],
	])('rejects %o', (override, error) => {
		expect(parseLiveSubmission(submission(override))).toEqual({ error });
	});
});

describe('POST /live/submit', () => {
	it('saves the net and every check-in', async () => {
		const res = await call('/live/submit', post('/live/submit', submission()));
		expect(res.status).toBe(200);
		const body = await res.json<any>();
		expect(body).toMatchObject({ ok: true, duplicate: false, check_ins_count: 4 });

		const net = await env.DB.prepare('SELECT * FROM nets WHERE id = ?').bind(body.id).first<any>();
		expect(net).toMatchObject({
			net_date: '2026-12-20', net_control_callsign: 'W4TRC', net_control_name: 'Club Station',
			backup_control_callsign: 'KN4ABC', backup_control_name: 'Ann Baker', check_ins_count: 4,
			start_time: '2026-12-21T01:00:00.000Z', end_time: '2026-12-21T01:45:00.000Z', comments: 'Quiet night',
		});

		const { results } = await env.DB.prepare('SELECT * FROM net_checkins WHERE net_id = ? ORDER BY position').bind(body.id).all<any>();
		expect(results.map((r) => [r.position, r.callsign, r.via_echolink, r.is_member, r.lookup_source, r.checkin_type])).toEqual([
			[1, 'K4XYZ', 0, 1, 'member', 'in_out'],
			[2, 'KQ4EL', 1, 0, 'hamdb', 'comment'],
			[3, 'KD4NO', 0, 0, 'not_found', 'announcement'],
			[4, 'KB4BAD', 0, 0, 'manual', 'in_out'],
		]);
	});

	it('saves once when Submit is pressed twice', async () => {
		const a = await (await call('/live/submit', post('/live/submit', submission()))).json<any>();
		const b = await (await call('/live/submit', post('/live/submit', submission()))).json<any>();
		expect(b).toMatchObject({ ok: true, duplicate: true, id: a.id });
		const count = await env.DB.prepare('SELECT COUNT(*) AS n FROM nets').first<any>();
		expect(count.n).toBe(1);
	});

	it('refuses a log with no net control', async () => {
		const res = await call('/live/submit', post('/live/submit', submission({ net_control_callsign: '' })));
		expect(res.status).toBe(400);
		expect((await res.json<any>()).error).toBe('Net control callsign is required');
	});

	it('refuses a failed human check when Turnstile is on', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ success: false, 'error-codes': ['invalid-input-response'] }));
		const res = await call('/live/submit', post('/live/submit', { ...submission(), turnstile: 'bad' }), { TURNSTILE_SECRET_KEY: 'secret' });
		expect(res.status).toBe(403);
		expect(await env.DB.prepare('SELECT COUNT(*) AS n FROM nets').first<any>()).toMatchObject({ n: 0 });
	});
});

describe('pages', () => {
	it('serves the live logger', async () => {
		const res = await call('/live');
		expect(res.status).toBe(200);
		const html = await res.text();
		expect(html).toContain('Live net log');
		expect(html).toContain('id="onair"');
		expect(html).toContain('src="/logo.png"');
		expect(html).toContain('id="new_call"');
		expect(html).toContain('EchoLink');
	});

	it('serves the club logo', async () => {
		const res = await call('/logo.png');
		expect(res.status).toBe(200);
		expect(res.headers.get('content-type')).toBe('image/png');
		const bytes = new Uint8Array(await res.arrayBuffer());
		expect([...bytes.slice(1, 4)].map((b) => String.fromCharCode(b)).join('')).toBe('PNG');
	});

	it('links to the live logger from /submit', async () => {
		expect(await (await call('/submit')).text()).toContain('href="/live"');
	});

	it('shows check-ins on the net detail page', async () => {
		const { id } = await (await call('/live/submit', post('/live/submit', submission()))).json<any>();
		vi.restoreAllMocks();
		await mockAccessKeys();
		const html = await (await call(`/net/${id}`, { headers: { 'cf-access-jwt-assertion': await accessToken() } }, accessEnv)).text();
		expect(html).toContain('KQ4EL');
		expect(html).toContain('Eli Link');
		expect(html).toContain('<th>Said</th>');
		expect(html).toContain('Comment</td>');
		expect(html).toContain('Announcement</td>');
		expect(html).toContain('In &amp; out</td>');
		expect(html).not.toMatch(/\d:\d\d [AP]M<\/td>/); // no per-person times
		expect(html).toContain('KN4ABC — Ann Baker');
	});

	it('fills net control from the signup schedule', async () => {
		await env.DB.prepare(
			`INSERT INTO net_signups (net_date, role, operator_name, operator_email, operator_callsign) VALUES ('2026-12-24', 'backup', 'Ann Baker', 'a@example.com', 'KN4ABC')`
		).run();
		const body = await (await call('/api/live/defaults?date=2026-12-24')).json<any>();
		expect(body).toEqual({ net_date: '2026-12-24', primary: null, backup: { callsign: 'KN4ABC', name: 'Ann Baker' } });
	});

	it('answers callsign lookups as JSON', async () => {
		vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('nope', { status: 404 }));
		const body = await (await call('/api/callsign?calls=KD4NO')).json<any>();
		expect(body.results).toEqual([{ callsign: 'KD4NO', name: null, source: 'not_found', is_member: false }]);
	});
});
