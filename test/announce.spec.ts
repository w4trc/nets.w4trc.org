import { env, createExecutionContext, createScheduledController, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker';
import { dueAnnouncements, localNow } from '../src/announce';
import { accessEnv, accessToken, mockAccessKeys } from './token';

// Sunday, January 24, 2027. Kingsport is UTC-5 in January.
const NET = '2027-01-24';
const THU_NOON = '2027-01-21T17:00:00Z';
const SAT_10AM = '2027-01-23T15:00:00Z';
const SAT_1PM = '2027-01-23T18:00:00Z';
const SUN_3PM = '2027-01-24T20:00:00Z';
const SUN_7PM = '2027-01-25T00:00:00Z';
const SUN_8PM = '2027-01-25T01:00:00Z';

const trypost = {
	TRYPOST_URL: 'https://post.test/',
	TRYPOST_API_KEY: 'key',
	TRYPOST_FACEBOOK_ACCOUNT_ID: 'fb',
	TRYPOST_DISCORD_ACCOUNT_ID: 'dc',
	TRYPOST_DISCORD_CHANNEL_ID: '123',
	SENTRY_DSN: undefined,
};
let posts: any[];
let answer: () => Response | Promise<Response>;

async function cron(at: string, override: Record<string, unknown> = {}) {
	const ctx = createExecutionContext();
	await worker.scheduled!(createScheduledController({ scheduledTime: new Date(at), cron: '0 * * * *' }) as any, { ...env, ...trypost, ...override } as any, ctx);
	await waitOnExecutionContext(ctx);
}
const signUp = (role: string, callsign: string, name: string, date = NET) =>
	env.DB.prepare('INSERT INTO net_signups (net_date, role, operator_name, operator_email, operator_callsign) VALUES (?1, ?2, ?3, ?4, ?5)')
		.bind(date, role, name, 'private@example.com', callsign).run();
const rows = async () => (await env.DB.prepare('SELECT kind, target, status, trypost_id FROM net_announcements ORDER BY id').all<any>()).results;
const where = () => posts.map((p) => p.body.content_type);

beforeEach(async () => {
	await env.DB.batch(['net_announcements', 'net_signups', 'net_checkins', 'nets'].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
	// Past Sunday net, so the app knows nets are on Sundays
	await env.DB.prepare(`INSERT INTO nets (net_date, net_control_callsign, net_control_name, check_ins_count, check_ins_list) VALUES ('2027-01-17', 'W4TRC', 'Club', 0, '')`).run();
	posts = [];
	answer = () => Response.json({ id: 'tp-1' }, { status: 201 });
	vi.spyOn(console, 'error').mockImplementation(() => {});
	vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
		posts.push({ url: String(input), auth: new Headers(init?.headers).get('authorization'), body: JSON.parse(String(init?.body)) });
		return answer();
	});
});
afterEach(() => vi.restoreAllMocks());

describe('net control open', () => {
	it('asks on Discord only, once, three days before', async () => {
		await cron('2027-01-21T16:00:00Z'); // 11am: too early
		expect(posts).toHaveLength(0);
		await cron(THU_NOON);
		await cron('2027-01-21T18:00:00Z');
		expect(posts).toHaveLength(1);
		expect(posts[0].url).toBe('https://post.test/api/posts');
		expect(posts[0].auth).toBe('Bearer key');
		expect(posts[0].body).toMatchObject({ social_account_id: 'dc', content_type: 'discord_message', status: 'publishing', meta: { channel_id: '123' } });
		expect(posts[0].body.content).toContain('Net control needed for Sunday, January 24');
		expect(posts[0].body.content).toContain('net_date=2027-01-24&role=primary');
		expect(await rows()).toEqual([{ kind: 'call', target: 'discord', status: 'sent', trypost_id: 'tp-1' }]);
	});

	it('sends a last call, then announces if someone signs up the same day', async () => {
		await cron(SAT_10AM);
		expect(where()).toEqual(['discord_message']);
		expect(posts[0].body.content).toContain('Last call');
		await signUp('primary', 'KN4ABC', 'Ann Baker');
		await cron(SAT_1PM);
		expect(where()).toEqual(['discord_message', 'facebook_post', 'discord_message']);
		await cron(SUN_3PM);
		expect(posts).toHaveLength(3);
	});

	it('announces the net without a name on the day, and asks Discord again', async () => {
		await cron(SUN_3PM);
		expect(where()).toEqual(['facebook_post', 'discord_message']);
		expect(posts[0].body.content).toContain('Tonight');
		expect(posts[0].body.content).not.toContain('Net control');
		expect(posts[1].body.content).toContain("tonight's net");
	});
});

describe('net control filled', () => {
	it('says nothing three days before, then announces the day before', async () => {
		await signUp('primary', 'KN4ABC', 'Ann Baker');
		await signUp('backup', 'K4XYZ', 'Pat Lee');
		await cron(THU_NOON);
		expect(posts).toHaveLength(0);
		await cron(SAT_10AM);
		expect(where()).toEqual(['facebook_post', 'discord_message']);
		const [facebook, discord] = posts.map((p) => p.body.content);
		expect(facebook).toContain('Net control: KN4ABC, with K4XYZ as backup');
		expect(facebook).not.toMatch(/Ann|Pat/);
		expect(discord).toContain('KN4ABC (Ann Baker)');
		expect(facebook + discord).not.toContain('private@example.com');
	});

	it('uses recurring assignments', async () => {
		await cron('2027-02-13T15:00:00Z'); // the day before the second Sunday
		expect(posts[0].body.content).toContain('W3KPT');
	});
});

describe('timing', () => {
	it('still posts at 7pm, after midnight UTC, but not at 8pm', async () => {
		await cron(SUN_8PM);
		expect(posts).toHaveLength(0);
		await cron(SUN_7PM);
		expect(posts).toHaveLength(2);
		expect(posts[0].body.content).toContain('January 24');
	});

	it('follows daylight saving time', () => {
		expect(localNow(new Date('2027-07-01T03:30:00Z'))).toEqual({ date: '2027-06-30', hour: 23 });
		expect(dueAnnouncements({} as any, { netDate: '2027-07-04' }, new Date('2027-07-01T16:00:00Z'), new Set())).toHaveLength(1);
		expect(dueAnnouncements({} as any, { netDate: '2027-07-04' }, new Date('2027-07-01T15:00:00Z'), new Set())).toHaveLength(0);
	});
});

describe('when TryPost has trouble', () => {
	it('tries again next hour after a refusal', async () => {
		answer = () => new Response('down', { status: 502 });
		await cron(THU_NOON);
		expect(await rows()).toEqual([]);
		answer = () => Response.json({ id: 'tp-2' }, { status: 201 });
		await cron('2027-01-21T18:00:00Z');
		expect(await rows()).toMatchObject([{ status: 'sent', trypost_id: 'tp-2' }]);
	});

	it('does not risk a duplicate after a timeout', async () => {
		answer = () => { throw Object.assign(new Error('timed out'), { name: 'TimeoutError' }); };
		await cron(THU_NOON);
		await cron('2027-01-21T18:00:00Z');
		expect(posts).toHaveLength(1);
		expect(await rows()).toMatchObject([{ status: 'unknown' }]);
	});

	it('still posts to Discord when Facebook fails', async () => {
		await signUp('primary', 'KN4ABC', 'Ann Baker');
		answer = () => (posts.length === 1 ? new Response('no', { status: 422 }) : Response.json({ id: 'x' }, { status: 201 }));
		await cron(SAT_10AM);
		expect(await rows()).toMatchObject([{ target: 'discord', status: 'sent' }]);
	});
});

it('posts nothing until the key and account IDs are set', async () => {
	await cron(SUN_3PM, { TRYPOST_API_KEY: undefined });
	await cron(SUN_3PM, { TRYPOST_FACEBOOK_ACCOUNT_ID: '', TRYPOST_DISCORD_CHANNEL_ID: '' });
	expect(posts).toHaveLength(0);
	expect(await rows()).toEqual([]);
});

it('shows officers a preview, and nobody else', async () => {
	await mockAccessKeys();
	const get = async (headers: Record<string, string>) => {
		const ctx = createExecutionContext();
		const res = await worker.fetch(new Request('https://nets.w4trc.org/signup/admin/posts', { headers }) as any, { ...env, ...accessEnv } as any, ctx);
		await waitOnExecutionContext(ctx);
		return res;
	};
	expect((await get({})).status).toBe(403);
	const page = await get({ 'cf-access-jwt-assertion': await accessToken() });
	expect(page.status).toBe(200);
	expect(await page.text()).toContain('Posting is off');
});
