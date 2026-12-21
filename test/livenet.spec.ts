import { env, createExecutionContext, waitOnExecutionContext, runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import worker from '../src/worker';
import { parseWatchState, LIVE_NET_NAME, TAKEOVER_MS } from '../src/livenet';

const BASE = 'https://nets.w4trc.org';

async function call(path: string, init: RequestInit = {}, envOverride: Record<string, unknown> = {}) {
	const ctx = createExecutionContext();
	const res = await worker.fetch(new Request(BASE + path, init) as any, { ...env, ...envOverride } as any, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}
const post = (body: unknown) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

function liveState(overrides: Record<string, unknown> = {}) {
	return {
		net_date: '2026-12-21',
		start_time: '2026-12-22T01:00:00.000Z',
		end_time: null,
		net_control_callsign: 'w4trc',
		net_control_name: 'Club Station',
		backup_control_callsign: 'KN4ABC',
		backup_control_name: 'Ann Baker',
		checkins: [
			{ callsign: 'K4XYZ', name: 'Pat Lee', source: 'member', is_member: true, echolink: false, checkin_type: 'in_out', in_at: '2026-12-22T01:02:00.000Z', notes: 'private note' },
			{ callsign: 'KQ4EL', name: 'Eli Link', source: 'hamdb', is_member: true, echolink: true, checkin_type: 'comment', in_at: '2026-12-22T01:05:00.000Z', done: true },
		],
		...overrides,
	};
}

function stub() {
	return env.LIVE_NET.get(env.LIVE_NET.idFromName(LIVE_NET_NAME));
}

beforeEach(async () => {
	await runInDurableObject(stub(), async (_obj, state) => {
		await state.storage.deleteAll();
	});
});

describe('parseWatchState', () => {
	it('keeps only what followers should see', () => {
		const s = parseWatchState(liveState());
		expect(s.status).toBe('live');
		expect(s.net_control).toEqual({ callsign: 'W4TRC', name: 'Club Station' });
		expect(s.checkins).toHaveLength(2);
		expect(s.checkins[0]).toEqual({ callsign: 'K4XYZ', name: 'Pat Lee', is_member: true, echolink: false, checkin_type: 'in_out', in_at: '2026-12-22T01:02:00.000Z', done: false });
		expect(JSON.stringify(s)).not.toContain('private note');
		// Member only when the membership list said so
		expect(s.checkins[1].is_member).toBe(false);
		expect(s.checkins[1].done).toBe(true);
	});

	it('marks a net closed once it has an end time, and ended when told', () => {
		expect(parseWatchState(liveState({ end_time: '2026-12-22T01:40:00.000Z' })).status).toBe('closed');
		expect(parseWatchState({ ...liveState(), ended: true }).status).toBe('ended');
		expect(parseWatchState(null).checkins).toEqual([]);
	});
});

describe('/api/live/push', () => {
	it('claims the Follow live page, then needs the key', async () => {
		let res = await call('/api/live/push', post({ uid: 'net-uid-0001', state: liveState() }));
		expect(res.status).toBe(200);
		const first = await res.json<any>();
		expect(first.ok).toBe(true);
		expect(first.key).toMatch(/^[0-9a-f]{48}$/);

		res = await call('/api/live/now');
		let now = await res.json<any>();
		expect(now.net.status).toBe('live');
		expect(now.net.checkins.map((c: any) => c.callsign)).toEqual(['K4XYZ', 'KQ4EL']);
		expect(JSON.stringify(now)).not.toContain('net-uid-0001');

		// Same net without its key is refused
		res = await call('/api/live/push', post({ uid: 'net-uid-0001', key: 'wrong', state: liveState({ checkins: [] }) }));
		expect(res.status).toBe(403);

		// With the key it updates
		res = await call('/api/live/push', post({ uid: 'net-uid-0001', key: first.key, state: liveState({ checkins: [{ callsign: 'KD4NEW' }] }) }));
		expect((await res.json<any>()).ok).toBe(true);
		now = await (await call('/api/live/now')).json<any>();
		expect(now.net.checkins.map((c: any) => c.callsign)).toEqual(['KD4NEW']);
	});

	it('does not let a second net take over a live one', async () => {
		await call('/api/live/push', post({ uid: 'net-uid-0001', state: liveState() }));
		const res = await call('/api/live/push', post({ uid: 'net-uid-0002', state: liveState({ net_control_callsign: 'KB4BAD' }) }));
		expect(res.status).toBe(409);
		expect((await res.json<any>()).reason).toBe('busy');
	});

	it('lets a new net take over once the last one is quiet or ended', async () => {
		const { key } = await (await call('/api/live/push', post({ uid: 'net-uid-0001', state: liveState() }))).json<any>();
		await call('/api/live/push', post({ uid: 'net-uid-0001', key, state: liveState(), ended: true }));
		let res = await call('/api/live/push', post({ uid: 'net-uid-0002', state: liveState() }));
		expect(res.status).toBe(200);

		await runInDurableObject(stub(), async (_obj, state) => {
			const net: any = await state.storage.get('net');
			await state.storage.put('net', { ...net, last_push: Date.now() - TAKEOVER_MS - 1000 });
		});
		res = await call('/api/live/push', post({ uid: 'net-uid-0003', state: liveState() }));
		expect(res.status).toBe(200);
	});

	it('needs the human check for the first push when Turnstile is set up', async () => {
		const res = await call('/api/live/push', post({ uid: 'net-uid-0001', state: liveState() }), { TURNSTILE_SECRET_KEY: 'secret' });
		expect(res.status).toBe(403);
		expect((await res.json<any>()).reason).toBe('needs_check');
	});

	it('rejects a push without a submission id', async () => {
		const res = await call('/api/live/push', post({ state: liveState() }));
		expect(res.status).toBe(400);
	});
});

describe('followers', () => {
	it('get the net over a WebSocket as soon as they connect, then every change', async () => {
		const { key } = await (await call('/api/live/push', post({ uid: 'net-uid-0001', state: liveState() }))).json<any>();

		const res = await call('/api/live/watch', { headers: { Upgrade: 'websocket' } });
		expect(res.status).toBe(101);
		const ws = res.webSocket!;
		const messages: any[] = [];
		let wake: () => void = () => {};
		ws.addEventListener('message', (e) => { messages.push(JSON.parse(e.data as string)); wake(); });
		ws.accept();
		const next = (n: number) => new Promise<void>((resolve) => {
			const check = () => (messages.length >= n ? resolve() : (wake = check));
			check();
		});

		await next(1);
		expect(messages[0].type).toBe('net');
		expect(messages[0].net.checkins).toHaveLength(2);
		expect(messages[0].watchers).toBe(1);

		const pushed = await (await call('/api/live/push', post({ uid: 'net-uid-0001', key, state: liveState({ checkins: [...liveState().checkins, { callsign: 'KD4NEW', checkin_type: 'announcement' }] }) }))).json<any>();
		expect(pushed.watchers).toBe(1);
		await next(2);
		expect(messages[1].net.checkins.map((c: any) => c.callsign)).toEqual(['K4XYZ', 'KQ4EL', 'KD4NEW']);
		ws.close();
	});

	it('see the net end when the log is submitted', async () => {
		await call('/api/live/push', post({ uid: 'test-uid-0001', state: liveState() }));
		const res = await call('/live/submit', post({
			uid: 'test-uid-0001', net_date: '2026-12-21', start_time: '2026-12-22T01:00:00.000Z', end_time: '2026-12-22T01:40:00.000Z',
			net_control_callsign: 'W4TRC', net_control_name: 'Club Station', comments: '', checkins: liveState().checkins,
		}));
		const saved = await res.json<any>();
		expect(saved.ok).toBe(true);
		const now = await (await call('/api/live/now')).json<any>();
		expect(now.net.status).toBe('ended');
		expect(now.net.net_id).toBe(saved.id);
	});

	it('the watch page renders', async () => {
		const res = await call('/watch');
		expect(res.status).toBe(200);
		const html = await res.text();
		expect(html).toContain('Follow along');
		expect(html).toContain('/api/live/watch');
	});
});
