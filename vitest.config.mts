import path from 'node:path';
import { defineWorkersConfig, readD1Migrations } from '@cloudflare/vitest-pool-workers/config';

export default defineWorkersConfig(async () => {
	const migrations = await readD1Migrations(path.join(__dirname, 'migrations'));
	return {
		test: {
			setupFiles: ['./test/apply-migrations.ts'],
			poolOptions: {
				workers: {
					wrangler: { configPath: './wrangler.jsonc' },
					miniflare: {
						// Tests never send mail or reach the membership system
						bindings: { TEST_MIGRATIONS: migrations, DISTRO: '', MEMBERSHIP_LOOKUP_URL: '' },
					},
				},
			},
		},
	};
});
