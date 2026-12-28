import { beforeEach, expect, it, vi } from 'vitest';

const readConfig = vi.hoisted(() => vi.fn());
vi.mock('node:fs', () => ({ readFileSync: readConfig }));
vi.mock('./index', () => ({
	config: { supportedCredentialScopesWhitelist: ['pid', 'mdl'] },
}));

beforeEach(() => vi.resetModules());

const load = () => import('./supportedCredentialConfigurations.js');
const pid = { format: 'dc+sd-jwt', scope: 'pid', vct: 'urn:example:pid' };
const mdl = { format: 'mso_mdoc', scope: 'mdl', doctype: 'org.example.mdl' };

it('preserves proof settings and filters valid configurations by scope', async () => {
	const proof_types_supported = { attestation: { key_attestations_required: {} } };
	const configs = { pid: { ...pid, proof_types_supported }, mdl };
	readConfig.mockReturnValue(JSON.stringify({ ...configs, other: { ...pid, scope: 'other' } }));
	expect((await load()).supportedCredentialConfigurations).toEqual(configs);
});

it.each([
	{ input: { pid: { ...pid, scope: undefined } }, path: ['pid', 'scope'] },
	{ input: { pid: { ...pid, scope: ' ' } }, path: ['pid', 'scope'] },
	{ input: { pid: { ...pid, format: 'unknown' } }, path: ['pid', 'format'] },
	{ input: { pid: { ...pid, vct: '' } }, path: ['pid', 'vct'] },
	{ input: { mdl: { ...mdl, doctype: undefined } }, path: ['mdl', 'doctype'] },
	{ input: { other: { ...pid, scope: 'other', vct: null } }, path: ['other', 'vct'] },
	{ input: { ' ': pid }, path: [' '] },
	{ input: [], path: [] },
])('rejects invalid configuration at $path before filtering', async ({ input, path }) => {
	readConfig.mockReturnValue(JSON.stringify(input));
	await expect(load()).rejects.toMatchObject({
		message: expect.stringContaining('config/credentials.json'),
		cause: { issues: [{ path }] },
	});
});

it('preserves the original JSON syntax error', async () => {
	readConfig.mockReturnValue('{"pid": {},}');
	await expect(load()).rejects.toMatchObject({
		message: expect.stringContaining('config/credentials.json'),
		cause: expect.any(SyntaxError),
	});
});
