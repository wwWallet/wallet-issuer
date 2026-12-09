import { describe, expect, it } from 'vitest';
import { TypeMetadata } from 'wallet-common';
import { SDJwtInstance, type DisclosureFrame as CoreDisclosureFrame } from '@sd-jwt/core';
import { digest } from '@sd-jwt/crypto-nodejs';
import { createDisclosureFrame } from './createDisclosureFrame';

describe('createDisclosureFrame', () => {
	it('creates a native disclosure frame from Type Metadata', () => {
		const payload = {
			family_name: 'Doe',
			issuing_country: 'GR',
			address: { country: 'GR', locality: 'Athens' },
			nationalities: ['GR', 'DE'],
		};
		const typeMetadata: TypeMetadata = {
			vct: 'urn:test',
			claims: [
				{ path: ['family_name'], sd: 'always' },
				{ path: ['issuing_country'], sd: 'never' },
				{ path: ['address', 'country'], sd: 'always' },
				{ path: ['address', 'locality'] },
				{ path: ['nationalities', null], sd: 'allowed' },
				{ path: ['missing'], sd: 'always' },
			],
		};

		expect(createDisclosureFrame(payload, typeMetadata)).toEqual({
			_sd: ['family_name'],
			address: { _sd: ['country', 'locality'] },
			nationalities: { _sd: [0, 1] },
		});
	});

	it.each(['whole array', 'single item'] as const)('presents a %s', async (mode) => {
		const payload = { nationalities: ['US', 'GR'] };
		const typeMetadata: TypeMetadata = {
			vct: 'urn:test',
			claims:
				mode === 'single item'
					? [{ path: ['nationalities', null], sd: 'always' }]
					: [
							{ path: ['nationalities', null], sd: 'never' },
							{ path: ['nationalities'], sd: 'always' },
						],
		};
		const disclosureFrame = createDisclosureFrame(payload, typeMetadata);
		expect(disclosureFrame).toEqual(
			mode === 'single item' ? { nationalities: { _sd: [0, 1] } } : { _sd: ['nationalities'] },
		);
		let salt = 0;
		const sdJwt = new SDJwtInstance({
			signer: async () => Buffer.from('signature').toString('base64url'),
			hasher: digest,
			hashAlg: 'sha-256',
			signAlg: 'ES256',
			saltGenerator: () => `salt-${salt++}`,
		});

		const credential = await sdJwt.issue(
			payload,
			disclosureFrame as CoreDisclosureFrame<typeof payload>,
		);
		const presentation = await sdJwt.present<{ nationalities: string[] }>(credential, {
			nationalities: mode === 'single item' ? { 1: true } : true,
		});

		await expect(sdJwt.getClaims(presentation)).resolves.toEqual(
			mode === 'single item' ? { nationalities: ['GR'] } : payload,
		);
	});

	it.each([0, null])('rejects contradictory rules at array index 0 (selector %j)', (selector) => {
		const claims: NonNullable<TypeMetadata['claims']> = [
			{ path: ['nationalities', selector], sd: 'never' },
			{ path: ['nationalities', 0], sd: 'always' },
		];
		for (const order of [claims, [...claims].reverse()]) {
			expect(() =>
				createDisclosureFrame({ nationalities: ['GR', 'DE'] }, { vct: 'urn:test', claims: order }),
			).toThrow('Conflicting disclosure rules for ["nationalities",0]');
		}
	});

	it.each(['always', 'never'] as const)('accepts %s overlapping allowed in either order', (sd) => {
		const claims: NonNullable<TypeMetadata['claims']> = [
			{ path: ['nationalities', null], sd: 'allowed' },
			{ path: ['nationalities', 0], sd },
		];
		for (const order of [claims, [...claims].reverse()]) {
			expect(
				createDisclosureFrame({ nationalities: ['GR', 'DE'] }, { vct: 'urn:test', claims: order }),
			).toEqual({ nationalities: { _sd: sd === 'always' ? [0, 1] : [1] } });
		}
	});

	it('checks mandatory plaintext claims on every wildcard match', () => {
		const metadata: TypeMetadata = {
			vct: 'urn:test',
			claims: [{ path: ['people', null, 'active'], mandatory: true, sd: 'never' }],
		};
		expect(
			createDisclosureFrame({ people: [{ active: false }, { active: true }] }, metadata),
		).toEqual({});
		expect(createDisclosureFrame({ people: [] }, metadata)).toEqual({});
		expect(() => createDisclosureFrame({ people: [{ active: false }, {}] }, metadata)).toThrow(
			'Missing mandatory claim at ["people",1,"active"]',
		);
	});

	it('presents only the requested selectively disclosable claim', async () => {
		const payload = {
			first_name: 'Alice',
			last_name: 'Doe',
			email: 'alice@example.com',
		};
		const typeMetadata: TypeMetadata = {
			vct: 'urn:test',
			claims: Object.keys(payload).map((claim) => ({ path: [claim], sd: 'always' })),
		};
		const disclosureFrame = createDisclosureFrame(payload, typeMetadata);
		let salt = 0;
		const sdJwt = new SDJwtInstance({
			signer: async () => Buffer.from('signature').toString('base64url'),
			hasher: digest,
			hashAlg: 'sha-256',
			signAlg: 'ES256',
			saltGenerator: () => `salt-${salt++}`,
		});

		const credential = await sdJwt.issue(
			payload,
			disclosureFrame as CoreDisclosureFrame<typeof payload>,
		);
		const presentation = await sdJwt.present<{ email: string }>(credential, {
			email: true,
		});

		await expect(sdJwt.getClaims(presentation)).resolves.toEqual({
			email: payload.email,
		});
	});

	it.each([
		{ path: ['iss'], payload: { iss: 'https://issuer.example' } },
		{ path: ['status', 'status_list'], payload: { status: { status_list: {} } } },
	])('rejects selectively disclosable protected claim path $path', ({ path, payload }) => {
		expect(() =>
			createDisclosureFrame(payload, {
				vct: 'urn:test',
				claims: [{ path, sd: 'always' }],
			}),
		).toThrow(`Protected claim '${path[0]}' cannot be selectively disclosable`);
	});

	it.each([{ sd: 'allowed' as const }, { sd: undefined }])(
		'keeps a protected claim in plaintext when sd is $sd',
		({ sd }) => {
			expect(
				createDisclosureFrame(
					{ iss: 'https://issuer.example', family_name: 'Doe' },
					{
						vct: 'urn:test',
						claims: [
							{ path: ['iss'], sd },
							{ path: ['family_name'], sd: 'always' },
						],
					},
				),
			).toEqual({ _sd: ['family_name'] });
		},
	);

	it.each([
		{ path: ['a', 18], payload: { a: { '18': true } } },
		{ path: ['a', '0'], payload: { a: ['value'] } },
		{ path: ['a', null], payload: { a: { value: true } } },
	])('rejects path $path when its segment types do not match the payload', ({ path, payload }) => {
		expect(() =>
			createDisclosureFrame(payload, {
				vct: 'urn:test',
				claims: [{ path, sd: 'always' }],
			}),
		).toThrow('Invalid Type Metadata path');
	});
});
