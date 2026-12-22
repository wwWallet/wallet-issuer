import { afterEach, describe, expect, it, vi } from 'vitest';
import { SDJwtInstance } from '@sd-jwt/core';
import { digest } from '@sd-jwt/crypto-nodejs';
import { logger } from './logger';

vi.mock('./logger', () => {
	const logger = { warn: vi.fn(), child: vi.fn() };
	logger.child.mockReturnValue(logger);
	return { logger };
});

vi.mock('fs', () => ({
	default: {
		readFileSync: vi.fn((filePath: string) =>
			filePath.endsWith('pem.crt')
				? '-----BEGIN CERTIFICATE-----\nY2VydA==\n-----END CERTIFICATE-----'
				: 'test-private-key',
		),
	},
}));

vi.mock('crypto', async (importOriginal) => {
	const actual = await importOriginal<typeof import('crypto')>();
	return {
		...actual,
		sign: vi.fn(() => Buffer.from('test-signature')),
	};
});

vi.mock('jose', () => ({
	calculateJwkThumbprint: vi.fn().mockResolvedValue('holder-thumbprint'),
	exportJWK: vi.fn().mockResolvedValue({ kty: 'EC', crv: 'P-256', x: 'x', y: 'y' }),
	importX509: vi.fn().mockResolvedValue({}),
}));

vi.mock('./util/importPrivateKeyPem', () => ({
	importPrivateKeyPem: vi.fn().mockResolvedValue({}),
}));

vi.mock('../config/vctDocumentProvider', () => ({
	vctDocumentProvider: {
		getVctMetadataDocument: vi.fn(async (vct: string) => ({
			ok: true,
			value:
				vct === 'urn:test:base'
					? {
							vct,
							claims: [
								{ path: ['family_name'], sd: 'always' },
								{ path: ['issuing_country'], sd: 'never' },
								{ path: ['place_of_birth', 'country'], sd: 'always' },
								{ path: ['place_of_birth', 'region'], sd: 'never' },
								{ path: ['place_of_birth', 'locality'], sd: 'always' },
							],
						}
					: {
							vct: 'urn:test:signing',
							extends: 'urn:test:base',
							claims: [
								{ path: ['address', 'country'], sd: 'always' },
								{ path: ['address', 'street', 'name'], sd: 'always' },
								{ path: ['address', 'street', 'house_number'], sd: 'never' },
								{ path: ['age_equal_or_over', '18'], sd: 'always' },
								{ path: ['age_equal_or_over', '21'], sd: 'never' },
							],
						},
		})),
	},
}));

const decodeBase64UrlJson = (encoded: string): Record<string, unknown> | unknown[] =>
	JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));

describe('signSdJwtVc', () => {
	afterEach(() => vi.restoreAllMocks());

	it.each([true, false])('handles a missing family_name with mandatory=%s', async (mandatory) => {
		const { vctDocumentProvider } = await import('../config/vctDocumentProvider.js');
		const { signer } = await import('./signer.js');
		const vct = 'urn:test:missing-claim';
		const metadata = { vct, claims: [{ path: ['family_name'], mandatory, sd: 'always' as const }] };
		vi.spyOn(vctDocumentProvider, 'getVctMetadataDocument')
			.mockResolvedValueOnce({ ok: true, value: metadata })
			.mockResolvedValueOnce({ ok: true, value: metadata });
		const issuance = signer.signSdJwtVc(
			{ vct, given_name: 'Alice', cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } } },
			{},
		);
		if (mandatory)
			await expect(issuance).rejects.toThrow('Missing mandatory claim at ["family_name"]');
		else await expect(issuance).resolves.toHaveProperty('credential');
	});

	it('includes the metadata error code when inherited rules are invalid', async () => {
		const { vctDocumentProvider } = await import('../config/vctDocumentProvider.js');
		const { signer } = await import('./signer.js');
		const metadata = {
			vct: 'urn:test:invalid-inheritance',
			extends: 'urn:test:base',
			claims: [{ path: ['family_name'], sd: 'never' as const }],
		};
		vi.spyOn(vctDocumentProvider, 'getVctMetadataDocument')
			.mockResolvedValueOnce({ ok: true, value: metadata })
			.mockResolvedValueOnce({ ok: true, value: metadata });

		await expect(signer.signSdJwtVc({ vct: metadata.vct }, {})).rejects.toThrow(
			`Unable to resolve VCT Metadata for vct ${metadata.vct}: InvalidTypeMetadataInheritance`,
		);
	});

	it('logs the warning and rejects issuance when parent metadata cannot be found', async () => {
		const { vctDocumentProvider } = await import('../config/vctDocumentProvider.js');
		const { signer } = await import('./signer.js');
		const warn = vi.spyOn(logger, 'warn').mockImplementation(() => logger);
		const metadata = { vct: 'urn:test:missing-parent', extends: 'urn:test:missing' };
		vi.spyOn(vctDocumentProvider, 'getVctMetadataDocument')
			.mockResolvedValueOnce({ ok: true, value: metadata })
			.mockResolvedValueOnce({ ok: true, value: metadata })
			.mockResolvedValueOnce({ ok: false, error: 'not_found' });

		await expect(
			signer.signSdJwtVc(
				{
					vct: metadata.vct,
					family_name: 'Doe',
					cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } },
				},
				{},
			),
		).rejects.toThrow(`Unable to resolve VCT Metadata for vct ${metadata.vct}: NotFoundExtends`);
		expect(warn).toHaveBeenCalledWith(
			{
				vct: metadata.vct,
				warnings: [{ code: 'NotFoundExtends' }],
			},
			'VCT Metadata resolution warnings',
		);
	});

	it('rejects issuance when parent metadata fails its integrity check', async () => {
		const { vctDocumentProvider } = await import('../config/vctDocumentProvider.js');
		const { signer } = await import('./signer.js');
		const metadata = {
			vct: 'urn:test:child',
			extends: 'urn:test:parent',
			'extends#integrity': 'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
		};
		vi.spyOn(vctDocumentProvider, 'getVctMetadataDocument')
			.mockResolvedValueOnce({ ok: true, value: metadata })
			.mockResolvedValueOnce({ ok: true, value: metadata })
			.mockResolvedValueOnce({ ok: true, value: { vct: metadata.extends } });

		await expect(
			signer.signSdJwtVc(
				{
					vct: metadata.vct,
					family_name: 'Doe',
					cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } },
				},
				{},
			),
		).rejects.toThrow(`Unable to resolve VCT Metadata for vct ${metadata.vct}: IntegrityFail`);
	});

	it.each([undefined, []])(
		'issues plaintext claims when metadata has no resolved claims (%j)',
		async (claims) => {
			const { vctDocumentProvider } = await import('../config/vctDocumentProvider.js');
			const { signer } = await import('./signer.js');
			const metadata = { vct: 'urn:test:no-claims', ...(claims ? { claims } : {}) };
			vi.spyOn(vctDocumentProvider, 'getVctMetadataDocument')
				.mockResolvedValueOnce({ ok: true, value: metadata })
				.mockResolvedValueOnce({ ok: true, value: metadata });

			const payload = {
				vct: metadata.vct,
				family_name: 'Doe',
				cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } },
			};
			const { credential } = await signer.signSdJwtVc({ ...payload }, {});
			const [encodedJwt, ...disclosures] = credential.split('~');
			const issuedPayload = decodeBase64UrlJson(encodedJwt.split('.')[1]);
			expect(issuedPayload).toMatchObject(payload);
			expect(issuedPayload).not.toHaveProperty('_sd');
			expect(disclosures.filter(Boolean)).toEqual([]);
		},
	);

	it.each([undefined, []])(
		'uses inherited claims when the child has no claims (%j)',
		async (claims) => {
			const { vctDocumentProvider } = await import('../config/vctDocumentProvider.js');
			const { signer } = await import('./signer.js');
			const metadata = {
				vct: 'urn:test:inherited-claims',
				extends: 'urn:test:base',
				...(claims ? { claims } : {}),
			};
			vi.spyOn(vctDocumentProvider, 'getVctMetadataDocument')
				.mockResolvedValueOnce({ ok: true, value: metadata })
				.mockResolvedValueOnce({ ok: true, value: metadata });

			const { credential } = await signer.signSdJwtVc(
				{
					vct: metadata.vct,
					family_name: 'Doe',
					cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } },
				},
				{},
			);
			const payload = decodeBase64UrlJson(credential.split('~')[0].split('.')[1]);
			expect(payload).not.toHaveProperty('family_name');
			expect(payload).toHaveProperty('_sd', [expect.any(String)]);
			await expect(
				new SDJwtInstance({ hasher: digest }).getClaims(credential),
			).resolves.toMatchObject({
				family_name: 'Doe',
			});
		},
	);

	it('issues selective, nested, and plaintext claims according to Type Metadata', async () => {
		const { signer } = await import('./signer.js');
		const claims = {
			vct: 'urn:test:signing',
			family_name: 'Doe',
			issuing_country: 'GR',
			place_of_birth: {
				country: 'GR',
				region: 'Attica',
				locality: 'Athens',
			},
			address: {
				country: 'GR',
				street: {
					name: 'Example Street',
					house_number: '10',
				},
			},
			age_equal_or_over: {
				'18': true,
				'21': false,
			},
			cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } },
		};
		const { credential } = await signer.signSdJwtVc(claims, {});

		const [encodedJwt, ...encodedDisclosuresWithTerminator] = credential.split('~');
		const [encodedHeader, encodedPayload] = encodedJwt.split('.');
		const header = decodeBase64UrlJson(encodedHeader) as Record<string, unknown>;
		const payload = decodeBase64UrlJson(encodedPayload) as Record<string, unknown>;
		const encodedDisclosures = encodedDisclosuresWithTerminator.filter(Boolean);
		const disclosureKeys = encodedDisclosures
			.map((encoded) => decodeBase64UrlJson(encoded) as unknown[])
			.map((disclosure) => disclosure[1])
			.sort();
		const reconstructedClaims = await new SDJwtInstance({ hasher: digest }).getClaims(credential);

		expect(header).toMatchObject({ typ: 'dc+sd-jwt', alg: 'ES256', x5c: expect.any(Array) });
		expect(header.x5c).toHaveLength(1);
		expect(payload).toMatchObject({
			vct: 'urn:test:signing',
			issuing_country: 'GR',
			_sd_alg: 'sha-256',
			place_of_birth: {
				region: 'Attica',
				_sd: expect.any(Array),
			},
			address: {
				_sd: expect.any(Array),
				street: {
					house_number: '10',
					_sd: expect.any(Array),
				},
			},
			age_equal_or_over: {
				'21': false,
				_sd: expect.any(Array),
			},
		});
		expect(payload).not.toHaveProperty('family_name');
		expect(payload).not.toHaveProperty('place_of_birth.country');
		expect(payload).not.toHaveProperty('place_of_birth.locality');
		expect(payload).not.toHaveProperty('address.country');
		expect(payload).not.toHaveProperty('address.street.name');
		expect(payload).not.toHaveProperty('age_equal_or_over.18');
		expect(payload._sd).toHaveLength(1);
		expect(payload).toHaveProperty('place_of_birth._sd', [expect.any(String), expect.any(String)]);
		expect(payload).toHaveProperty('address._sd', [expect.any(String)]);
		expect(payload).toHaveProperty('address.street._sd', [expect.any(String)]);
		expect(payload).toHaveProperty('age_equal_or_over._sd', [expect.any(String)]);
		expect(disclosureKeys).toEqual(['18', 'country', 'country', 'family_name', 'locality', 'name']);
		expect(reconstructedClaims).toMatchObject(claims);
	});
});
