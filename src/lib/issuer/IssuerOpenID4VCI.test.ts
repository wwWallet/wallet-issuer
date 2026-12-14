import { describe, expect, it, vi } from 'vitest';
import { ok, VerifiableCredentialFormat } from 'wallet-common';
import {
	createIssuerOpenID4VCI,
	CredentialIssuerCreateOptions,
	retrieveCredentialOffer,
} from './IssuerOpenID4VCI';

describe('retrieveCredentialOffer', () => {
	const offer = {
		credential_issuer: 'https://issuer.example',
		credential_configuration_ids: ['pid'],
	};

	it('atomically consumes an offer when revocation is enabled', async () => {
		const store = {
			consume: vi.fn().mockResolvedValue(offer),
			get: vi.fn(),
		};

		await expect(retrieveCredentialOffer(store as any, 'offer-id', true)).resolves.toEqual(offer);
		expect(store.consume).toHaveBeenCalledWith('offer-id');
		expect(store.get).not.toHaveBeenCalled();
	});

	it('reads an offer without consuming it when revocation is disabled', async () => {
		const store = {
			consume: vi.fn(),
			get: vi.fn().mockResolvedValue(offer),
		};

		await expect(retrieveCredentialOffer(store as any, 'offer-id', false)).resolves.toEqual(offer);
		expect(store.get).toHaveBeenCalledWith('offer-id');
		expect(store.consume).not.toHaveBeenCalled();
	});

	it('returns null when an offer is missing or already consumed', async () => {
		const store = {
			consume: vi.fn().mockResolvedValue(undefined),
		};

		await expect(retrieveCredentialOffer(store as any, 'missing-offer', true)).resolves.toBeNull();
	});

	it('allows only one of two concurrent requests to consume an offer', async () => {
		const store = {
			consume: vi.fn().mockResolvedValueOnce(offer).mockResolvedValueOnce(undefined),
		};

		const results = await Promise.all([
			retrieveCredentialOffer(store as any, 'single-use-offer', true),
			retrieveCredentialOffer(store as any, 'single-use-offer', true),
		]);

		expect(results).toEqual(expect.arrayContaining([offer, null]));
		expect(store.consume).toHaveBeenCalledTimes(2);
		expect(store.consume).toHaveBeenNthCalledWith(1, 'single-use-offer');
		expect(store.consume).toHaveBeenNthCalledWith(2, 'single-use-offer');
	});
});

it('publishes inherited SD-JWT claims with only valid display labels', async () => {
	const vct = 'urn:test:child';
	const path = ['name'];
	const parent = { vct: 'urn:test:parent', claims: [{ path, mandatory: true }] };
	const display = [{ locale: 'en', label: 'Name' }, { locale: 'el' }];
	const child = { vct, extends: parent.vct, claims: [{ path, display }] };
	const issuer = createIssuerOpenID4VCI('https://issuer.example', {
		secret: 'test-secret',
		clockTolerance: 60,
		authorizationServerUrl: 'https://as.example',
		vctDocumentProvider: {
			getVctMetadataDocument: async (id: string) => ok(id === vct ? child : parent),
		},
		credentialSigner: {
			signer: () => async () => new Uint8Array([1]),
			getPublicKeyJwk: async () => ({ kty: 'EC', crv: 'P-256', x: 'x', y: 'y', alg: 'ES256' }),
		},
	} as unknown as CredentialIssuerCreateOptions);
	issuer.registerSupportedCredentialConfiguration('test', {
		format: VerifiableCredentialFormat.DC_SDJWT,
		vct,
		scope: 'test',
	});
	const { metadata } = await issuer.getMetadata();
	expect(metadata.credential_configurations_supported.test.credential_metadata?.claims).toEqual([
		{ path, mandatory: true, display: [{ locale: 'en', name: 'Name' }] },
	]);
});
