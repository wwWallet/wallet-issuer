import { vctDocumentProvider } from '../../../config/vctDocumentProvider';
import { afterEach, expect, it, vi } from 'vitest';
import { VerifiableCredentialFormat } from 'wallet-common';
import { config } from '../../../config';
import { createIssuerOpenID4VCI, CredentialIssuerCreateOptions } from './IssuerOpenID4VCI';

vi.mock('../../store/dataStoreClient', () => ({ dataStoreClient: {} }));
vi.mock('../../../config', () => ({
	config: { vctRegistryUrl: 'https://registry.example/type-metadata' },
}));
afterEach(() => vi.unstubAllGlobals());

function issuer(doctype = 'org.example.document') {
	const instance = createIssuerOpenID4VCI('https://issuer.example', {
		secret: 'test-secret',
		clockTolerance: 60,
		authorizationServerUrl: 'https://as.example',
		vctDocumentProvider,
		credentialSigner: {
			signer: () => async () => new Uint8Array([1]),
			getPublicKeyJwk: async () => ({ kty: 'EC', crv: 'P-256', x: 'x', y: 'y', alg: 'ES256' }),
		},
	} as unknown as CredentialIssuerCreateOptions);
	instance.registerSupportedCredentialConfiguration('test-mdoc', {
		format: VerifiableCredentialFormat.MSO_MDOC,
		doctype,
		scope: 'test',
	});
	return instance;
}

it('loads top-level display and claims by doctype', async () => {
	const doctype = 'org.example.document';
	const credential_metadata = {
		display: [{ name: 'Document', background_color: '#abcdef' }],
		claims: [
			{ path: ['namespace', 'family_name'], svg_id: 'surname', display: [{ name: 'Surname' }] },
		],
	};
	const fetch = vi.fn().mockResolvedValue(Response.json({ doctype, ...credential_metadata }));
	vi.stubGlobal('fetch', fetch);

	const { metadata } = await issuer().getMetadata();
	expect(fetch.mock.calls[0][0].toString()).toBe(config.vctRegistryUrl + '?doctype=' + doctype);
	expect(metadata.credential_configurations_supported['test-mdoc'].credential_metadata).toEqual(
		credential_metadata,
	);
});

it.each([true, false])('skips conflicting claims with display=%s', async (hasDisplay) => {
	const display = hasDisplay ? [{ name: 'PID', locale: 'en' }] : undefined;
	const instance = issuer('org.example.unavailable');
	const vct = hasDisplay ? 'urn:example:pid' : 'urn:example:pid-no-display';
	const claims = [{ path: ['nationalities', null] }, { path: ['nationalities', 0] }];
	instance.registerSupportedCredentialConfiguration('pid', {
		format: VerifiableCredentialFormat.DC_SDJWT,
		vct,
		scope: 'pid',
	});
	const doctype = 'org.example.next';
	const credential_metadata = {
		display: [{ name: 'Next document' }],
		claims: [{ path: ['org.example.next', 'claim'] }],
	};
	instance.registerSupportedCredentialConfiguration('next-mdoc', {
		format: VerifiableCredentialFormat.MSO_MDOC,
		doctype,
		scope: 'next',
	});
	vi.stubGlobal(
		'fetch',
		vi
			.fn()
			.mockResolvedValueOnce(new Response(null, { status: 503 }))
			.mockResolvedValueOnce(Response.json({ vct, claims, display }))
			.mockResolvedValueOnce(Response.json({ doctype, ...credential_metadata })),
	);

	const { metadata } = await instance.getMetadata();
	const configs = metadata.credential_configurations_supported;
	expect(configs['test-mdoc'].credential_metadata).toBeUndefined();
	expect(configs.pid.credential_metadata).toEqual(display ? { display } : undefined);
	expect(configs['next-mdoc'].credential_metadata).toEqual(credential_metadata);
});
