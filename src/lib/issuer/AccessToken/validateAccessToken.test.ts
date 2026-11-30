import { afterEach, describe, expect, it, vi } from 'vitest';
import { VerifiableCredentialFormat } from 'wallet-common';
import type { CredentialIssuerCreateOptions } from '../IssuerOpenID4VCI';
import type { PlainIssueCredentialRequestOptions } from '../IssuerOpenID4VCITypes';
import { validateAccessToken } from './validateAccessToken';

describe('credential endpoint token authorization scheme', () => {
	afterEach(() => vi.unstubAllGlobals());

	it.each([
		{ scheme: 'Bearer', tokenType: 'Bearer', cnf: undefined, ok: true },
		{ scheme: 'Bearer', tokenType: 'bearer', cnf: undefined, ok: true },
		{ scheme: 'Bearer', tokenType: undefined, cnf: undefined, ok: false },
		{ scheme: 'Bearer', tokenType: 'DPoP', cnf: undefined, ok: false },
		{ scheme: 'Bearer', tokenType: 'Bearer', cnf: { jkt: 'bound-key' }, ok: false },
		{ scheme: 'DPoP', tokenType: 'DPoP', cnf: { jkt: 'bound-key' }, ok: false },
		{ scheme: 'DPoP', tokenType: 'DPoP', cnf: undefined, dpop: 'proof-header-value', ok: false },
	])(
		'checks $scheme with proof $dpop against introspected token type $tokenType and binding $cnf',
		async ({ scheme, tokenType, cnf, dpop, ok }) => {
			vi.stubGlobal(
				'fetch',
				vi
					.fn()
					.mockResolvedValueOnce(
						Response.json({ introspection_endpoint: 'https://as.example/introspection' }),
					)
					.mockResolvedValueOnce(
						Response.json({
							active: true,
							scope: 'pid',
							sub: 'user',
							client_id: 'wallet',
							token_type: tokenType,
							cnf,
						}),
					),
			);
			const result = await validateAccessToken(
				'pid',
				{
					credential_issuer: 'https://issuer.example',
					credential_endpoint: 'https://issuer.example/credential',
					credential_configurations_supported: {
						pid: {
							scope: 'pid',
							vct: 'https://issuer.example/pid',
							format: VerifiableCredentialFormat.DC_SDJWT,
						},
					},
				},
				{
					request: { headers: { authorization: `${scheme} access-token`, dpop } },
				} as PlainIssueCredentialRequestOptions,
				{ authorizationServerUrl: 'https://as.example' } as CredentialIssuerCreateOptions,
			);

			expect(result.ok).toBe(ok);
		},
	);
});
