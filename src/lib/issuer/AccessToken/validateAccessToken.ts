import { err, ok, OpenidCredentialIssuerMetadata, prependToPath, Result } from 'wallet-common';
import { CredentialIssuerCreateOptions } from '../IssuerOpenID4VCI';
import {
	CredentialRequestError,
	CredentialRequestErrors,
} from '../CredentialRequest/CredentialRequestError';
import { validateDpopProof } from './validateDpopProof';
import { PlainIssueCredentialRequestOptions } from '../IssuerOpenID4VCITypes';
import type { IntrospectionResponse } from '../types';
import { logger } from '../../../logger';

const log = logger.child({ module: 'AccessToken' });

/**
 * * Validates if access token is valid
 * * Checks if access token is authorized for this credentialConfigurationId
 *
 */
export async function validateAccessToken(
	credentialConfigurationId: string,
	metadata: OpenidCredentialIssuerMetadata,
	issueRequestOpts: PlainIssueCredentialRequestOptions,
	createOpts: CredentialIssuerCreateOptions,
): Promise<
	Result<
		IntrospectionResponse & { scope: string; sub: string; client_id: string },
		CredentialRequestError
	>
> {
	try {
		const authorizationServerMetadataResponse = await fetch(
			prependToPath(createOpts.authorizationServerUrl, '.well-known/oauth-authorization-server') ??
				'',
		);
		const authorizationServerMetadata = (await authorizationServerMetadataResponse.json()) as {
			introspection_endpoint: string;
		};
		const { introspection_endpoint } = authorizationServerMetadata;
		const [tokenType, accessToken] = issueRequestOpts.request.headers['authorization'].split(' ');
		const dpopProof = issueRequestOpts.request.headers['dpop'] as string | undefined;

		try {
			// RFC7662
			const introspectionResponse = await fetch(introspection_endpoint, {
				method: 'POST',
				headers: {
					'Content-Type': 'application/x-www-form-urlencoded',
					Authorization: `Basic ${createOpts.introspectionEndpointBasicAuthString}`,
				},
				body: new URLSearchParams({ token: accessToken, token_type_hint: tokenType }),
			});
			const introspectionPayload = (await introspectionResponse.json()) as IntrospectionResponse;

			const {
				active,
				scope,
				sub,
				cnf,
				client_id,
				token_type: introspectedTokenType,
			} = introspectionPayload;

			log.debug({ active, client_id, scope }, 'Access token introspected');
			if (!active) {
				return err(CredentialRequestErrors.InvalidRequest, 'Access token not active');
			}

			const normalizedTokenType = tokenType.toLowerCase();
			if (normalizedTokenType === 'dpop') {
				if (!dpopProof || !cnf?.jkt) {
					return err(
						CredentialRequestErrors.InvalidRequest,
						'DPoP proof and token binding are required',
					);
				}
				const response = await validateDpopProof(dpopProof, cnf);
				if (!response.ok) {
					return response;
				}
			} else if (
				normalizedTokenType !== 'bearer' ||
				cnf ||
				typeof introspectedTokenType !== 'string' ||
				introspectedTokenType.toLowerCase() !== 'bearer'
			) {
				return err(
					CredentialRequestErrors.InvalidRequest,
					'Access token authorization scheme does not match its binding',
				);
			}

			if (!scope) {
				return err(
					CredentialRequestErrors.InternalServerError,
					"Introspection response does not contain 'scope'",
				);
			} else if (!client_id) {
				return err(
					CredentialRequestErrors.InternalServerError,
					"Introspection response does not contain 'client_id'",
				);
			} else if (!sub) {
				return err(
					CredentialRequestErrors.InternalServerError,
					"Introspection response does not contain 'sub'",
				);
			}

			const scopeArray = scope.split(' ');
			const configurationsSupportedFiltered = Object.keys(
				metadata.credential_configurations_supported,
			).filter(
				(confId) =>
					confId === credentialConfigurationId &&
					scopeArray.includes(metadata.credential_configurations_supported[confId].scope),
			)[0];
			if (!configurationsSupportedFiltered) {
				return err(
					CredentialRequestErrors.CredentialRequestDenied,
					'Not allowed based on the released scopes',
				);
			}

			return ok({ ...introspectionPayload, scope, sub, client_id });
		} catch {
			return err(
				CredentialRequestErrors.InternalServerError,
				'Communication with introspection endpoint failed',
			);
		}
	} catch {
		return err(
			CredentialRequestErrors.InternalServerError,
			'Could not fetch authorization server metadata',
		);
	}
}
