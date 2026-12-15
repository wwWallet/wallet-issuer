import { OpenidCredentialIssuerMetadata } from 'wallet-common';
import { CredentialIssuerCreateOptions } from './IssuerOpenID4VCI';

export function buildMetadata(
	url: string,
	credentialIssuerCreateOptions: CredentialIssuerCreateOptions,
): OpenidCredentialIssuerMetadata {
	const batchSize = credentialIssuerCreateOptions.batchCredentialIssuanceBatchSize;
	if (batchSize !== undefined && (!Number.isInteger(batchSize) || batchSize < 1)) {
		throw new Error('batchCredentialIssuanceBatchSize must be a positive integer');
	}

	return {
		credential_issuer: url,
		authorization_servers: [credentialIssuerCreateOptions.authorizationServerUrl],
		credential_endpoint: url + '/credential',
		deferred_credential_endpoint: url + '/deferred-credential',
		nonce_endpoint: url + '/nonce',
		batch_credential_issuance:
			batchSize !== undefined && batchSize >= 2 ? { batch_size: batchSize } : undefined,
		credential_configurations_supported: {},
		credential_request_encryption: credentialIssuerCreateOptions.credentialRequestEncryption
			? {
					encryption_required:
						credentialIssuerCreateOptions.credentialRequestEncryption?.encryptionRequired ?? false,
					enc_values_supported: ['A256GCM'],
					jwks: {
						keys: [
							{
								...credentialIssuerCreateOptions.credentialRequestEncryption.keypair.publicKeyJwk,
								kid: credentialIssuerCreateOptions.credentialRequestEncryption.keypair.publicKeyJwk
									.kid,
								alg: credentialIssuerCreateOptions.credentialRequestEncryption.keypair.alg,
								use: 'enc',
							},
						],
					},
				}
			: undefined,
		credential_response_encryption: credentialIssuerCreateOptions.credentialResponseEncryption
			? {
					encryption_required:
						credentialIssuerCreateOptions.credentialResponseEncryption.encryptionRequired ?? false,
					enc_values_supported: ['A256GCM'],
					alg_values_supported: ['ECDH-ES'],
				}
			: undefined,
		display: credentialIssuerCreateOptions.display
			? credentialIssuerCreateOptions.display
			: [{ locale: 'en-US', name: 'wwWallet Issuer' }],
	} as OpenidCredentialIssuerMetadata;
}
