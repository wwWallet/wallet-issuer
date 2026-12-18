import { metadataHttpClient } from './metadataHttpClient';
import type { getDoctypeMetadataDocument } from '../../../config/vctDocumentProvider';
import { JWK } from 'jose';
import { ProofTypeSupported } from './types/ProofTypeSupported';
import { CredentialSigner } from './CredentialSigner';
import {
	CredentialOfferCreateSuccess,
	IssueCredentialRequestOptions,
	IssueCredentialResponse,
	PlainIssueCredentialResponse,
} from './IssuerOpenID4VCITypes';
import { State } from './State';
import { FindAccount } from './Account/FindAccount';
import {
	GenericStore,
	convertSdjwtvcToOpenid4vciClaims,
	getSdJwtVcMetadata,
	CredentialConfigurationSupported,
	CredentialOffer,
	OpenidCredentialIssuerMetadata,
	OpenidCredentialIssuerMetadataSchema,
	ResponseMessage,
	convertSdjwtvcToOpenid4vciDisplay,
	toBase64Url,
	generateRandomIdentifier,
	VctDocumentProvider,
	VerifiableCredentialFormat,
	PreAuthorizedCodeGrant,
	AuthorizationCodeGrant,
	GrantType,
	Grants,
	TxCode,
} from 'wallet-common';
import { CredentialRequestErrors } from './CredentialRequest/CredentialRequestError';
import { handleEncryptedCredentialRequest } from './CredentialRequest/handleEncryptedCredentialRequest';
import { createMemorySecretManager } from './MemorySecretManager';
import { handleCredentialIdentifierCredentialRequest } from './CredentialRequest/handleCredentialIdentifierCredentialRequest';
import { validateAccessToken } from './AccessToken/validateAccessToken';
import { verifyProofsWrapper } from './CredentialRequest/Proof/verifyProof';
import { signCredentials } from './signCredentials';
import { sendCredentialResponse } from './CredentialRequest/sendCredentialResponse';
import { sendError } from './sendError';
import { buildMetadata } from './buildMetadata';
import { CredentialRequestHelper } from './CredentialRequestHelper';
import { config } from '../../../config';
import { generateNumericPin } from '../../util/generateTxCode';
import { ConsumableStore, DataStore } from '../../store/DataStore';
import { logger } from '../../logger';
import { dataStoreClient } from '../../store/dataStoreClient';

export interface PreAuthorizedCodeStoreItem extends PreAuthorizedCodeGrant {
	exp?: number;
	tx_value?: string | number;
	credential_configuration_ids?: string[];
	account_id?: string;
	scope?: string;
}

export type CredentialIssuerCreateOptions = {
	authorizationServerUrl: string;
	batchCredentialIssuanceBatchSize?: number;
	stateStore?: GenericStore<string, State>;
	stateByTransactionIdStore?: GenericStore<string, string>;
	credentialOfferStore?: ConsumableStore<string, CredentialOffer>;
	preAuthorizedCodeStore?: ConsumableStore<string, PreAuthorizedCodeStoreItem>;

	secret: string; // used for HS512 JWT signatures when issuing nonce values

	credentialRequestHelper: CredentialRequestHelper;
	clockTolerance: number;
	nonceExpirationTime?: string; // ex. '10s' for 10 seconds. Follows the same format as the JOSE library
	getAllTrustedPemCertificates: () => Promise<string[]>;
	findAccount: FindAccount;
	credentialSigner: CredentialSigner;
	proofTypesSupported: ProofTypeSupported[];
	credentialRequestEncryption?: {
		encryptionRequired: boolean;
		keypair: {
			alg: string;
			publicKeyJwk: JWK;
			privateKeyJwk: JWK;
		};
	};
	credentialResponseEncryption?: {
		encryptionRequired: boolean;
	};
	requireKeyBindingInCredentialConfigurationIds: string[];
	x5c: string[];
	introspectionEndpointBasicAuthString: string;
	display?: OpenidCredentialIssuerMetadata['display'];
	vctDocumentProvider?: VctDocumentProvider & {
		getDoctypeMetadataDocument?: typeof getDoctypeMetadataDocument;
	};
	deferredCredentialResponseInterval?: number;
};

type JWTVCIssuerMetadata = {
	issuer: string;
	jwks?: {
		keys: JWK[];
	};
};

export interface IssuerOpenID4VCI {
	generateCredentialOffer(credentialOfferCreateOptions: {
		credentialConfigurationId: string;
		grant_type?: GrantType.AUTHORIZATION_CODE | GrantType.PRE_AUTHORIZED_CODE;
		issuerState?: string;
		accountId?: string;
		scope?: string;
	}): Promise<CredentialOfferCreateSuccess>;

	getCredentialOffer(credentialOfferId: string, revoke: boolean): Promise<CredentialOffer | null>;

	registerSupportedCredentialConfiguration(
		credentialConfigurationId: string,
		credConf: CredentialConfigurationSupported,
	): void;

	getMetadata(): Promise<{
		metadata: OpenidCredentialIssuerMetadata;
		jwtVcIssuerMetadata: JWTVCIssuerMetadata;
	}>;
	issueNonce(): Promise<ResponseMessage>;

	issueCredential(
		issueCredentialOptions: IssueCredentialRequestOptions,
	): Promise<IssueCredentialResponse>;

	preAuthorizedCodeStore: ConsumableStore<string, PreAuthorizedCodeStoreItem>;
}

export async function retrieveCredentialOffer(
	credentialOfferStore: ConsumableStore<string, CredentialOffer>,
	credentialOfferId: string,
	revoke: boolean,
): Promise<CredentialOffer | null> {
	const offer = revoke
		? await credentialOfferStore.consume(credentialOfferId)
		: await credentialOfferStore.get(credentialOfferId);
	return offer ?? null;
}

/**
 *
 * @param url the Credential Issuer Identifier according to OpenID4VCI 1.0 spec
 * @param credentialIssuerCreateOptions
 * @returns
 */
export function createIssuerOpenID4VCI(
	url: string,
	credentialIssuerCreateOptions: CredentialIssuerCreateOptions,
): IssuerOpenID4VCI {
	const encoder = new TextEncoder();

	const deferredCredentialResponseInterval =
		credentialIssuerCreateOptions.deferredCredentialResponseInterval ?? 60;

	const store =
		credentialIssuerCreateOptions.stateStore ??
		new DataStore(dataStoreClient, 'credentialIssuerState');
	const stateByTransactionIdStore =
		credentialIssuerCreateOptions.stateByTransactionIdStore ??
		new DataStore<string>(dataStoreClient, 'credentialIssuerStateByTransactionId');
	const credentialOfferStore =
		credentialIssuerCreateOptions.credentialOfferStore ??
		new DataStore<CredentialOffer>(dataStoreClient, 'credentialOffer');
	const preAuthorizedCodeStore =
		credentialIssuerCreateOptions.preAuthorizedCodeStore ??
		new DataStore<PreAuthorizedCodeStoreItem>(dataStoreClient, 'preAuthorizedCode');
	const secretManager = createMemorySecretManager(
		credentialIssuerCreateOptions.secret,
		credentialIssuerCreateOptions.clockTolerance,
		credentialIssuerCreateOptions.nonceExpirationTime,
	);

	if (
		credentialIssuerCreateOptions?.credentialRequestEncryption?.keypair?.publicKeyJwk !==
			undefined &&
		!('kid' in credentialIssuerCreateOptions.credentialRequestEncryption.keypair.publicKeyJwk)
	) {
		throw new Error(
			"Could not create issuer because 'kid' is missing from credentialIssuerCreateOptions.credentialRequestEncryption?.publicKeyJwk",
		);
	}

	const metadata = buildMetadata(url, credentialIssuerCreateOptions);
	const jwtVcIssuerMetadata: JWTVCIssuerMetadata = {
		issuer: url,
	};

	let metadataLoaded = false;

	const loadMetadata = async () => {
		if (metadataLoaded) {
			return;
		}
		for (const [confId, conf] of Object.entries(metadata.credential_configurations_supported)) {
			if (conf.format === VerifiableCredentialFormat.MSO_MDOC) {
				const provider = credentialIssuerCreateOptions.vctDocumentProvider;
				const doc = await provider?.getDoctypeMetadataDocument?.(conf.doctype);
				if (doc?.ok) {
					const { claims, display } = doc.value;
					if (claims || display) conf.credential_metadata = { claims, display };
				}
				continue;
			}
			if (
				conf.format === VerifiableCredentialFormat.DC_SDJWT ||
				conf.format === VerifiableCredentialFormat.VC_SDJWT
			) {
				const vct = conf.vct;
				if (credentialIssuerCreateOptions.vctDocumentProvider) {
					const result = await getSdJwtVcMetadata(
						credentialIssuerCreateOptions.vctDocumentProvider,
						crypto.subtle,
						metadataHttpClient,
						vct,
						undefined,
					);
					if ('credentialMetadata' in result && result.credentialMetadata) {
						const { claims, display } = result.credentialMetadata;
						const convertedDisplay = convertSdjwtvcToOpenid4vciDisplay(display);
						let convertedClaims;
						try {
							convertedClaims = convertSdjwtvcToOpenid4vciClaims(claims);
						} catch (err) {
							logger.warn({ err, confId, vct }, 'Skipping invalid SD-JWT claims');
						}
						if (convertedDisplay || convertedClaims) {
							conf.credential_metadata ??= {};
							if (convertedDisplay) conf.credential_metadata.display = convertedDisplay;
							if (convertedClaims) conf.credential_metadata.claims = convertedClaims;
						}
					}
				}
			}
		}

		const signer = credentialIssuerCreateOptions.credentialSigner.signer();
		const publicKeyJwk = await credentialIssuerCreateOptions.credentialSigner.getPublicKeyJwk();
		const [header, payload] = [
			encoder.encode(
				JSON.stringify({
					alg: publicKeyJwk.alg as string,
					x5c: credentialIssuerCreateOptions.x5c,
					typ: 'openidvci-issuer-metadata+jwt',
				}),
			),
			encoder.encode(
				JSON.stringify({ ...metadata, iat: Math.floor(new Date().getTime() / 1000), sub: url }),
			),
		];
		const data = `${toBase64Url(header)}.${toBase64Url(payload)}`;
		const signature = await signer(data);
		metadata.signed_metadata = `${data}.${signature}`;
		OpenidCredentialIssuerMetadataSchema.parse(metadata);

		const issuerPublicKeyJwk =
			await credentialIssuerCreateOptions.credentialSigner.getPublicKeyJwk();
		jwtVcIssuerMetadata.jwks = {
			keys: [issuerPublicKeyJwk],
		};
		metadataLoaded = true;
	};

	return {
		generateCredentialOffer: async (credentialOfferCreateOptions: {
			credentialConfigurationId: string;
			grant_type?: GrantType.AUTHORIZATION_CODE | GrantType.PRE_AUTHORIZED_CODE;
			issuerState?: string;
			accountId?: string;
			scope?: string;
		}): Promise<CredentialOfferCreateSuccess> => {
			let grants: Grants;
			let tx_value;

			if (credentialOfferCreateOptions.grant_type === GrantType.AUTHORIZATION_CODE) {
				const authorizationCodeGrant: AuthorizationCodeGrant = {};
				if (credentialOfferCreateOptions.issuerState) {
					authorizationCodeGrant.issuer_state = credentialOfferCreateOptions.issuerState;
				}
				grants = { authorization_code: authorizationCodeGrant };
			} else if (credentialOfferCreateOptions.grant_type === GrantType.PRE_AUTHORIZED_CODE) {
				const preAuthorizedCode = generateRandomIdentifier(18);

				let preAuthorizedCodeStoreItem: PreAuthorizedCodeStoreItem = {
					'pre-authorized_code': preAuthorizedCode,
					credential_configuration_ids: [credentialOfferCreateOptions.credentialConfigurationId],
					account_id: credentialOfferCreateOptions.accountId,
					exp: Date.now() + config.preAuthorizedCodeGrantTtlMs,
					scope: credentialOfferCreateOptions.scope,
				};

				if (config.preAuthorizedCodeTxCodeLength > 0) {
					const length = config.preAuthorizedCodeTxCodeLength ?? 4;
					tx_value = generateNumericPin(length);

					const txCodeObject: TxCode = {
						input_mode: 'numeric',
						length: length,
					};

					preAuthorizedCodeStoreItem = {
						...preAuthorizedCodeStoreItem,
						tx_code: txCodeObject,
						tx_value,
					};

					grants = {
						'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
							'pre-authorized_code': preAuthorizedCode,
							tx_code: txCodeObject,
						},
					};
				} else {
					grants = {
						'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
							'pre-authorized_code': preAuthorizedCode,
						},
					};
				}

				await preAuthorizedCodeStore.set(preAuthorizedCode, preAuthorizedCodeStoreItem);
			} else {
				grants = {};
			}

			const credentialOffer: CredentialOffer = {
				credential_issuer: url,
				credential_configuration_ids: [credentialOfferCreateOptions.credentialConfigurationId],
				grants,
			};
			const id = generateRandomIdentifier(18);
			await credentialOfferStore.set(id, credentialOffer, config.credentialOfferTtlMs);
			const container = new URL('openid-credential-offer://');
			container.searchParams.append('credential_offer_uri', url + '/credential-offer/' + id);

			return {
				credentialOfferId: id,
				credentialOfferWithReference: container,
				txCode: tx_value,
			};
		},

		getCredentialOffer: async (
			credentialOfferId: string,
			revoke: boolean = false,
		): Promise<CredentialOffer | null> => {
			return retrieveCredentialOffer(credentialOfferStore, credentialOfferId, revoke);
		},

		issueNonce: async () => {
			return {
				headers: {
					'Content-Type': 'application/json',
				},
				data: { c_nonce: await secretManager.secretSigner({}) },
				status: 200,
			};
		},

		registerSupportedCredentialConfiguration: (credentialConfigurationId, credConf) => {
			metadata.credential_configurations_supported[credentialConfigurationId] = {
				...credConf,
				proof_types_supported: {
					...credConf.proof_types_supported,
					jwt: {
						proof_signing_alg_values_supported: ['ES256'],
					},
					attestation: credConf.proof_types_supported?.attestation?.key_attestations_required
						? {
								proof_signing_alg_values_supported: ['ES256'],
								key_attestations_required: {},
							}
						: undefined,
				},
			};
		},

		getMetadata: async () => {
			await loadMetadata();
			return { metadata, jwtVcIssuerMetadata };
		},

		issueCredential: async (issueCredentialOpts): Promise<IssueCredentialResponse> => {
			// decrypt credential request if received as encrypted
			const issueCredentialOptionsResult = await handleEncryptedCredentialRequest(
				metadata,
				issueCredentialOpts,
				credentialIssuerCreateOptions.credentialRequestEncryption,
			);
			if (!issueCredentialOptionsResult.ok) {
				return sendError(
					issueCredentialOptionsResult.error,
					issueCredentialOptionsResult.error_description,
				);
			}
			const issueCredentialOptions = issueCredentialOptionsResult.value;

			const response = await handleCredentialIdentifierCredentialRequest(issueCredentialOptions);
			if (response !== undefined) {
				return response as IssueCredentialResponse;
			}

			const result = await (async () => {
				if ('credential_configuration_id' in issueCredentialOptions.request.data) {
					return {
						state: null,
						credential_configuration_id:
							issueCredentialOptions.request.data.credential_configuration_id,
					};
				} else if ('transaction_id' in issueCredentialOptions.request.data) {
					const transaction_id = issueCredentialOptions.request.data.transaction_id;
					const stateId = await stateByTransactionIdStore.get(transaction_id);
					const s = stateId ? await store.get(stateId) : undefined;
					if (s && s.credentialConfigurationId) {
						return { state: s, credential_configuration_id: s.credentialConfigurationId };
					}
				}
				return { state: null, credential_configuration_id: null };
			})();
			const { credential_configuration_id } = result;
			let { state } = result;

			if (credential_configuration_id === null) {
				return sendError(
					CredentialRequestErrors.InvalidRequest,
					'No credential configuration is defined in the request',
				);
			}

			// access token validation
			const accessTokenValidationResult = await validateAccessToken(
				credential_configuration_id,
				metadata,
				issueCredentialOptions,
				credentialIssuerCreateOptions,
			);

			if (!accessTokenValidationResult.ok) {
				return sendError(
					accessTokenValidationResult.error,
					accessTokenValidationResult.error_description,
				);
			}

			const { sub, client_id, scope } = accessTokenValidationResult.value;
			if (!state) {
				const stateId = generateRandomIdentifier(12);
				const newState = {
					id: stateId,
					sub: sub,
					clientId: client_id,
					attestedKeys: null,
					scope: scope,
					transactionId: null,
					iso_datetime_created: new Date().toISOString(),
				} as State;
				state = newState;
				await store.set(stateId, state);
			}

			// account resolution
			const account = await credentialIssuerCreateOptions.findAccount(
				{
					method: 'POST',
					url: '/credential',
					credentialRequestHelper: credentialIssuerCreateOptions.credentialRequestHelper,
					request: {
						client: { cliendId: client_id },
						transactionId: state.transactionId,
						introspectionResponse: accessTokenValidationResult.value,
					},
				},
				sub,
				'',
			);

			if (account === undefined) {
				return sendError(CredentialRequestErrors.CredentialRequestDenied, 'Not allowed');
			}

			if (
				'transaction_id' in issueCredentialOptions.request.data &&
				state !== null &&
				state.attestedKeys !== null
			) {
				const claimsFutureResult = account?.claims ? await account?.claims('issue', scope) : null;
				if (claimsFutureResult === null) {
					return sendError(
						CredentialRequestErrors.CredentialRequestDenied,
						'Could not retrieve claims for this account',
					);
				}
				if (!claimsFutureResult.ok) {
					return sendError(claimsFutureResult.error, claimsFutureResult.error_description);
				}

				if (claimsFutureResult.value.status === 'pending') {
					const responseOpts: PlainIssueCredentialResponse = {
						status: 202,
						headers: { 'content-type': 'application/json' },
						data: {
							transaction_id: claimsFutureResult.value.transaction_id,
							interval: deferredCredentialResponseInterval,
						},
					};
					const send = await sendCredentialResponse(
						metadata,
						issueCredentialOptions,
						responseOpts,
						credentialIssuerCreateOptions,
					);
					if (!send.ok) {
						return sendError(send.error, send.error_description);
					}
					return send.value;
				} else if (claimsFutureResult.value.status === 'rejected') {
					return sendError(
						CredentialRequestErrors.CredentialRequestDenied,
						'Claims could not be retrieved becuase the request is rejected by the Credential Issuer',
					);
				} else if (claimsFutureResult.value.status === 'resolved') {
					const credentialsBindingResult = await signCredentials(
						credential_configuration_id,
						metadata,
						claimsFutureResult.value.data.claims,
						state.attestedKeys,
						issueCredentialOptions,
						credentialIssuerCreateOptions,
					);
					if (!credentialsBindingResult.ok) {
						return sendError(
							credentialsBindingResult.error,
							credentialsBindingResult.error_description,
						);
					}
					const credentials = credentialsBindingResult.value;
					const responseOpts: PlainIssueCredentialResponse = {
						status: 200,
						headers: { 'content-type': 'application/json' },
						data: { credentials: credentials.map((credential: string) => ({ credential })) },
					};
					const send = await sendCredentialResponse(
						metadata,
						issueCredentialOptions,
						responseOpts,
						credentialIssuerCreateOptions,
					);
					if (!send.ok) {
						return sendError(send.error, send.error_description);
					}
					return send.value;
				}
			}

			if (
				!('proofs' in issueCredentialOptions.request.data) &&
				credentialIssuerCreateOptions.requireKeyBindingInCredentialConfigurationIds.includes(
					credential_configuration_id,
				)
			) {
				// check if key-binding is required and no proofs provided

				return sendError(
					CredentialRequestErrors.CredentialRequestDenied,
					`Credetial configuration id '${credential_configuration_id}' can only be issued with key-binding.`,
				);
			}

			// 'proofs' validation
			if (
				'proofs' in issueCredentialOptions.request.data &&
				issueCredentialOptions.request.data.proofs !== undefined
			) {
				const proofsVerificationResult = await verifyProofsWrapper(
					issueCredentialOptions.request.data.proofs,
					{
						clockTolerance: credentialIssuerCreateOptions.clockTolerance,
						getAllTrustedPemCertificates:
							credentialIssuerCreateOptions.getAllTrustedPemCertificates,
						requiredVerificationMechanisms: ['x5c'],
						credentialIssuerIdentifier: url,
					},
				);

				if (!proofsVerificationResult.ok) {
					return sendError(
						proofsVerificationResult.error,
						proofsVerificationResult.error_description,
					);
				}
				const { attested_keys } = proofsVerificationResult.value;
				const claimsFutureResult = account?.claims ? await account?.claims('issue', scope) : null;
				if (claimsFutureResult === null) {
					return sendError(
						CredentialRequestErrors.CredentialRequestDenied,
						'Could not retrieve claims for this account',
					);
				}
				if (!claimsFutureResult.ok) {
					return sendError(claimsFutureResult.error, claimsFutureResult.error_description);
				}
				// update credential_configuration_id from request and (attestedKeys, transactionid) from claimsFuture
				state.attestedKeys = attested_keys;
				state.transactionId = claimsFutureResult.value.transaction_id;
				state.credentialConfigurationId = credential_configuration_id;
				await store.set(state.id, state);
				await stateByTransactionIdStore.set(claimsFutureResult.value.transaction_id, state.id);

				if (claimsFutureResult.value.status === 'pending') {
					// if not resolved then respond with transaction_id
					const responseOpts: PlainIssueCredentialResponse = {
						status: 202,
						headers: { 'content-type': 'application/json' },
						data: {
							transaction_id: claimsFutureResult.value.transaction_id,
							interval: deferredCredentialResponseInterval,
						},
					};
					const send = await sendCredentialResponse(
						metadata,
						issueCredentialOptions,
						responseOpts,
						credentialIssuerCreateOptions,
					);
					if (!send.ok) {
						return sendError(send.error, send.error_description);
					}
					return send.value;
				}
				if (claimsFutureResult.value.status === 'rejected') {
					return sendError(
						CredentialRequestErrors.CredentialRequestDenied,
						'Claims could not be retrieved becuase the request is rejected by the Credential Issuer',
					);
				}

				const credentialsBindingResult = await signCredentials(
					credential_configuration_id,
					metadata,
					claimsFutureResult.value.data.claims,
					attested_keys,
					issueCredentialOptions,
					credentialIssuerCreateOptions,
				);
				if (!credentialsBindingResult.ok) {
					return sendError(
						credentialsBindingResult.error,
						credentialsBindingResult.error_description,
					);
				}
				const credentials = credentialsBindingResult.value;
				const responseOpts: PlainIssueCredentialResponse = {
					status: 200,
					headers: { 'content-type': 'application/json' },
					data: { credentials: credentials.map((credential: string) => ({ credential })) },
				};
				const send = await sendCredentialResponse(
					metadata,
					issueCredentialOptions,
					responseOpts,
					credentialIssuerCreateOptions,
				);
				if (!send.ok) {
					return sendError(send.error, send.error_description);
				}
				return send.value;
			}

			// check if proofs where not provided for a credential configuration id that exists in the requireKeyBindingInCredentialConfigurationIds array
			if (
				!('proofs' in issueCredentialOptions.request.data) &&
				credentialIssuerCreateOptions.requireKeyBindingInCredentialConfigurationIds.includes(
					credential_configuration_id,
				)
			) {
				return sendError(
					CredentialRequestErrors.InvalidRequest,
					'The specific credential configuration requires key-binding',
				);
			}
			return sendError(
				CredentialRequestErrors.InvalidRequest,
				'No credential configuration is defined in the request',
			);
		},

		preAuthorizedCodeStore: preAuthorizedCodeStore,
	};
}
