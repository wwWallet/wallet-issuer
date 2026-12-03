import { OpenidCredentialIssuerMetadata, VerifiableCredentialFormat } from 'wallet-common';
import { config } from './index';

type CredentialConfigurationsSupported =
	OpenidCredentialIssuerMetadata['credential_configurations_supported'];
type LocalSupportedCredentialConfigurations = {
	supportedCredentialConfigurations?: CredentialConfigurationsSupported;
};

const loadLocalSupportedCredentialConfigurations = (): LocalSupportedCredentialConfigurations => {
	try {
		return require('./supportedCredentialConfigurations.local') as LocalSupportedCredentialConfigurations;
	} catch (error) {
		if (
			typeof error === 'object' &&
			error !== null &&
			'code' in error &&
			error.code === 'MODULE_NOT_FOUND' &&
			'message' in error &&
			typeof error.message === 'string' &&
			error.message.includes('supportedCredentialConfigurations.local')
		) {
			return {};
		}
		throw error;
	}
};

// In this object, all the cryptographic-related attributes can be ommited
// because default values will be used by the issuer module
const baseSupportedCredentialConfigurations: CredentialConfigurationsSupported = {
	'urn:eudi:pid:1:dc': {
		scope: 'pid:sd_jwt_dc',
		vct: 'urn:eudi:pid:1',
		format: VerifiableCredentialFormat.DC_SDJWT,

		// define proof_types_supported only to require attestations
		proof_types_supported: {
			attestation: {
				key_attestations_required: {},
			} as any, // force 'any' to avoid re-defining other elements of "proof_types_supported"
		},
	},
	'eu.europa.ec.eudi.pid.1': {
		scope: 'pid:mso_mdoc',
		doctype: 'eu.europa.ec.eudi.pid.1',
		format: VerifiableCredentialFormat.MSO_MDOC,
	},
	'urn:credential:diploma': {
		scope: 'diploma',
		vct: 'urn:credential:diploma',
		format: VerifiableCredentialFormat.DC_SDJWT,
	},
	'urn:eudi:ehic:1': {
		scope: 'ehic',
		vct: 'urn:eudi:ehic:1',
		format: VerifiableCredentialFormat.DC_SDJWT,
	},
	'urn:eu.europa.ec.eudi:por:1': {
		scope: 'por:sd_jwt_vc',
		vct: 'urn:eu.europa.ec.eudi:por:1',
		format: VerifiableCredentialFormat.DC_SDJWT,
	},
};

const localSupportedCredentialConfigurations = loadLocalSupportedCredentialConfigurations();

const filterSupportedCredentialConfigurationsByScopeWhitelist = (
	credentialConfigurations: CredentialConfigurationsSupported,
	whitelistedScopes: ReadonlySet<string>,
): CredentialConfigurationsSupported => {
	return Object.fromEntries(
		Object.entries(credentialConfigurations).filter(([, configuration]) => {
			return typeof configuration.scope === 'string' && whitelistedScopes.has(configuration.scope);
		}),
	);
};

const allSupportedCredentialConfigurations: CredentialConfigurationsSupported = {
	...baseSupportedCredentialConfigurations,
	...(localSupportedCredentialConfigurations.supportedCredentialConfigurations ?? {}),
};

const supportedScopesWhitelist = new Set(config.supportedCredentialScopesWhitelist);

export const supportedCredentialConfigurations =
	filterSupportedCredentialConfigurationsByScopeWhitelist(
		allSupportedCredentialConfigurations,
		supportedScopesWhitelist,
	);
