import { readFileSync } from 'node:fs';
import type { OpenidCredentialIssuerMetadata } from 'wallet-common';
import { config } from './index';

type CredentialConfigurationsSupported =
	OpenidCredentialIssuerMetadata['credential_configurations_supported'];
const baseSupportedCredentialConfigurations = JSON.parse(
	readFileSync('config/credentials.json', 'utf8'),
) as CredentialConfigurationsSupported;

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

const supportedScopesWhitelist = new Set(config.supportedCredentialScopesWhitelist);

export const supportedCredentialConfigurations =
	filterSupportedCredentialConfigurationsByScopeWhitelist(
		baseSupportedCredentialConfigurations,
		supportedScopesWhitelist,
	);
