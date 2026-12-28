import { readFileSync } from 'node:fs';
import type { OpenidCredentialIssuerMetadata } from 'wallet-common';
import { config } from './index';

type CredentialConfigurationsSupported =
	OpenidCredentialIssuerMetadata['credential_configurations_supported'];

const credentialConfigurationsPath = 'config/credentials.json';

const loadSupportedCredentialConfigurations = (): CredentialConfigurationsSupported => {
	try {
		return JSON.parse(
			readFileSync(credentialConfigurationsPath, 'utf8'),
		) as CredentialConfigurationsSupported;
	} catch (cause) {
		throw new Error(
			`Failed to load credential configurations from ${credentialConfigurationsPath}`,
			{ cause },
		);
	}
};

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
		loadSupportedCredentialConfigurations(),
		supportedScopesWhitelist,
	);
