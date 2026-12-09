import { readFileSync } from 'node:fs';
import type { OpenidCredentialIssuerMetadata } from 'wallet-common';
import { config } from './index';
import { logger } from '../src/logger';

type CredentialConfigurationsSupported =
	OpenidCredentialIssuerMetadata['credential_configurations_supported'];

const credentialConfigurationsPath = 'config/credentials.json';

const loadSupportedCredentialConfigurations = (): CredentialConfigurationsSupported => {
	try {
		return JSON.parse(
			readFileSync(credentialConfigurationsPath, 'utf8'),
		) as CredentialConfigurationsSupported;
	} catch (error) {
			logger.fatal(
				{
					credentialConfigurationsPath,
					errorMessage: error instanceof Error ? error.message : 'Unknown error'
				},
				'Failed to load credential configurations'
			);
			process.exit(1);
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
