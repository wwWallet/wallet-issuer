import { readFileSync } from 'node:fs';
import { type OpenidCredentialIssuerMetadata, VerifiableCredentialFormat } from 'wallet-common';
import { z } from 'zod';
import { config } from './index';

type CredentialConfigurationsSupported =
	OpenidCredentialIssuerMetadata['credential_configurations_supported'];

const credentialConfigurationsPath = 'config/credentials.json';

const nonBlank = z.string().regex(/\S/, 'Expected a non-blank string');
const credentialConfigurationsSchema = z.record(
	nonBlank,
	z.discriminatedUnion('format', [
		z.looseObject({
			format: z.literal(VerifiableCredentialFormat.DC_SDJWT),
			scope: nonBlank,
			vct: nonBlank,
		}),
		z.looseObject({
			format: z.literal(VerifiableCredentialFormat.MSO_MDOC),
			scope: nonBlank,
			doctype: nonBlank,
		}),
	]),
);

const loadSupportedCredentialConfigurations = (): CredentialConfigurationsSupported => {
	try {
		return credentialConfigurationsSchema.parse(
			JSON.parse(readFileSync(credentialConfigurationsPath, 'utf8')),
		);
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
		Object.entries(credentialConfigurations).filter(([, configuration]) =>
			whitelistedScopes.has(configuration.scope),
		),
	);
};

const supportedScopesWhitelist = new Set(config.supportedCredentialScopesWhitelist);

export const supportedCredentialConfigurations =
	filterSupportedCredentialConfigurationsByScopeWhitelist(
		loadSupportedCredentialConfigurations(),
		supportedScopesWhitelist,
	);
