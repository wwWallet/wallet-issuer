import { defaultHttpClient, type HttpClient } from 'wallet-common';

export const metadataHttpClient: HttpClient = {
	...defaultHttpClient,
	get(url, headers, options) {
		return defaultHttpClient.get(url, headers, {
			...options,
			signal: AbortSignal.timeout(5000),
		});
	},
};
