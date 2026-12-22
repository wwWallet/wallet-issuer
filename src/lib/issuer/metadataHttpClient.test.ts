import { expect, it, vi } from 'vitest';
import { getSdJwtVcMetadata, ok } from 'wallet-common';
import { metadataHttpClient } from './metadataHttpClient';

it('falls back to the registry when the direct VCT request times out', async () => {
	const vct = 'https://example.invalid/course';
	const getVctMetadataDocument = vi.fn(async () => ok({ vct }));
	const timeout = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(AbortSignal.abort());
	try {
		const result = await getSdJwtVcMetadata(
			{ getVctMetadataDocument },
			crypto.subtle,
			metadataHttpClient,
			vct,
			undefined,
		);
		expect(timeout).toHaveBeenCalledWith(5000);
		expect(getVctMetadataDocument).toHaveBeenCalledWith(vct);
		expect(result).toMatchObject({ credentialMetadata: { vct } });
	} finally {
		timeout.mockRestore();
	}
});
