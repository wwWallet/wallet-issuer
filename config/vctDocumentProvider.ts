import {
	createVctDocumentResolutionEngine,
	VctDocumentProvider,
	TypeMetadata,
	VctResolutionErrors,
	ok,
	err,
} from 'wallet-common';
import { config } from './index';
import { logger } from '../src/logger';

const metadataCache = new Map<string, TypeMetadata>();

const provider: VctDocumentProvider = {
	getVctMetadataDocument: async (vct: string) => {
		try {
			const url = new URL(config.vctRegistryUrl);
			url.searchParams.append('vct', vct);
			const res = await fetch(url);
			if (!res.ok) throw new Error(`Registry returned HTTP ${res.status}`);
			const json = await res.json();
			const parsed = TypeMetadata.safeParse(json);
			if (parsed.success && parsed.data.vct === vct) metadataCache.set(vct, parsed.data);
			return ok(json as any);
		} catch (e) {
			const cached = metadataCache.get(vct);
			if (cached) {
				logger.warn('Using cached VCT metadata', { vct });
				return ok(cached);
			}
			logger.error('Error in VCT SDJWT Metadata retrieval: ' + JSON.stringify(e));
			return err(VctResolutionErrors.NotFound);
		}
	},
};

export const vctDocumentProvider = createVctDocumentResolutionEngine([provider]);
