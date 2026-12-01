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

const log = logger.child({ module: 'VctRegistry' });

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
				log.warn({ vct }, 'Using cached VCT metadata');
				return ok(cached);
			}
			log.error({ err: e, vct }, 'VCT metadata retrieval failed');
			return err(VctResolutionErrors.NotFound);
		}
	},
};

export const vctDocumentProvider = createVctDocumentResolutionEngine([provider]);
