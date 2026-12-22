import { z } from 'zod';
import {
	createVctDocumentResolutionEngine,
	MsoMdocCredentialMetadataSchema,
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

async function fetchRegistryDocument(selector: 'vct' | 'doctype', identifier: string) {
	const url = new URL(config.vctRegistryUrl);
	url.searchParams.set(selector, identifier);
	const res = await fetch(url);
	if (!res.ok) throw new Error(`Registry returned HTTP ${res.status}`);
	return res.json();
}

const provider: VctDocumentProvider = {
	getVctMetadataDocument: async (vct: string) => {
		try {
			const json = await fetchRegistryDocument('vct', vct);
			return ok(json as TypeMetadata);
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

const mdocSchema = MsoMdocCredentialMetadataSchema.extend({
	doctype: z.string().nonempty(),
});
const mdocCache = new Map<string, z.infer<typeof mdocSchema>>();

export async function getDoctypeMetadataDocument(doctype: string) {
	try {
		const json = await fetchRegistryDocument('doctype', doctype);
		const parsed = mdocSchema.safeParse(json);
		if (!parsed.success || parsed.data.doctype !== doctype) {
			const reason = parsed.success ? 'Registry identifier mismatch' : parsed.error.message;
			log.warn({ doctype, reason }, 'Invalid mdoc metadata');
			return err(VctResolutionErrors.InvalidSchema, reason);
		}
		mdocCache.set(doctype, parsed.data);
		return ok(parsed.data);
	} catch (e) {
		const cached = mdocCache.get(doctype);
		if (cached) {
			log.warn({ doctype }, 'Using cached mdoc metadata');
			return ok(cached);
		}
		log.error({ err: e, doctype }, 'Mdoc metadata retrieval failed');
		return err(VctResolutionErrors.NotFound);
	}
}

const resolutionEngine = createVctDocumentResolutionEngine([provider]);

export const vctDocumentProvider = {
	getVctMetadataDocument: async (vct: string) => {
		const result = await resolutionEngine.getVctMetadataDocument(vct);
		if (result.ok) metadataCache.set(vct, result.value);
		return result;
	},
	getDoctypeMetadataDocument,
};
