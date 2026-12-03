import { z } from 'zod';
import {
	CredentialMetadataSchema,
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
			const parsed = TypeMetadata.safeParse(json);
			if (!parsed.success || parsed.data.vct !== vct) {
				const reason = parsed.success ? 'Registry identifier mismatch' : parsed.error.message;
				log.warn({ vct, reason }, 'Invalid VCT metadata');
				return err(VctResolutionErrors.InvalidSchema, reason);
			}
			metadataCache.set(vct, parsed.data);
			return ok(parsed.data);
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

const mdocSchema = CredentialMetadataSchema.extend({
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

export const vctDocumentProvider = { ...provider, getDoctypeMetadataDocument };
