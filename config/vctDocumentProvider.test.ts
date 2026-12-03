import { afterEach, expect, it, vi } from 'vitest';
import { vctDocumentProvider } from './vctDocumentProvider';

const { getVctMetadataDocument, getDoctypeMetadataDocument } = vctDocumentProvider;
afterEach(() => vi.unstubAllGlobals());

it('returns fresh registry metadata on each successful GET', async () => {
	const metadata = { vct: 'urn:test:fresh', name: 'Original' };
	const updated = { ...metadata, name: 'Updated' };
	vi.stubGlobal(
		'fetch',
		vi
			.fn()
			.mockResolvedValueOnce(Response.json(metadata))
			.mockResolvedValueOnce(Response.json(updated)),
	);

	expect(await getVctMetadataDocument(metadata.vct)).toEqual({ ok: true, value: metadata });
	expect(await getVctMetadataDocument(metadata.vct)).toEqual({ ok: true, value: updated });
});

it('uses the requested VCT’s cached metadata during a registry outage', async () => {
	const metadata = { vct: 'urn:test:cached' };
	vi.stubGlobal(
		'fetch',
		vi
			.fn()
			.mockResolvedValueOnce(Response.json(metadata))
			.mockResolvedValue(new Response(null, { status: 503 })),
	);

	await getVctMetadataDocument(metadata.vct);
	expect(await getVctMetadataDocument(metadata.vct)).toEqual({ ok: true, value: metadata });
	expect(await getVctMetadataDocument('urn:test:uncached')).toEqual({
		ok: false,
		error: 'not_found',
	});
});

it('keeps the last valid document when a refresh returns invalid metadata', async () => {
	const metadata = { vct: 'urn:test:valid' };
	vi.stubGlobal(
		'fetch',
		vi
			.fn()
			.mockResolvedValueOnce(Response.json(metadata))
			.mockResolvedValueOnce(Response.json({ ...metadata, claims: 'invalid' }))
			.mockRejectedValueOnce(new Error('offline')),
	);

	await getVctMetadataDocument(metadata.vct);
	expect(await getVctMetadataDocument(metadata.vct)).toMatchObject({
		ok: false,
		error: 'invalid_schema',
	});
	expect(await getVctMetadataDocument(metadata.vct)).toEqual({ ok: true, value: metadata });
});

it('keeps independent VCT and doctype caches for the same identifier', async () => {
	const identifier = 'urn:test:shared';
	const vct = { vct: identifier };
	const mdoc = { doctype: identifier };
	vi.stubGlobal(
		'fetch',
		vi
			.fn()
			.mockResolvedValueOnce(Response.json(vct))
			.mockResolvedValueOnce(Response.json(mdoc))
			.mockRejectedValue(new Error('offline')),
	);

	await getVctMetadataDocument(identifier);
	await getDoctypeMetadataDocument(identifier);
	expect(await getDoctypeMetadataDocument(identifier)).toEqual({ ok: true, value: mdoc });
	expect(await getVctMetadataDocument(identifier)).toEqual({ ok: true, value: vct });
});

it('rejects a valid VCT document for a different identifier', async () => {
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ vct: 'urn:test:other' })));
	expect(await getVctMetadataDocument('urn:test:requested')).toMatchObject({
		ok: false,
		error: 'invalid_schema',
	});
});

it.each([
	['wrong doctype', { doctype: 'other' }],
	['invalid claim path', { doctype: 'test', claims: [{ path: [] }] }],
])('rejects an mdoc document with %s', async (_, document) => {
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(document)));
	expect(await getDoctypeMetadataDocument('test')).toMatchObject({
		ok: false,
		error: 'invalid_schema',
	});
});
