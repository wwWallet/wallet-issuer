import { afterEach, expect, it, vi } from 'vitest';
import { vctDocumentProvider } from './vctDocumentProvider';

const { getVctMetadataDocument, getDoctypeMetadataDocument } = vctDocumentProvider;
afterEach(() => vi.unstubAllGlobals());

it('reuses the original validated VCT document until restart', async () => {
	const metadata = { vct: 'urn:test:fresh', extra: true };
	const fetch = vi.fn().mockResolvedValueOnce(Response.json(metadata));
	vi.stubGlobal('fetch', fetch);

	await getVctMetadataDocument(metadata.vct);
	expect(await getVctMetadataDocument(metadata.vct)).toEqual({ ok: true, value: metadata });
	expect(fetch).toHaveBeenCalledTimes(1);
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

it('retries after invalid VCT metadata without caching it', async () => {
	const metadata = { vct: 'urn:test:valid' };
	vi.stubGlobal(
		'fetch',
		vi
			.fn()
			.mockResolvedValueOnce(Response.json({ ...metadata, claims: 'invalid' }))
			.mockResolvedValueOnce(Response.json(metadata)),
	);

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

it('uses cached mdoc metadata when the registry request times out after 5 seconds', async () => {
	const mdoc = { doctype: 'org.example.timeout.1' };
	const fetch = vi.fn().mockResolvedValueOnce(Response.json(mdoc));
	vi.stubGlobal('fetch', fetch);
	await getDoctypeMetadataDocument(mdoc.doctype);

	const signal = AbortSignal.abort(new DOMException('Timed out', 'TimeoutError'));
	const timeout = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(signal);
	try {
		fetch.mockRejectedValue(signal.reason);
		expect(await getDoctypeMetadataDocument(mdoc.doctype)).toEqual({ ok: true, value: mdoc });
		expect(timeout).toHaveBeenCalledWith(5000);
		expect(fetch).toHaveBeenLastCalledWith(expect.any(URL), { signal });
		expect(await getDoctypeMetadataDocument('org.example.uncached.1')).toMatchObject({
			ok: false,
			error: 'not_found',
		});
	} finally {
		timeout.mockRestore();
	}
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
