import { ClaimMetadataEntry, TypeMetadata } from 'wallet-common';

export type DisclosureFrame = {
	_sd?: Array<string | number>;
	[key: string]: unknown;
};

const protectedClaims = new Set([
	'iss',
	'nbf',
	'exp',
	'cnf',
	'vct',
	'vct#integrity',
	'aka_vcts',
	'status',
]);

const resolvePath = (
	value: unknown,
	claim: ClaimMetadataEntry,
	index = 0,
	resolved: Array<string | number> = [],
): Array<Array<string | number>> => {
	const { path } = claim;
	if (value === undefined) {
		if (claim.mandatory) throw new Error(`Missing mandatory claim at ${JSON.stringify(resolved)}`);
		return [];
	}
	if (index === path.length) return [resolved];

	const segment = path[index];
	if (segment === null) {
		if (!Array.isArray(value)) {
			throw new Error(`Invalid Type Metadata path ${JSON.stringify(path)}: expected an array`);
		}
		return value.flatMap((item, itemIndex) =>
			resolvePath(item, claim, index + 1, [...resolved, itemIndex]),
		);
	}

	if (Array.isArray(value)) {
		if (typeof segment !== 'number') {
			throw new Error(
				`Invalid Type Metadata path ${JSON.stringify(path)}: array segment must be a number`,
			);
		}
	} else if (typeof value !== 'object' || value === null) {
		throw new Error(`Invalid Type Metadata path ${JSON.stringify(path)}: expected an object`);
	} else if (typeof segment !== 'string') {
		throw new Error(
			`Invalid Type Metadata path ${JSON.stringify(path)}: object segment must be a string`,
		);
	}
	const child = Object.hasOwn(value, segment)
		? (value as Record<string | number, unknown>)[segment]
		: undefined;
	return resolvePath(child, claim, index + 1, [...resolved, segment]);
};

const addPath = (frame: DisclosureFrame, path: Array<string | number>) => {
	let current = frame;

	for (const segment of path.slice(0, -1)) {
		const key = String(segment);
		if (!Object.prototype.hasOwnProperty.call(current, key)) {
			Object.defineProperty(current, key, {
				value: {},
				enumerable: true,
				writable: true,
			});
		}
		current = current[key] as DisclosureFrame;
	}

	const claim = path.at(-1);
	if (claim === undefined) return;
	current._sd ??= [];
	if (!current._sd.includes(claim)) current._sd.push(claim);
};

export const createDisclosureFrame = (
	payload: Record<string, unknown>,
	typeMetadata: TypeMetadata,
): DisclosureFrame => {
	const rules = new Map<string, { path: Array<string | number>; sd: ClaimMetadataEntry['sd'] }>();

	for (const claim of typeMetadata.claims ?? []) {
		const paths = resolvePath(payload, claim);
		const rootClaim = claim.path[0];
		if (typeof rootClaim === 'string' && protectedClaims.has(rootClaim)) {
			if (claim.sd === 'always') {
				throw new Error(`Protected claim '${rootClaim}' cannot be selectively disclosable`);
			}
			// Keep protected claims in plaintext when sd is allowed or omitted.
			continue;
		}
		for (const path of paths) {
			const key = JSON.stringify(path);
			const previous = rules.get(key);
			const sd = claim.sd ?? 'allowed';
			if (previous && previous.sd !== 'allowed') {
				if (sd !== 'allowed' && sd !== previous.sd) {
					throw new Error(`Conflicting disclosure rules for ${key}: always and never`);
				}
				continue;
			}
			rules.set(key, { path, sd });
		}
	}

	const frame: DisclosureFrame = {};
	for (const { path, sd } of rules.values()) {
		if (sd !== 'never') addPath(frame, path);
	}
	return frame;
};
