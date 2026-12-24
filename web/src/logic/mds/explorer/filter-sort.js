// How the explorer's filters match and its columns sort. No DOM.

import { aaguidGuid, aaguidHex } from '../../shared/aaguid.js';
import { FILTER_CONFIG } from '../constants.js';
import { isCertifiedStatus, normaliseEnumKey } from '../formatters.js';

export function normaliseSortValueInput(value) {
    if (value === undefined || value === null) {
        return '';
    }
    if (typeof value === 'number') {
        return value;
    }
    if (value instanceof Date) {
        return value.getTime();
    }

    const text = String(value).trim();
    if (!text || text === '—') {
        return '';
    }

    const numeric = Number(text);
    if (!Number.isNaN(numeric) && text !== '') {
        return numeric;
    }
    return text.toLowerCase();
}

export const SORT_NONE = 'none';
export const SORT_ASCENDING = 'asc';
export const SORT_DESCENDING = 'desc';

export const DEFAULT_SORT_KEY = 'dateUpdated';
export const DEFAULT_SORT_DIRECTION = SORT_DESCENDING;

const SORT_SEQUENCE = {
    [SORT_NONE]: SORT_ASCENDING,
    [SORT_ASCENDING]: SORT_DESCENDING,
    [SORT_DESCENDING]: SORT_NONE,
};

const SORT_SEQUENCE_OVERRIDES = {
    [DEFAULT_SORT_KEY]: {
        [SORT_NONE]: DEFAULT_SORT_DIRECTION,
        [SORT_ASCENDING]: SORT_DESCENDING,
        [SORT_DESCENDING]: SORT_ASCENDING,
    },
};

export const MDS_SORT_ACCESSORS = {
    icon: entry => {
        const name = typeof entry?.name === 'string' ? entry.name : '';
        return `${entry?.icon ? '1' : '0'}_${name}`;
    },
    name: entry => entry?.name || '',
    protocol: entry => entry?.protocol || '',
    certification: entry => entry?.certification || '',
    latestStatus: entry => entry?.latestStatus || '',
    id: entry => entry?.id || '',
    userVerification: entry => entry?.userVerification || '',
    attachment: entry => entry?.attachment || '',
    transports: entry => entry?.transports || '',
    keyProtection: entry => entry?.keyProtection || '',
    algorithms: entry => entry?.algorithms || '',
    algorithmInfo: entry => entry?.algorithmInfo || entry?.certificateAlgorithmInfo || '',
    commonName: entry => entry?.commonName || entry?.certificateCommonNames || '',
    dateUpdated: entry => {
        if (entry?.dateTooltip) {
            const timestamp = Date.parse(entry.dateTooltip);
            if (!Number.isNaN(timestamp)) {
                return timestamp;
            }
            return entry.dateTooltip;
        }
        return entry?.dateUpdated || '';
    },
};

/** @typedef {{ key: string, direction: 'none' | 'asc' | 'desc' }} ExplorerSort */

/** @returns {ExplorerSort} */
export function defaultExplorerSort() {
    return { key: DEFAULT_SORT_KEY, direction: DEFAULT_SORT_DIRECTION };
}

// The columns a filter picks a status for: each status's key, read from the
// column's text (its first part, before the descriptor).
const STATUS_COLUMNS = new Set(['certification', 'latestStatus']);

function statusKeyOf(text) {
    return normaliseEnumKey((typeof text === 'string' ? text : '').split('•')[0]);
}

// A status filter: text naming one of its options must equal the column's status,
// except "FIDO Certified", which every certified level passes; other text is found
// in the column's text or its key.
function matchesStatusFilter(text, value, options) {
    const statusKey = statusKeyOf(text);
    const canonicalQuery = normaliseEnumKey(value);
    if (canonicalQuery && options.some(option => normaliseEnumKey(option) === canonicalQuery)) {
        return canonicalQuery === 'FIDO_CERTIFIED' ? isCertifiedStatus(statusKey) : statusKey === canonicalQuery;
    }
    const query = value.toLowerCase();
    return [text, statusKey]
        .map(candidate => (typeof candidate === 'string' ? candidate : '').toLowerCase())
        .some(candidate => candidate && candidate.includes(query));
}

// The columns a filter reads: its own, unless its configuration names others.
const FILTER_COLUMNS = Object.fromEntries(FILTER_CONFIG.map(config => [config.key, config.columns]));

function filterColumns(key) {
    return FILTER_COLUMNS[key] || [key];
}

// The columns the filters in use read, for the table to mark.
/**
 * @param {Record<string, string>} filters
 * @returns {Set<string>}
 */
export function filteredExplorerColumns(filters) {
    return new Set(Object.entries(filters).filter(([, value]) => value).flatMap(([key]) => filterColumns(key)));
}

// Whether an entry passes every filter (all must). A filter is the text typed or
// picked, found ignoring case in the text of a column it reads, or the AAGUID it
// spells (undashed, in braces, base64url, …) as the ID column writes it; Certification
// and Status read as status filters, against the options each offers.
/**
 * @param {Record<string, any>} entry
 * @param {Record<string, string>} filters
 * @param {Record<string, string[]>} [optionLists]
 * @returns {boolean}
 */
export function matchesExplorerFilters(entry, filters, optionLists = {}) {
    return Object.entries(filters).every(([key, value]) => {
        if (!value) {
            return true;
        }
        if (STATUS_COLUMNS.has(key)) {
            return matchesStatusFilter(entry[key], value, optionLists[key] || []);
        }
        const aaguid = aaguidGuid(value) || aaguidGuid(aaguidHex(value));
        const queries = [value.toLowerCase(), aaguid].filter(Boolean);
        return filterColumns(key).some(column => {
            const text = (entry[column] || '').toLowerCase();
            return queries.some(query => text.includes(query));
        });
    });
}

// Ties go to the lower-cased text, then the text, then the entry's index.
export function compareExplorerSortValues(entryA, entryB, accessor) {
    const valueA = accessor(entryA);
    const valueB = accessor(entryB);

    const normalisedA = normaliseSortValueInput(valueA);
    const normalisedB = normaliseSortValueInput(valueB);

    if (normalisedA < normalisedB) {
        return -1;
    }
    if (normalisedA > normalisedB) {
        return 1;
    }

    const fallbackA = String(valueA ?? '').toLowerCase();
    const fallbackB = String(valueB ?? '').toLowerCase();
    if (fallbackA < fallbackB) {
        return -1;
    }
    if (fallbackA > fallbackB) {
        return 1;
    }

    const originalA = String(valueA ?? '');
    const originalB = String(valueB ?? '');
    if (originalA < originalB) {
        return -1;
    }
    if (originalA > originalB) {
        return 1;
    }

    const indexA = typeof entryA?.index === 'number' ? entryA.index : 0;
    const indexB = typeof entryB?.index === 'number' ? entryB.index : 0;
    return indexA - indexB;
}

// A copy of the entries in the sort's order; descending is ascending reversed.
/**
 * @template T
 * @param {T[]} entries
 * @param {ExplorerSort | null} sort
 * @returns {T[]}
 */
export function sortExplorerEntries(entries, sort) {
    if (!Array.isArray(entries)) {
        return [];
    }
    if (!sort) {
        return entries.slice();
    }

    const { key, direction } = sort;
    if (!key || direction === SORT_NONE) {
        return entries.slice();
    }

    const accessor = MDS_SORT_ACCESSORS[key];
    if (typeof accessor !== 'function') {
        return entries.slice();
    }

    const sorted = entries.slice().sort((a, b) => compareExplorerSortValues(a, b, accessor));
    if (direction === SORT_DESCENDING) {
        sorted.reverse();
    }
    return sorted;
}

export function nextExplorerSortDirection(sortKey, currentDirection) {
    const key = typeof sortKey === 'string' ? sortKey : '';
    const direction = currentDirection || SORT_NONE;
    const override = key && SORT_SEQUENCE_OVERRIDES[key];
    if (override && Object.hasOwn(override, direction)) {
        return override[direction];
    }
    return SORT_SEQUENCE[direction] || SORT_ASCENDING;
}

export function isExplorerSortKey(key) {
    return typeof key === 'string' && Boolean(key) && Object.hasOwn(MDS_SORT_ACCESSORS, key);
}

// The sort after a click on a column's sort control: another column starts from
// none; reaching none restores the default. Null for a column that does not sort.
/**
 * @param {ExplorerSort | null} sort
 * @param {string} key
 * @returns {ExplorerSort | null}
 */
export function nextExplorerSort(sort, key) {
    if (!isExplorerSortKey(key)) {
        return null;
    }
    const current = sort || defaultExplorerSort();
    const baseDirection = current.key === key ? current.direction || SORT_NONE : SORT_NONE;
    const nextDirection = nextExplorerSortDirection(key, baseDirection);
    return nextDirection === SORT_NONE ? defaultExplorerSort() : { key, direction: nextDirection };
}

// The sort a column picked by name starts with: ascending, or newest first for the
// date; the default for a column that does not sort.
/**
 * @param {string} key
 * @returns {ExplorerSort}
 */
export function firstExplorerSort(key) {
    return isExplorerSortKey(key) ? { key, direction: nextExplorerSortDirection(key, SORT_NONE) } : defaultExplorerSort();
}

// The same column, the other way round.
/**
 * @param {ExplorerSort} sort
 * @returns {ExplorerSort}
 */
export function reversedExplorerSort(sort) {
    return { key: sort.key, direction: sort.direction === SORT_DESCENDING ? SORT_ASCENDING : SORT_DESCENDING };
}

/**
 * @param {Record<string, string> | null | undefined} filters
 * @returns {number}
 */
export function countActiveExplorerFilters(filters) {
    return Object.values(filters || {}).filter(value => typeof value === 'string' && value.trim()).length;
}
