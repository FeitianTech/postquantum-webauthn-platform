import { describe, expect, it } from 'vitest';

import {
  compareExplorerSortValues,
  countActiveExplorerFilters,
  DEFAULT_SORT_DIRECTION,
  DEFAULT_SORT_KEY,
  defaultExplorerSort,
  filteredExplorerColumns,
  firstExplorerSort,
  isExplorerSortKey,
  matchesExplorerFilters,
  MDS_SORT_ACCESSORS,
  nextExplorerSort,
  nextExplorerSortDirection,
  normaliseSortValueInput,
  reversedExplorerSort,
  sortExplorerEntries,
} from './filter-sort.js';

const STATUS_OPTIONS = ['FIDO Certified', 'FIDO Certified L1', 'FIDO Certified L2', 'Not FIDO Certified', 'Revoked'];
const OPTION_LISTS = { certification: STATUS_OPTIONS, latestStatus: STATUS_OPTIONS };

const L1 = { name: 'Key L1', certification: 'FIDO Certified L1 • Key • (FIDO2)', latestStatus: 'FIDO Certified L1' };
const L2 = { name: 'Key L2', certification: 'FIDO Certified L2', latestStatus: 'FIDO Certified L2' };
const NOT = { name: 'Plain', certification: 'Not FIDO Certified', latestStatus: 'Not FIDO Certified' };
const PLAIN = { name: 'Certified', certification: 'FIDO Certified • Old', latestStatus: 'FIDO Certified' };
const ODD = { name: 'Odd', certification: 'FIDO CertifiedX', latestStatus: 'FIDO CertifiedX' };

describe('sort order', () => {
  it('names the directions and the default', () => {
    expect(defaultExplorerSort()).toEqual({ key: DEFAULT_SORT_KEY, direction: DEFAULT_SORT_DIRECTION });
    expect(defaultExplorerSort()).toEqual({ key: 'dateUpdated', direction: 'desc' });
  });

  it('reads each column the way it sorts', () => {
    const entry = {
      icon: 'data:image/png;base64,AA',
      name: 'Name',
      protocol: 'FIDO2',
      certification: 'C',
      latestStatus: 'S',
      id: 'I',
      userVerification: 'U',
      attachment: 'A',
      transports: 'T',
      keyProtection: 'K',
      algorithms: 'G',
      algorithmInfo: 'AI',
      commonName: 'CN',
      dateTooltip: '2023-09-18',
    };
    expect(MDS_SORT_ACCESSORS.icon(entry)).toBe('1_Name');
    expect(MDS_SORT_ACCESSORS.icon({ name: 7 })).toBe('0_');
    expect(Object.keys(MDS_SORT_ACCESSORS).filter(key => !['icon', 'dateUpdated'].includes(key))
      .map(key => MDS_SORT_ACCESSORS[key](entry))).toEqual(['Name', 'FIDO2', 'C', 'S', 'I', 'U', 'A', 'T', 'K', 'G', 'AI', 'CN']);
    expect(MDS_SORT_ACCESSORS.dateUpdated(entry)).toBe(Date.parse('2023-09-18'));
    expect(MDS_SORT_ACCESSORS.dateUpdated({ dateTooltip: 'someday' })).toBe('someday');
    expect(MDS_SORT_ACCESSORS.dateUpdated({ dateUpdated: 'Sep 18, 2023' })).toBe('Sep 18, 2023');
  });

  it('falls back to the joined certificate text, then to nothing', () => {
    expect(MDS_SORT_ACCESSORS.algorithmInfo({ certificateAlgorithmInfo: 'X' })).toBe('X');
    expect(MDS_SORT_ACCESSORS.commonName({ certificateCommonNames: 'Y' })).toBe('Y');
    for (const accessor of Object.values(MDS_SORT_ACCESSORS)) {
      expect(accessor(undefined)).toEqual(expect.any(String));
    }
  });

  it('compares by value, then lower-cased text, then text, then index', () => {
    const byName = MDS_SORT_ACCESSORS.name;
    expect(compareExplorerSortValues({ name: 'a' }, { name: 'b' }, byName)).toBe(-1);
    expect(compareExplorerSortValues({ name: 'b' }, { name: 'a' }, byName)).toBe(1);
    expect(compareExplorerSortValues({ name: '01' }, { name: '1' }, byName)).toBe(-1);
    expect(compareExplorerSortValues({ name: '1' }, { name: '01' }, byName)).toBe(1);
    expect(compareExplorerSortValues({ name: 'A' }, { name: 'a' }, byName)).toBe(-1);
    expect(compareExplorerSortValues({ name: 'a' }, { name: 'A' }, byName)).toBe(1);
    expect(compareExplorerSortValues({ name: 'a', index: 4 }, { name: 'a', index: 1 }, byName)).toBe(3);
    expect(compareExplorerSortValues({ name: 'a' }, { name: 'a', index: 2 }, byName)).toBe(-2);
    expect(compareExplorerSortValues({}, {}, () => null)).toBe(0);
  });

  it('sorts a copy, descending as ascending reversed', () => {
    const entries = [{ name: 'b', index: 0 }, { name: 'a', index: 1 }, { name: 'c', index: 2 }];
    expect(sortExplorerEntries(entries, { key: 'name', direction: 'asc' }).map(entry => entry.name)).toEqual(['a', 'b', 'c']);
    expect(sortExplorerEntries(entries, { key: 'name', direction: 'desc' }).map(entry => entry.name)).toEqual(['c', 'b', 'a']);
    expect(entries.map(entry => entry.name)).toEqual(['b', 'a', 'c']);
  });

  it('keeps the order when there is nothing to sort by', () => {
    const entries = [{ name: 'b' }, { name: 'a' }];
    expect(sortExplorerEntries('nope', null)).toEqual([]);
    for (const sort of [null, { key: '', direction: 'asc' }, { key: 'name', direction: 'none' }, { key: 'nope', direction: 'asc' }]) {
      const sorted = sortExplorerEntries(entries, sort);
      expect(sorted).toEqual(entries);
      expect(sorted).not.toBe(entries);
    }
  });
});

describe('sort clicks', () => {
  it('cycles a column none, ascending, descending, none', () => {
    expect(nextExplorerSortDirection('name', 'none')).toBe('asc');
    expect(nextExplorerSortDirection('name', 'asc')).toBe('desc');
    expect(nextExplorerSortDirection('name', 'desc')).toBe('none');
    expect(nextExplorerSortDirection('name', undefined)).toBe('asc');
    expect(nextExplorerSortDirection('name', 'sideways')).toBe('asc');
    expect(nextExplorerSortDirection(7, 'asc')).toBe('desc');
  });

  it('cycles Date Updated between descending and ascending', () => {
    expect(nextExplorerSortDirection('dateUpdated', 'none')).toBe('desc');
    expect(nextExplorerSortDirection('dateUpdated', 'asc')).toBe('desc');
    expect(nextExplorerSortDirection('dateUpdated', 'desc')).toBe('asc');
    expect(nextExplorerSortDirection('dateUpdated', 'sideways')).toBe('asc');
  });

  it('knows which columns sort', () => {
    expect(isExplorerSortKey('commonName')).toBe(true);
    expect(isExplorerSortKey('toString')).toBe(false);
    expect(isExplorerSortKey('')).toBe(false);
    expect(isExplorerSortKey(null)).toBe(false);
  });

  it('gives the sort after a click, restoring the default at none', () => {
    expect(nextExplorerSort(defaultExplorerSort(), 'name')).toEqual({ key: 'name', direction: 'asc' });
    expect(nextExplorerSort({ key: 'name', direction: 'asc' }, 'name')).toEqual({ key: 'name', direction: 'desc' });
    expect(nextExplorerSort({ key: 'name', direction: 'desc' }, 'name')).toEqual(defaultExplorerSort());
    expect(nextExplorerSort({ key: 'name', direction: undefined }, 'name')).toEqual({ key: 'name', direction: 'asc' });
    expect(nextExplorerSort(null, 'dateUpdated')).toEqual({ key: 'dateUpdated', direction: 'asc' });
    expect(nextExplorerSort(defaultExplorerSort(), 'nope')).toBeNull();
  });

  it('starts a column picked by name ascending, the date newest first', () => {
    expect(firstExplorerSort('name')).toEqual({ key: 'name', direction: 'asc' });
    expect(firstExplorerSort('dateUpdated')).toEqual(defaultExplorerSort());
    expect(firstExplorerSort('nope')).toEqual(defaultExplorerSort());
  });

  it('turns a sort the other way round', () => {
    expect(reversedExplorerSort({ key: 'name', direction: 'asc' })).toEqual({ key: 'name', direction: 'desc' });
    expect(reversedExplorerSort({ key: 'name', direction: 'desc' })).toEqual({ key: 'name', direction: 'asc' });
    expect(reversedExplorerSort({ key: 'name', direction: 'none' })).toEqual({ key: 'name', direction: 'desc' });
  });

});

describe('filters', () => {
  it('lets every entry through an empty filter', () => {
    expect(matchesExplorerFilters(NOT, { name: '', protocol: '' })).toBe(true);
  });

  it('finds the text in the column, ignoring case', () => {
    expect(matchesExplorerFilters({ commonName: 'Yubico U2F Root CA' }, { commonName: 'u2f root' })).toBe(true);
    expect(matchesExplorerFilters({ commonName: 'Yubico' }, { commonName: 'feitian' })).toBe(false);
    expect(matchesExplorerFilters({}, { commonName: 'x' })).toBe(false);
  });

  it('finds the search text in the name or the ID', () => {
    const key = { name: 'Fixture Key', id: 'f1d0f1d0-0000-4000-8000-000000000002' };
    expect(matchesExplorerFilters(key, { search: 'fixture' })).toBe(true);
    expect(matchesExplorerFilters(key, { search: 'F1D0F1D0-0000' })).toBe(true);
    expect(matchesExplorerFilters(key, { search: 'yubico' })).toBe(false);
    expect(matchesExplorerFilters({}, { search: 'x' })).toBe(false);
  });

  it.each([
    ['dashed', '0b4f3699-4016-4fa5-8e32-9948e0dce59c'],
    ['undashed', '0b4f369940164fa58e329948e0dce59c'],
    ['upper-case', '0B4F369940164FA58E329948E0DCE59C'],
    ['braced', '{0B4F3699-4016-4FA5-8E32-9948E0DCE59C}'],
    ['padded', ' 0b4f3699-4016-4fa5-8e32-9948e0dce59c\t'],
    ['spaced', '0b4f3699 4016 4fa5 8e32 9948e0dce59c'],
    ['oddly dashed', '0b4f3699-40164fa58e32-9948e0dce59c'],
    ['base64url', 'C082mUAWT6WOMplI4NzlnA'],
    ['base64', 'C082mUAWT6WOMplI4NzlnA=='],
  ])('finds the one entry of a %s AAGUID', (_spelling, search) => {
    const key = { name: 'Key', id: '0b4f3699-4016-4fa5-8e32-9948e0dce59c' };
    const others = [{ name: 'Near', id: '0b4f3699-4016-4fa5-8e32-9948e0dce59d' }, { name: 'U2F', id: '1234#5678' }, { name: 'Nameless' }];
    expect([key, ...others].filter(entry => matchesExplorerFilters(entry, { search }))).toEqual([key]);
  });

  it('still finds the text of an AAGUID as typed, and any other text only as typed', () => {
    const hex = '0b4f369940164fa58e329948e0dce59c';
    const byKeyIdentifier = { name: 'U2F Key', id: `${hex}00112233` };
    const byName = { name: `Key ${hex}`, id: '1234#5678' };
    const byAaguid = { name: 'Key', id: '0b4f3699-4016-4fa5-8e32-9948e0dce59c' };
    const found = search => [byKeyIdentifier, byName, byAaguid].filter(entry => matchesExplorerFilters(entry, { search }));
    expect(found(hex)).toEqual([byKeyIdentifier, byName, byAaguid]);
    expect(found(hex.slice(0, 31))).toEqual([byKeyIdentifier, byName]);
    expect(found('0b4f3699')).toEqual([byKeyIdentifier, byName, byAaguid]);
    const byBase64Url = { name: 'Key C082mUAWT6WOMplI4NzlnA', id: '1234#5678' };
    expect([byBase64Url, byAaguid].filter(entry => matchesExplorerFilters(entry, { search: 'C082mUAWT6WOMplI4NzlnA' })))
      .toEqual([byBase64Url, byAaguid]);
  });

  it('names the columns the filters in use read', () => {
    expect([...filteredExplorerColumns({ search: 'x', protocol: '', commonName: 'y' })]).toEqual(['name', 'id', 'commonName']);
    expect(filteredExplorerColumns({ search: '' }).size).toBe(0);
  });

  it.each(['certification', 'latestStatus'])('matches a named status of %s exactly, and FIDO Certified to every level', key => {
    const match = value => [L1, L2, NOT, PLAIN, ODD].filter(entry => matchesExplorerFilters(entry, { [key]: value }, OPTION_LISTS));
    expect(match('FIDO Certified L2')).toEqual([L2]);
    expect(match('fido certified')).toEqual([L1, L2, PLAIN]);
    expect(match('Not FIDO Certified')).toEqual([NOT]);
    expect(match('Revoked')).toEqual([]);
  });

  it('tells a level\'s plus from the level', () => {
    const plus = { certification: 'FIDO Certified L1+ • Key', latestStatus: 'FIDO Certified L1+' };
    expect(matchesExplorerFilters(plus, { latestStatus: 'FIDO Certified L1' }, OPTION_LISTS)).toBe(false);
    expect(matchesExplorerFilters(plus, { latestStatus: 'FIDO Certified' }, OPTION_LISTS)).toBe(true);
  });

  it('finds other status text anywhere in the text or its key', () => {
    expect(matchesExplorerFilters(L1, { certification: 'key •' }, OPTION_LISTS)).toBe(true);
    expect(matchesExplorerFilters(L1, { certification: 'certified_l1' })).toBe(true);
    expect(matchesExplorerFilters(L1, { latestStatus: 'certified_l1' })).toBe(true);
    expect(matchesExplorerFilters(L1, { certification: '•' })).toBe(true);
    expect(matchesExplorerFilters(L1, { certification: 'revoked' })).toBe(false);
    expect(matchesExplorerFilters({}, { certification: 'x' })).toBe(false);
    expect(matchesExplorerFilters({}, { latestStatus: 'FIDO Certified' }, OPTION_LISTS)).toBe(false);
    expect(matchesExplorerFilters({ latestStatus: 7 }, { latestStatus: '7' })).toBe(false);
  });

  it('counts the filters in use', () => {
    expect(countActiveExplorerFilters({ name: 'x', id: ' ', protocol: 'FIDO2', other: 3 })).toBe(2);
    expect(countActiveExplorerFilters(null)).toBe(0);
  });
});

describe('sort values', () => {
  it('reads a date as its time and a dash or blank as nothing', () => {
    const date = new Date('2023-09-18T00:00:00Z');
    expect(normaliseSortValueInput(date)).toBe(date.getTime());
    expect(normaliseSortValueInput('—')).toBe('');
    expect(normaliseSortValueInput('   ')).toBe('');
  });

  it('keeps a number as it is', () => {
    expect(normaliseSortValueInput(42)).toBe(42);
  });
});
