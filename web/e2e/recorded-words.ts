import type { Locator } from '@playwright/test';

// Does a page still show what its recording holds? For one surface: read the
// text a region shows, grouped by the section it sits in, and compare it with
// what was recorded there (recorded.ts) as multisets of
// words, so layout, element boundaries, separators ("·", "—", ":") and CSS
// text-transform do not count, but a missing, extra or doubled word does. Each
// difference a surface expects is listed with its reason.

export type ShownSection = { heading: string; lines: string[] };

export type ExpectedDifference = {
  /** Which side holds the words the other does not: the recording, or the page. */
  only: 'recorded' | 'shown';
  /** The words, as one token each. */
  token: RegExp;
  /** Only in this section (its heading); anywhere without one. */
  section?: string;
  reason: string;
};

export type Difference = { section: string; only: 'recorded' | 'shown'; token: string; count: number; line: string; reason?: string };

// What is not content: controls (their labels are the UI's, not the data's),
// what assistive technology does not read, and what a page marks as chrome.
const SKIP = 'button, [aria-hidden="true"], .sr-only, [hidden], script, style, [data-recorded-skip]';

/**
 * The text `region` shows, in document order, split into sections at each
 * element matching `headingSelector` (text before the first goes under "").
 * Uses textContent, so a closed <details> and CSS text-transform read as the
 * DOM holds them, and a textarea's value.
 */
export function readShownText(region: Locator, headingSelector: string): Promise<ShownSection[]> {
  return region.evaluate(
    (root, { headingSelector: selector, skip }) => {
      const sections: { heading: string; lines: string[] }[] = [{ heading: '', lines: [] }];
      const tidy = (text: string) => text.replace(/\s+/g, ' ').trim();
      const add = (text: string) => {
        for (const line of text.split('\n')) {
          if (tidy(line)) sections[sections.length - 1].lines.push(tidy(line));
        }
      };
      const walk = (node: Node) => {
        if (node.nodeType === Node.TEXT_NODE) {
          add(node.textContent ?? '');
          return;
        }
        if (!(node instanceof Element) || node.matches(skip)) return;
        if (node.matches(selector)) {
          sections.push({ heading: tidy(node.textContent ?? ''), lines: [] });
          return;
        }
        if (node instanceof HTMLTextAreaElement) {
          add(node.value);
          return;
        }
        node.childNodes.forEach(walk);
      };
      root.childNodes.forEach(walk);
      return sections.filter((section) => section.heading || section.lines.length);
    },
    { headingSelector, skip: SKIP },
  );
}

const EDGE = /^[\s:,·—•]+|[\s:,·—•]+$/g;

/** The words of a line, as the comparison counts them. */
export function tokens(line: string) {
  return line
    .normalize('NFC')
    .split(/\s+/)
    .map((token) => token.replace(EDGE, ''))
    .filter(Boolean);
}

// Each word, with the line of each time it appears.
function occurrences(lines: string[]) {
  const found = new Map<string, string[]>();
  for (const line of lines) {
    for (const token of tokens(line)) found.set(token, [...(found.get(token) ?? []), line]);
  }
  return found;
}

// The lines of `mine` left once each line of `theirs` has matched one: where the extra words are.
function unmatched(mine: string[], theirs: string[]) {
  const left = [...theirs];
  return mine.filter((line) => {
    const index = left.indexOf(line);
    if (index < 0) return true;
    left.splice(index, 1);
    return false;
  });
}

/**
 * Every word one UI shows in a section more often than the other, with the line
 * it came from. A difference an `expected` entry explains carries its reason.
 */
export function compareShownText(recorded: ShownSection[], shown: ShownSection[], expected: ExpectedDifference[] = []): Difference[] {
  const bySection = (sections: ShownSection[]) => {
    const map = new Map<string, string[]>();
    for (const section of sections) map.set(section.heading, [...(map.get(section.heading) ?? []), ...section.lines]);
    return map;
  };
  const left = bySection(recorded);
  const right = bySection(shown);
  const differences: Difference[] = [];
  for (const heading of new Set([...left.keys(), ...right.keys()])) {
    const recordedWords = occurrences(left.has(heading) ? [heading, ...left.get(heading)!] : []);
    const shownWords = occurrences(right.has(heading) ? [heading, ...right.get(heading)!] : []);
    for (const [only, mine, theirs] of [
      ['recorded', recordedWords, shownWords],
      ['shown', shownWords, recordedWords],
    ] as const) {
      for (const [token, lines] of mine) {
        const extra = lines.length - (theirs.get(token)?.length ?? 0);
        if (extra <= 0) continue;
        const line = unmatched(lines, theirs.get(token) ?? [])[0] ?? lines[0];
        const reason = expected.find(
          (entry) => entry.only === only && entry.token.test(token) && (entry.section === undefined || entry.section === heading),
        )?.reason;
        differences.push({ section: heading, only, token, count: extra, line, ...(reason ? { reason } : {}) });
      }
    }
  }
  return differences;
}

/** The differences as lines for a report: explained ones with their reason. */
export function describeDifferences(differences: Difference[]) {
  return differences.map(
    ({ section, only, token, count: extra, line, reason }) =>
      `[${section || 'header'}] only in ${only === 'shown' ? 'the page' : 'the recording'}: "${token}"${extra > 1 ? ` ×${extra}` : ''}` +
      ` (in "${line}")${reason ? ` — ${reason}` : ' — UNEXPLAINED'}`,
  );
}

// Chrome only: what assistive technology does not read, and what a page marks as
// not content. Unlike SKIP, controls count, since a table's cells may hold their
// data in a control (an MDS table's names are buttons).
const ROW_SKIP = '[aria-hidden="true"], .sr-only, [hidden], script, style, img, [data-recorded-skip]';

/**
 * The text of each row `rowSelector` finds in `region`, a section per row headed
 * by the text of its cell number `keyColumn` (0-based), one line per cell. The
 * rows come in the order shown, so a caller can compare the order too.
 */
export function readShownRows(region: Locator, rowSelector: string, keyColumn: number): Promise<ShownSection[]> {
  return region.evaluate(
    (root, { rowSelector: selector, keyColumn: key, skip }) => {
      const tidy = (text: string) => text.replace(/\s+/g, ' ').trim();
      const read = (node: Node): string => {
        if (node.nodeType === Node.TEXT_NODE) return node.textContent ?? '';
        if (!(node instanceof Element) || node.matches(skip)) return '';
        return [...node.childNodes].map(read).join(' ');
      };
      return [...root.querySelectorAll(selector)].map((row) => {
        const cells = [...row.querySelectorAll(':scope > td')].map((cell) => tidy(read(cell)));
        return { heading: cells[key] ?? '', lines: cells.filter(Boolean) };
      });
    },
    { rowSelector, keyColumn, skip: ROW_SKIP },
  );
}
