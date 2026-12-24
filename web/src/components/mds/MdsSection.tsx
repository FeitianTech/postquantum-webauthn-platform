import { MISSING_METADATA_MESSAGE } from '@/logic/mds/constants.js';
import { EXPLORER_NO_MATCHES } from '@/logic/mds/explorer/status.js';
import { useCallback, useLayoutEffect, useRef, useState } from 'react';

import { Button } from '@/components/ui/Button';
import { segmentIds } from '@/components/ui/SegmentedControl';
import { useEntrance } from '@/lib/entrance';
import { NAV_ID, SECTIONS } from '@/lib/sections';
import { CLOSED_ROUTE, type SectionRoute } from '@/lib/useSection';

import { EntryRouter } from './EntryRouter';
import { StatusLine } from './ExplorerHeader';
import { ExplorerTable } from './ExplorerTable';
import { FilterBar } from './FilterBar';
import { ManageMetadataDialog } from './ManageMetadataDialog';
import { ListState } from './ListState';
import { useExplorerView } from './useExplorerView';
import { type Explorer, useMdsExplorer } from './useMdsExplorer';

function listState(explorer: Explorer, view: ReturnType<typeof useExplorerView>, onClear: () => void) {
  if (explorer.phase === 'failed' && !explorer.entries.length) {
    return (
      <ListState
        tone="danger"
        action={
          <Button variant="secondary" size="sm" onClick={explorer.retry}>
            Retry
          </Button>
        }
      >
        {explorer.status.text}
      </ListState>
    );
  }
  if (explorer.phase !== 'loaded' && !explorer.entries.length) {
    return <ListState busy>Authenticator metadata is loading…</ListState>;
  }
  if (explorer.missing) return <ListState>{MISSING_METADATA_MESSAGE}</ListState>;
  if (!view.shown.size) {
    return (
      <ListState
        action={
          <Button variant="secondary" size="sm" onClick={onClear}>
            Clear filters
          </Button>
        }
      >
        {EXPLORER_NO_MATCHES}
      </ListState>
    );
  }
  return null;
}

type ListPlace = { entryId: string; top: number };

const rowOf = (list: HTMLElement, entryId: string) =>
  list.querySelector<HTMLElement>(`tr[data-entry-id="${CSS.escape(entryId)}"]`);

// Which entry the route opens (#mds/<entryId>), and the list's place kept while
// it is open: back to the list puts the row that was opened where it was in the
// window, whatever the rows above it now measure (one out of view has no height
// of its own), the focus on its name; an entry a link opened is brought into view.
function useEntryRouting(route: SectionRoute) {
  const listRef = useRef<HTMLDivElement>(null);
  const place = useRef<ListPlace | null>(null);
  const shownEntry = useRef('');
  const openEntryId = route.path[0] ?? '';
  const { open } = route;

  const openEntry = useCallback(
    (entryId: string) => {
      place.current = { entryId, top: rowOf(listRef.current!, entryId)!.getBoundingClientRect().top };
      open([entryId]);
    },
    [open],
  );

  useLayoutEffect(() => {
    const closed = shownEntry.current;
    shownEntry.current = openEntryId;
    if (openEntryId) {
      window.scrollTo({ top: 0 });
      return;
    }
    if (!closed) return;
    const saved = place.current?.entryId === closed ? place.current : null;
    place.current = null;
    const row = rowOf(listRef.current!, closed);
    const link = row?.querySelector<HTMLElement>('[data-entry-link]');
    if (saved && row) window.scrollTo({ top: window.scrollY + row.getBoundingClientRect().top - saved.top });
    else link?.scrollIntoView({ block: 'center' });
    link?.focus({ preventScroll: true });
  }, [openEntryId]);

  return { listRef, openEntryId, openEntry };
}

// The FIDO MDS section: every authenticator the FIDO Metadata Service
// publishes, with what the explorer's logic shows of each, in a table that
// sorts, filters and expands. A row's name opens its entry (#mds/<entryId>);
// the list stays in the page meanwhile, so going back finds it as it was: its
// filters, sort and scroll, with the focus on the row.
export function MdsSection({ active, route = CLOSED_ROUTE }: { active: boolean; route?: SectionRoute }) {
  const section = SECTIONS.find((candidate) => candidate.id === 'mds')!;
  const entrance = useEntrance(active);
  const ids = segmentIds(NAV_ID, 'mds');
  const explorer = useMdsExplorer(active);
  const view = useExplorerView(explorer.entries, explorer.version);
  const { listRef, openEntryId, openEntry } = useEntryRouting(route);
  const manageRef = useRef<HTMLButtonElement>(null);
  const [managing, setManaging] = useState(false);
  // The button pressed goes away with the filters: the focus goes to the count, the page staying where it is.
  const clearFilters = () => {
    view.clearFilters();
    listRef.current!.querySelector<HTMLElement>('[data-mds-count]')!.focus({ preventScroll: true });
  };

  return (
    <section
      role="tabpanel"
      id={ids.panel}
      aria-labelledby={ids.tab}
      hidden={!active}
      className={entrance}
    >
      <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
        <div className="min-w-0">
          <h2 className="text-display font-semibold text-ink">{section.label}</h2>
          <p className="mt-2 max-w-prose text-body-lg text-ink-muted">{section.description}</p>
        </div>
        <Button
          ref={manageRef}
          variant="secondary"
          hidden={Boolean(openEntryId)}
          aria-haspopup="dialog"
          aria-expanded={managing}
          onClick={() => setManaging(true)}
        >
          Manage Metadata
        </Button>
      </div>
      {openEntryId ? (
        <div className="mt-8">
          <EntryRouter route={route} entries={explorer.entries} phase={explorer.phase} />
        </div>
      ) : null}
      <div ref={listRef} hidden={Boolean(openEntryId)} data-mds-list="">
        <div className="mt-5">
          <StatusLine
            status={explorer.status}
            loading={explorer.phase === 'loading'}
            failed={explorer.phase === 'failed'}
            onRetry={explorer.retry}
          />
        </div>
        {/* The bar and the table are the list's own children: the bar is pinned for as long as the table runs. */}
        <FilterBar
          filters={view.filters}
          options={view.options}
          activeFilters={view.activeFilters}
          onChange={view.setFilter}
          onClear={clearFilters}
          shown={view.shown.size}
          total={explorer.entries.length}
          sort={view.sort}
          onSortBy={view.onSortBy}
          onReverse={view.onReverse}
        />
        <div>
          <ExplorerTable
            rows={view.rows}
            shown={view.shown}
            sort={view.sort}
            onSort={view.onSort}
            filteredColumns={view.filteredColumns}
            expanded={view.expanded}
            onToggle={view.onToggle}
            onOpen={openEntry}
            state={listState(explorer, view, clearFilters)}
          />
        </div>
      </div>
      <ManageMetadataDialog
        open={managing}
        onClose={() => setManaging(false)}
        returnFocusTo={() => manageRef.current}
        onCustomEntries={explorer.applyCustomEntries}
        onReload={explorer.reload}
      />
    </section>
  );
}
