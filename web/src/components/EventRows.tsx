import { createEffect, createMemo, createSignal, For, Show } from 'solid-js';
import {
  columnPinningFeature, columnVisibilityFeature, createPaginatedRowModel, createSortedRowModel,
  createTable, rowPaginationFeature, rowSortingFeature, tableFeatures,
} from '@solidports/solid-table';
import type { JSX } from '@solidjs/web';
import type { Row } from '../workspace';
import { decodeBytes } from '../exploration';

const cell=(value:unknown)=>value===null?'null':typeof value==='object'?JSON.stringify(value):String(value??'');
const features = tableFeatures({
  columnPinningFeature, columnVisibilityFeature, rowPaginationFeature, rowSortingFeature,
  paginatedRowModel: createPaginatedRowModel(), sortedRowModel: createSortedRowModel(),
});
const pageSize = 25;
// SQL aliases can contain dots or be named "constructor". Keep table IDs
// distinct from the original field names used for display, evidence and pivots.
const fieldName = (columnId: string) => columnId.slice(1);
const fieldValue = (row: Row, field: string) => Object.hasOwn(row, field) ? row[field] : undefined;

export default function EventRows(props:{rows:Row[];rowKey?:(row:Row)=>string;detailContent?:(row:Row)=>JSX.Element;selected?:number[];toggle?:(index:number)=>void;explore?:(row:Row,field:string)=>void;disabled?:boolean;selectionDisabled?:boolean}) {
  const [detail,setDetail]=createSignal<number|string|null>(null);
  const columns = createMemo(() => [...new Set(props.rows.flatMap(row => Object.keys(row)))].map(field => ({
    id: '$' + field,
    accessorFn: (row: Row) => {
      const value = fieldValue(row, field);
      return value == null ? undefined : typeof value === 'number' ? value : cell(value);
    },
  })));
  const table = createTable<typeof features, Row>({
    features,
    get columns() { return columns(); },
    get data() { return props.rows; },
    initialState: { pagination: { pageIndex: 0, pageSize } },
    autoResetPageIndex: false,
    sortDescFirst: false,
    defaultColumn: {
      sortUndefined: 'last',
      sortFn: (a, b, columnId) => {
        const left = a.getValue<string | number>(columnId);
        const right = b.getValue<string | number>(columnId);
        if (typeof left !== typeof right) return typeof left === 'number' ? -1 : 1;
        return left < right ? -1 : left > right ? 1 : 0;
      },
    },
  });
  const visible = createMemo(() => [...table.getStartVisibleLeafColumns(), ...table.getCenterVisibleLeafColumns()]);
  const page = () => table.atoms.pagination.get().pageIndex;
  createEffect(() => props.rows, () => {
    if (!props.rowKey) {
      table.firstPage();
      setDetail(null);
    } else if (page() >= table.getPageCount()) {
      table.setPageIndex(Math.max(0, table.getPageCount() - 1));
    }
  });
  const detailIndex=()=>typeof detail()==='string' ? props.rows.findIndex(r=>props.rowKey?.(r)===detail()) : Number(detail());
  const selectedRow=()=>detail()===null?null:props.rows[detailIndex()];
  return <>
    <Show when={columns().length}>
      <details class="result-columns">
        <summary>Table columns</summary>
        <fieldset disabled={props.disabled}>
          <label>Pinned column
            <select value={table.atoms.columnPinning.get().start?.[0] ?? ''}
              onChange={event => table.setColumnPinning({start: event.currentTarget.value ? [event.currentTarget.value] : [], end: []})}>
              <option value="">None</option>
              <For each={table.getVisibleLeafColumns()}>{column => <option value={column.id}>{fieldName(column.id)}</option>}</For>
            </select>
          </label>
          <div class="column-options"><For each={table.getAllLeafColumns()}>{column =>
            <label><input type="checkbox" checked={column.getIsVisible()}
              disabled={column.getIsVisible() && visible().length === 1}
              onChange={event => {
                if (!event.currentTarget.checked && column.getIsPinned()) column.pin(false);
                column.toggleVisibility(event.currentTarget.checked);
              }}/>Show {fieldName(column.id)}</label>
          }</For></div>
        </fieldset>
      </details>
    </Show>
    <div class="table-scroll" role="region" aria-label="Result rows" tabindex="0"><table>
      <thead><tr>
        <Show when={props.toggle}><th scope="col">Select</th></Show><th scope="col">Inspect</th>
        <For each={visible()}>{column => <th scope="col" class={{'pinned-field': !!column.getIsPinned()}}
          aria-sort={column.getIsSorted() === 'asc' ? 'ascending' : column.getIsSorted() === 'desc' ? 'descending' : undefined}>
          <button type="button" class="field-sort" disabled={props.disabled} aria-label={`Sort by ${fieldName(column.id)}`}
            onClick={() => { column.toggleSorting(); table.firstPage(); }}>
            {fieldName(column.id)} <span aria-hidden="true">{column.getIsSorted() === 'asc' ? '↑' : column.getIsSorted() === 'desc' ? '↓' : '↕'}</span>
          </button>
        </th>}</For>
      </tr></thead>
      <tbody><For each={table.getRowModel().rows}>{item => <tr>
        <Show when={props.toggle}><td><input type="checkbox" aria-label={`Select result row ${item.index+1}`} checked={props.selected?.includes(item.index)} disabled={props.disabled||props.selectionDisabled} onChange={()=>props.toggle?.(item.index)} /></td></Show>
        <td><button class="quiet" type="button" aria-label={`Inspect result row ${item.index+1}`} disabled={props.disabled} onClick={()=>setDetail(props.rowKey?.(item.original)??item.index)}>Details</button></td>
        <For each={visible()}>{column => {
          const field = fieldName(column.id);
          const value = () => fieldValue(item.original, field);
          return <td class={{'pinned-field': !!column.getIsPinned()}}>
            <Show when={props.explore && (value() === null || ['string','number','boolean'].includes(typeof value()))} fallback={cell(value())}>
              <button type="button" class="value-button" aria-label={`Explore ${field}: ${cell(value())}`} disabled={props.disabled} onClick={() => props.explore?.(item.original, field)}>{cell(value()) || '(empty)'}</button>
            </Show>
          </td>;
        }}</For>
      </tr>}</For></tbody>
    </table></div>
    <Show when={table.getPageCount() > 1}><nav class="actions" aria-label="Returned row pages">
      <button class="quiet" type="button" disabled={props.disabled || !table.getCanPreviousPage()} onClick={() => table.previousPage()}>Previous rows</button>
      <span>Page {page()+1} of {table.getPageCount()} · {props.rows.length} returned rows</span>
      <button class="quiet" type="button" disabled={props.disabled || !table.getCanNextPage()} onClick={() => table.nextPage()}>Next rows</button>
    </nav></Show>
    <Show when={selectedRow()} keyed>{row=><section class="event-detail" aria-label="Event detail"><div class="section-title"><h3>Row {detailIndex()+1}</h3><button class="quiet" type="button" onClick={()=>setDetail(null)}>Close details</button></div><dl><For each={Object.entries(row)}>{entry=><><dt>{entry[0]}</dt><dd><pre>{cell(entry[1])}</pre></dd></>}</For></dl>{props.detailContent?.(row)}<BytePreview row={row}/></section>}</Show>
  </>;
}

function BytePreview(props:{row:Row}) {
  const [field,setField]=createSignal('');
  const [encoding,setEncoding]=createSignal<'hex'|'base64'>('hex');
  const [preview,setPreview]=createSignal('');
  const [error,setError]=createSignal('');
  const clear=()=>{setPreview('');setError('');};
  const decode=()=>{clear();try {setPreview(decodeBytes(String(props.row[field()]??''),encoding()));}catch(cause){setError(cause instanceof Error?cause.message:'Cannot decode these bytes.');}};
  return <details><summary>Decode a byte field</summary><p class="muted">Local UTF-8 preview, up to 4 KiB. The original event is unchanged.</p><label>Field<select value={field()} onChange={e=>{setField(e.currentTarget.value);clear();}}><option value="">Choose a field</option><For each={Object.keys(props.row).filter(key=>typeof props.row[key]==='string')}>{key=><option value={key}>{key}</option>}</For></select></label><label>Encoding<select value={encoding()} onChange={e=>{setEncoding(e.currentTarget.value as 'hex'|'base64');clear();}}><option value="hex">Hexadecimal</option><option value="base64">Base64</option></select></label><button class="quiet" type="button" disabled={!field()} onClick={decode}>Decode as UTF-8</button><Show when={error()}><p role="alert">{error()}</p></Show><Show when={preview()}><pre>{preview()}</pre></Show></details>;
}
