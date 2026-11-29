import { createEffect, createMemo, createSignal, For, Show } from 'solid-js';
import type { JSX } from '@solidjs/web';
import type { Row } from '../workspace';
import { decodeBytes } from '../exploration';

const cell=(value:unknown)=>value===null?'null':typeof value==='object'?JSON.stringify(value):String(value??'');
export default function EventRows(props:{rows:Row[];rowKey?:(row:Row)=>string;detailContent?:(row:Row)=>JSX.Element;selected?:number[];toggle?:(index:number)=>void;explore?:(row:Row,field:string)=>void;disabled?:boolean;selectionDisabled?:boolean}) {
  const [page,setPage]=createSignal(0);
  const [detail,setDetail]=createSignal<number|string|null>(null);
  const columns=createMemo(()=>[...new Set(props.rows.flatMap(row=>Object.keys(row)))]);
  const pages=()=>Math.max(1,Math.ceil(props.rows.length/25));
  const items=createMemo(()=>props.rows.slice(page()*25,(page()+1)*25).map((row,index)=>({row,index:page()*25+index})));
  createEffect(()=>props.rows,()=>{if(!props.rowKey){setPage(0);setDetail(null);}});
  const detailIndex=()=>typeof detail()==='string' ? props.rows.findIndex(r=>props.rowKey?.(r)===detail()) : Number(detail());
  const selectedRow=()=>detail()===null?null:props.rows[detailIndex()];
  return <>
    <div class="table-scroll" role="region" aria-label="Result rows" tabindex="0"><table>
      <thead><tr><Show when={props.toggle}><th scope="col">Select</th></Show><th scope="col">Inspect</th><For each={columns()}>{column=><th scope="col">{column}</th>}</For></tr></thead>
      <tbody><For each={items()}>{item=><tr>
        <Show when={props.toggle}><td><input type="checkbox" aria-label={`Select result row ${item.index+1}`} checked={props.selected?.includes(item.index)} disabled={props.disabled||props.selectionDisabled} onChange={()=>props.toggle?.(item.index)} /></td></Show>
        <td><button class="quiet" type="button" aria-label={`Inspect result row ${item.index+1}`} disabled={props.disabled} onClick={()=>setDetail(props.rowKey?.(item.row)??item.index)}>Details</button></td>
        <For each={columns()}>{column=><td><Show when={props.explore && (item.row[column]===null||['string','number','boolean'].includes(typeof item.row[column]))} fallback={cell(item.row[column])}><button type="button" class="value-button" aria-label={`Explore ${column}: ${cell(item.row[column])}`} disabled={props.disabled} onClick={()=>props.explore?.(item.row,column)}>{cell(item.row[column])||'(empty)'}</button></Show></td>}</For>
      </tr>}</For></tbody>
    </table></div>
    <Show when={pages()>1}><nav class="actions" aria-label="Returned row pages"><button class="quiet" type="button" disabled={props.disabled||page()===0} onClick={()=>setPage(p=>p-1)}>Previous rows</button><span>Page {page()+1} of {pages()} · {props.rows.length} returned rows</span><button class="quiet" type="button" disabled={props.disabled||page()+1>=pages()} onClick={()=>setPage(p=>p+1)}>Next rows</button></nav></Show>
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
