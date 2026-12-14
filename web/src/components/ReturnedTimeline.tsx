import { createMemo, createSignal, For, Show } from 'solid-js';
import { returnedHistogram } from '../exploration';
import type { Query, Row } from '../workspace';
import type { Draft } from '../pivots';

export default function ReturnedTimeline(props:{rows:Row[];query:Query;origin:string;prepare:(draft:Draft)=>void;disabled:boolean}) {
  const [field,setField]=createSignal('');
  const columns=createMemo(()=>[...new Set(props.rows.flatMap(row=>Object.keys(row).filter(key=>typeof row[key]==='string')))]);
  const histogram=createMemo(()=>{if(!field())return null;try{return returnedHistogram(props.rows,field(),props.query.from,props.query.to);}catch{return null;}});
  return <details class="returned-timeline"><summary>Explore time in returned rows</summary><p class="muted">Counts cover only this result, including any SQL limit. Choose a timestamp field with an explicit timezone. Sub-millisecond timestamps are excluded from this preview.</p><label>Timestamp field<select value={field()} disabled={props.disabled} onChange={e=>setField(e.currentTarget.value)}><option value="">Choose a field</option><For each={columns()}>{column=><option value={column}>{column}</option>}</For></select></label><Show when={histogram()}>{hist=><><div class="time-bins" role="group" aria-label="Returned row time distribution"><For each={hist().bins}>{bin=><button type="button" class="quiet" disabled={props.disabled} title={`${bin.from} to ${bin.to} (end excluded)`} aria-label={`Prepare window ${bin.from} to ${bin.to}: ${bin.count} returned rows`} onClick={()=>props.prepare({query:{sql:props.query.sql,from:bin.from,to:bin.to},origin:props.origin,warning:'The event window was narrowed. Review the SQL and Run explicitly; these counts describe only the previous returned rows.'})}><span>{bin.from.slice(11,19)}</span><strong>{bin.count}</strong></button>}</For></div><p class="muted">{hist().excluded} rows outside this window or without a supported timestamp. Select an interval to prepare a narrower event window.</p></>}</Show></details>;
}
