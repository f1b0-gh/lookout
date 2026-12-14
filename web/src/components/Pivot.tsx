import { createSignal, For, Show } from 'solid-js';
import { pivot, type Draft } from '../pivots';
import type { Query, Row } from '../workspace';
export default function Pivot(props:{query:Query;rows:Row[];origin:string;prepare:(draft:Draft)=>void;disabled:boolean}) {
  const [index,setIndex]=createSignal(0);
  const [field,setField]=createSignal('');
  const [widen,setWiden]=createSignal(false);
  const [error,setError]=createSignal('');
  return <Show when={props.rows.length}><details><summary>Prepare a contextual pivot</summary>
    <p>Choose a displayed host, user, process or other scalar value. Preparing a draft does not execute it.</p>
    <label>Source row<select value={index()} disabled={props.disabled} onChange={e=>{setIndex(Number(e.currentTarget.value));setField('');}}><For each={props.rows}>{(_row,i)=><option value={i()}>Row {i()+1}</option>}</For></select></label>
    <label>Pivot field<select aria-label="Pivot field" disabled={props.disabled} value={field()} onChange={e=>setField(e.currentTarget.value)}><option value="">Choose a field</option><For each={Object.keys(props.rows[index()] ?? {})}>{name=><option value={name}>{name}</option>}</For></select></label>
    <label><input type="checkbox" disabled={props.disabled} checked={widen()} onChange={e=>setWiden(e.currentTarget.checked)} /> Widen the event window by one hour on each side</label>
    <button type="button" class="quiet" disabled={props.disabled || !field()} onClick={()=>{try{props.prepare(pivot(props.query,props.rows[index()]!,field(),props.origin,widen()?3600000:0));setError('');}catch(e){setError(e instanceof Error?e.message:'Cannot prepare this pivot.');}}}>Prepare SQL draft</button>
    <Show when={error()}><p role="alert">{error()}</p></Show>
  </details></Show>;
}
