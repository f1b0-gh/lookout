import { createEffect, createMemo, createSignal, For, Show } from 'solid-js';
import EventRows from './EventRows';
import type { Row, Session } from '../workspace';
import { diagnosticReason, diagnosticText, encodeLookup, eventFilters, huntTime, searchProblemText, sourceKey, statusText, type HuntPredicate, type HuntRequest, type HuntView, type IpEndpoint } from '../hunts';

type Indicator={label:string;encoded:string};
const date=(us:number)=>new Date(Math.floor(us/1000)).toISOString();
const initialCondition=():HuntPredicate=>({scope:'component',op:'equal',name:'',value:''});
export default function CaseHunts(props:{caseId:string;session:Session;from:string;to:string;readEvidence:(id:string,at:number,fields:string[])=>void}) {
  const [reason,setReason]=createSignal(''),[family,setFamily]=createSignal('');
  const [start,setStart]=createSignal(props.from),[end,setEnd]=createSignal(props.to);
  const [owner,setOwner]=createSignal(''),[address,setAddress]=createSignal('');
  const [endpoint,setEndpoint]=createSignal<IpEndpoint>('src_ip');
  const [hostId,setHostId]=createSignal(''),[hostName,setHostName]=createSignal('');
  const [label,setLabel]=createSignal(''),[definition,setDefinition]=createSignal('');
  const [conditions,setConditions]=createSignal<HuntPredicate[]>([initialCondition()]);
  const [indicators,setIndicators]=createSignal<Indicator[]>([]);
  const [revisionInput,setRevisionInput]=createSignal(''),[revision,setRevision]=createSignal('');
  const [view,setView]=createSignal<HuntView|null>(null);
  const [open,setOpen]=createSignal(false),[busy,setBusy]=createSignal(false),[notice,setNotice]=createSignal('');
  const [pending,setPending]=createSignal<{operation:string;body:string}|null>(null);
  const [cursor,setCursor]=createSignal<string|null>(null);
  const [previous,setPrevious]=createSignal<(string|null)[]>([]);
  const [historyCursor,setHistoryCursor]=createSignal<string|null>(null);
  const [historyStack,setHistoryStack]=createSignal<(string|null)[]>([]);
  const [provenanceCursor,setProvenanceCursor]=createSignal<string|null>(null);
  const [provenanceStack,setProvenanceStack]=createSignal<(string|null)[]>([]);
  const resetPages=()=>{
    setCursor(null);setPrevious([]);setHistoryCursor(null);setHistoryStack([]);setProvenanceCursor(null);setProvenanceStack([]);
  };
  const originals=new Map<string,string>();
  let abort:AbortController|undefined;
  const clearResults=()=>setView(null);
  const own=(r:HuntRequest)=>r.actor.issuer===props.session.issuer && r.actor.subject===props.session.subject;
  const getPage=(page:string|null,history=historyCursor(),provenance=provenanceCursor(),caseRevision=revision())=>JSON.stringify({
    page_size:25,ursus_revision:caseRevision||undefined,cursor:provenance?undefined:page??undefined,history_cursor:history??undefined,provenance_cursor:provenance??undefined
  });
  const read=async(operation:string,body:string,mutation=false)=>{
    if(busy())return false;
    setBusy(true);setNotice('');
    const controller=new AbortController();abort=controller;
    try{
      const send=(payload:string)=>fetch('/api/cases/'+props.caseId+'/hunts'+operation,{method:'POST',cache:'no-store',credentials:'same-origin',
        headers:{'content-type':'application/json','x-csrf-token':props.session.csrf},body:payload,signal:controller.signal});
      let response=await send(body);
      const position=operation==='/view'?JSON.parse(body):{};
      const stale=response.status===409 && !!(position.cursor||position.history_cursor||position.provenance_cursor);
      if(stale){
        resetPages();
        response=await send(getPage(null));
      }
      if(!response.ok) {
        if([400,401,403,409,422].includes(response.status))setPending(null);
        throw new Error(response.status===401||response.status===403?'Hunt access is unavailable.':response.status===409?'The original request conflicts with the saved hunt.':response.status===400?'Invalid hunt request.':'The hunt service is unavailable.');
      }
      const result=await response.json() as HuntView;
      if(controller.signal.aborted)return false;
      setView(result);
      if(operation==='' && mutation){const id=JSON.parse(body).request_id as string;originals.set(id,body);}
      for(const row of result.requests)if(['ready','failed','released','expired'].includes(row.status))originals.delete(row.request_id);
      if(mutation){setPending(null);resetPages();}
      return !stale;
    }catch(err){
      if(!controller.signal.aborted){clearResults();setNotice(err instanceof Error?err.message:'The hunt service is unavailable.');}
      return false;
    }finally{if(abort===controller){abort=undefined;setBusy(false);}}
  };
  createEffect(()=>open(),opened=>{
    if(!opened)return;
    void read('/view',getPage(cursor()));
    const timer=setInterval(()=>{
      if(!document.hidden && !pending() && !busy())void read('/view',getPage(cursor()));
    },10000);
    return ()=>{clearInterval(timer);abort?.abort();abort=undefined;setBusy(false);clearResults();};
  });
  const nextExpiry=createMemo(()=>{
    const current=view();
    if(current?.valid_until_us!=null)return current.valid_until_us/1000;
    const end=current?.requests.filter(r=>!['expired','released','failed'].includes(r.status)&&r.expires_us!=null)
      .map(r=>r.expires_us!/1000)??[];
    return end.length?Math.min(...end):null;
  });
  createEffect(()=>nextExpiry(),at=>{
    if(at==null)return;
    const delay=Math.max(0,at-Date.now());
    const timer=setTimeout(()=>{clearResults();if(!busy()&&open())void read('/view',getPage(cursor()));},Math.min(delay,2147483647));
    return ()=>clearTimeout(timer);
  });
  const historyPage=async(next:string|null,back=false)=>{
    if(await read('/view',getPage(cursor(),next))){
      setHistoryStack(back?historyStack().slice(0,-1):[...historyStack(),historyCursor()]);
      setHistoryCursor(next);
    }
  };
  const provenancePage=async(next:string|null,back=false)=>{
    if(await read('/view',getPage(cursor(),historyCursor(),next))){
      setProvenanceStack(back?provenanceStack().slice(0,-1):[...provenanceStack(),provenanceCursor()]);
      setProvenanceCursor(next);
    }
  };
  const update=(index:number,change:Partial<HuntPredicate>)=>setConditions(list=>list.map((item,i)=>i===index?{...item,...change}:item));
  const indicator=():Indicator=>({label:label(),encoded:encodeLookup(label(),definition(),conditions())});
  const add=()=>{try{setIndicators([...indicators(),indicator()]);setLabel('');setDefinition('');setConditions([initialCondition()]);setNotice('');}catch(e){setNotice((e as Error).message);}};
  const submit=()=>{
    if(pending()||busy())return;
    try{
      const inputs=label()||definition()||!indicators().length?[...indicators(),indicator()]:indicators();
      const from=Date.parse(start()+'Z')*1000,to=Date.parse(end()+'Z')*1000;
      if(!reason().trim()||!Number.isSafeInteger(from)||!Number.isSafeInteger(to)||from>=to)throw new Error('Enter a hunt reason and an increasing UTC time window.');
      const filters=eventFilters({owner:owner(),endpoint:endpoint(),address:address(),hostId:hostId(),hostName:hostName()});
      const body=JSON.stringify({request_id:crypto.randomUUID(),hunt_id:family()||undefined,hunt_reason:reason(),start_us:from,end_us:to,event_filters:filters}).slice(0,-1)+',"lookups":['+inputs.map(i=>i.encoded).join(',')+']}';
      setPending({operation:'',body});void read('',body,true);
    }catch(e){setNotice((e as Error).message);}
  };
  const release=(id:string)=>{const body=JSON.stringify({request_id:id});setPending({operation:'/release',body});void read('/release',body,true);};
  const rows=createMemo<Row[]>(()=>view()?.rows.map(r=>({event_time:date(r.event_time_us),occurrence_id:r.occurrence_id,status:r.status}))??[]);
  const rowFor=(row:Row)=>view()?.rows.find(r=>r.occurrence_id===row.occurrence_id);
  return <details class="workspace-disclosure" onToggle={e=>setOpen(e.currentTarget.open)}>
    <summary>Indicator hunts</summary>
    <form onSubmit={e=>{e.preventDefault();submit();}}><fieldset disabled={busy()||!!pending()}>
      <div class="time-window"><label>Hunt start (UTC)<input type="datetime-local" required value={start()} onInput={e=>setStart(e.currentTarget.value)}/></label><label>Hunt end (UTC)<input type="datetime-local" required value={end()} onInput={e=>setEnd(e.currentTarget.value)}/></label></div>
      <Show when={view()?.requests.length}><label>Hunt<select value={family()} onChange={e=>setFamily(e.currentTarget.value)}><option value="">New hunt</option><For each={Array.from(new Map(view()?.requests.map(r=>[r.hunt_id,r])).values())}>{r=><option value={r.hunt_id}>{r.hunt_reason} · {r.hunt_id}</option>}</For></select></label></Show>
      <label>Hunt reason<textarea required maxlength={4096} value={reason()} onInput={e=>setReason(e.currentTarget.value)}/></label>
      <fieldset><legend>Filter matching originals (optional)</legend>
        <label>Original event owner<input maxlength={256} value={owner()} onInput={e=>setOwner(e.currentTarget.value)}/></label>
        <div class="time-window">
          <label>IP endpoint<select value={endpoint()} onChange={e=>setEndpoint(e.currentTarget.value as IpEndpoint)}>
            <option value="src_ip">Source</option>
            <option value="dst_ip">Destination</option>
            <option value="either_ip">Either endpoint</option>
          </select></label>
          <label>Original IP address<input maxlength={45} value={address()} onInput={e=>setAddress(e.currentTarget.value)} placeholder="IPv4 or IPv6 address"/></label>
        </div>
        <div class="time-window"><label>Original host ID<input maxlength={256} value={hostId()} onInput={e=>setHostId(e.currentTarget.value)}/></label>
          <label>Original host name<input maxlength={256} value={hostName()} onInput={e=>setHostName(e.currentTarget.value)}/></label></div>
      </fieldset>
      <label>Indicator label<input value={label()} onInput={e=>setLabel(e.currentTarget.value)}/></label>
      <label>Indicator definition<input value={definition()} onInput={e=>setDefinition(e.currentTarget.value)}/></label>
      <For each={conditions().map((_,i)=>i)}>{i=><div class="time-window">
        <label>Member<input value={conditions()[i].name} onInput={e=>update(i,{name:e.currentTarget.value})}/></label>
        <label>Scope<select value={conditions()[i].scope} onChange={e=>update(i,{scope:e.currentTarget.value as HuntPredicate['scope']})}><option value="component">Component</option><option value="context">Context</option></select></label>
        <label>Operator<select value={conditions()[i].op} onChange={e=>update(i,{op:e.currentTarget.value as HuntPredicate['op']})}><option value="equal">Equals</option><option value="wildcard">Wildcard</option><option value="range">Inclusive range</option></select></label>
        <label>Value<input value={conditions()[i].value} placeholder={conditions()[i].op==='range'?'lower..upper':''} onInput={e=>update(i,{value:e.currentTarget.value})}/></label>
      </div>}</For>
      <button type="button" class="quiet" onClick={()=>setConditions([...conditions(),initialCondition()])}>Add condition</button>
      <button type="button" class="quiet" onClick={add}>Add indicator</button>
      <ul><For each={indicators()}>{i=><li>{i.label} <button type="button" class="quiet" onClick={()=>setIndicators(indicators().filter(item=>item!==i))}>Remove indicator</button></li>}</For></ul>
      <button type="submit">Run hunt</button>
    </fieldset></form>
    <form onSubmit={e=>{
      e.preventDefault();
      if(busy()||pending())return;
      const selected=revisionInput();
      setRevision(selected);
      resetPages();
      clearResults();
      void read('/view',getPage(null,null,null,selected));
    }}><fieldset disabled={busy()||!!pending()}>
      <label>Ursus case revision<input maxlength={512} value={revisionInput()} onInput={e=>setRevisionInput(e.currentTarget.value)}/></label>
      <button type="submit">View case revision</button>
    </fieldset></form>
    <Show when={notice()}><p role="alert">{notice()}</p></Show>
    <Show when={pending()&&!busy()}><button type="button" onClick={()=>{const p=pending();if(p)void read(p.operation,p.body,true);}}>Retry original request</button></Show>
    <Show when={view()}>{v=><>
      <Show when={v().ursus_page}>{page=><>
        <table>
          <caption>Ursus case revision {page().revision}</caption>
          <thead><tr><th>Position</th><th>Occurrence ID</th><th>Event time (UTC)</th></tr></thead>
          <tbody><For each={page().rows}>{row=><tr><td>{row.ordinal}</td><td>{row.occurrence_id}</td><td>{huntTime(row.event_time_us)}</td></tr>}</For></tbody>
        </table>
        <Show when={!page().rows.length}><p>No occurrences in this revision.</p></Show>
      </>}</Show>
      <ul class="record-list"><For each={v().requests}>{r=><li>
        <strong>{r.hunt_reason}</strong> <span>{r.actor.subject}</span>
        <span>{statusText({status:r.status,found:r.matched_count,available:r.available_count})}</span>
        <Show when={r.problem || r.status==='incomplete'}>
          <For each={r.gaps}>{g=><small>Unverified period · {huntTime(g.start_us)} to {huntTime(g.end_us)} (end exclusive)</small>}</For>
          <Show when={!r.gaps?.some(g=>g.start_us===r.start_us && g.end_us===r.end_us)}>
            <small>Requested period · {huntTime(r.start_us)} to {huntTime(r.end_us)} (end exclusive)</small>
          </Show>
          <span>{r.retry_scheduled?'Automatic retry scheduled.':r.status==='searching'?'Search in progress.':'No automatic retry scheduled.'}</span>
          <Show when={r.diagnostics?.length} fallback={<span>{searchProblemText(r.problem)}</span>}>
            <For each={Array.from(new Set(r.diagnostics?.map(diagnosticReason)))}>{reason=><span>{reason}</span>}</For>
            <details><summary>Technical details</summary>
              <ul><For each={r.diagnostics}>{d=><li>{diagnosticText(d)}</li>}</For></ul>
            </details>
          </Show>
        </Show>
        <Show when={r.ended_us}><small>{r.status==='expired'?'Expired':'Released'} {date(r.ended_us!)}{r.end_actor?' by '+r.end_actor.subject:''}</small></Show>
        <Show when={r.expires_us&&!r.ended_us}><small>Expires {date(r.expires_us!)}</small></Show>
        <Show when={r.searched_start_us!=null && r.searched_end_us!=null && r.searched_start_us!<r.searched_end_us! && (r.start_us!==r.searched_start_us || r.end_us!==r.searched_end_us)}><small>{(r.searched_end_us!-r.searched_start_us!)/86400000000} of {(r.end_us-r.start_us)/86400000000} requested days within retention · {huntTime(r.searched_start_us!)} to {huntTime(r.searched_end_us!)} (end exclusive)</small></Show>
        <Show when={own(r)&&r.status==='authorization_wait'&&originals.has(r.request_id)}><button type="button" disabled={busy()||!!pending()} onClick={()=>{const body=originals.get(r.request_id);if(body){setPending({operation:'',body});void read('',body,true);}}}>Resume hunt</button></Show>
        <Show when={own(r)&&!['released','expired'].includes(r.status)}><button class="quiet" disabled={busy()||!!pending()} type="button" onClick={()=>release(r.request_id)}>Release request</button></Show>
      </li>}</For></ul>
      <Show when={v().next_history_cursor||historyStack().length}><nav class="actions" aria-label="Hunt request history">
        <button type="button" class="quiet" disabled={busy()||!historyStack().length} onClick={()=>void historyPage(historyStack().at(-1)??null,true)}>Newer requests</button>
        <button type="button" class="quiet" disabled={busy()||!v().next_history_cursor} onClick={()=>void historyPage(v().next_history_cursor??null)}>Older requests</button>
      </nav></Show>
      <Show when={provenanceCursor()}><button type="button" class="quiet" disabled={busy()} onClick={async()=>{
        if(await read('/view',getPage(cursor(),historyCursor(),null))){setProvenanceCursor(null);setProvenanceStack([]);}
      }}>Back to hunt logs</button></Show>
      <Show when={rows().length}><EventRows rows={rows()} rowKey={row=>{const r=rowFor(row);return r?sourceKey(r):'';}} detailContent={row=>{
        const r=rowFor(row);
        if(!r)return null;
        return <><Show when={r.payload}>{payload=><dl><For each={Object.entries(payload())}>{pair=><><dt>{pair[0]}</dt><dd><pre>{typeof pair[1]==='string'?pair[1]:JSON.stringify(pair[1])}</pre></dd></>}</For></dl>}</Show>
        <h4>Matching hunts</h4><ul><For each={r.provenance}>{p=>{const req=v().requests.find(x=>x.request_id===p.request_id)??v().linked_requests?.find(x=>x.request_id===p.request_id);return <li>{req?.hunt_reason} · {req?.actor.subject} · {p.iocs.join(', ')}<Show when={req?.expires_us}> · expires {date(req!.expires_us!)}</Show></li>;}}</For></ul>
        <Show when={r.next_provenance_cursor||provenanceStack().length}><nav class="actions" aria-label="Matching hunt requests">
          <button type="button" class="quiet" disabled={busy()||!provenanceStack().length} onClick={()=>void provenancePage(provenanceStack().at(-1)??null,true)}>Previous matching requests</button>
          <button type="button" class="quiet" disabled={busy()||!r.next_provenance_cursor} onClick={()=>void provenancePage(r.next_provenance_cursor??null)}>More matching requests</button>
        </nav></Show>
        <Show when={r.status==='available'&&r.hot_id!=null}><button type="button" onClick={()=>props.readEvidence(r.hot_id!,r.event_time_us,Object.keys(r.payload??{}))}>Open for case evidence</button></Show></>;
      }}/></Show>
      <Show when={!provenanceCursor()}><nav class="actions"><button type="button" class="quiet" disabled={busy()||!previous().length} onClick={async()=>{const history=previous();const p=history.at(-1)??null;if(await read('/view',getPage(p))){setPrevious(history.slice(0,-1));setCursor(p);}}}>Previous hunt logs</button>
      <button type="button" class="quiet" disabled={busy()||!v().has_more} onClick={async()=>{const next=v().next_cursor;if(next&&await read('/view',getPage(next))){setPrevious([...previous(),cursor()]);setCursor(next);}}}>Next hunt logs</button></nav></Show>
    </>}</Show>
  </details>;
}
