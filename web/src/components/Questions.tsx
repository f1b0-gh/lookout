import { createEffect, createMemo, createSignal, For, Show } from 'solid-js';
import { Workspace, type State, type Question } from '../workspace';
export default function Questions(props:{app:Workspace;state:()=>State;blocked:()=>boolean;openEvidence:(id:string)=>void}) {
  const [opened,setOpened]=createSignal(false);
  const [editing,setEditing]=createSignal<Question|null>(null);
  const [objective,setObjective]=createSignal('');
  const [assignee,setAssignee]=createSignal('');
  const [status,setStatus]=createSignal<Question['status']>('to_verify');
  const [links,setLinks]=createSignal<string[]>([]);
  const select=(q:Question|null)=>{setOpened(true);setEditing(q);setObjective(q?.objective ?? '');setAssignee(q?.assignee_id ?? '');setStatus(q?.status ?? 'to_verify');setLinks(q?.evidence_ids ?? []);};
  const confirmedKey = createMemo(()=>props.state().questionSaved?.request_key);
  createEffect(()=>confirmedKey(),key=>{if(key){select(null);setOpened(false);}});
  return <section class="panel questions"><h2>Investigation questions</h2>
    <p class="muted">Checks to make and findings to share.</p>
    <For each={props.state().case?.questions ?? []}>{q=><article class="note">
      <strong>{q.objective}</strong><p>{q.status.replaceAll('_',' ')} · {q.assignee_name}</p>
      <For each={q.evidence_ids}>{(id,index)=><button type="button" class="text-button" disabled={props.blocked()} onClick={()=>props.openEvidence(id)}>Open linked evidence {index()+1}</button>}</For>
      <button type="button" class="quiet" disabled={props.blocked()} onClick={()=>select(q)}>Edit question</button>
    </article>}</For>
    <Show when={!opened()}><button type="button" disabled={props.blocked()} onClick={()=>select(null)}>Add a question</button></Show>
    <Show when={opened()}><form onSubmit={async e=>{e.preventDefault();const q=editing();await props.app.putQuestion({...(q ? {id:q.id,expected_revision:q.revision} : {}),objective:objective(),assignee_id:assignee(),status:status(),evidence_ids:links()});}}>
      <fieldset disabled={props.blocked()}>
        <legend>{editing() ? 'Update question' : 'Add a question'}</legend>
        <label for="question-objective">Question / objective</label><textarea id="question-objective" required maxlength={4096} rows={2} value={objective()} onInput={e=>setObjective(e.currentTarget.value)} />
        <label for="question-assignee">Responsible analyst</label><select id="question-assignee" required value={assignee()} onChange={e=>setAssignee(e.currentTarget.value)}><option value="">Choose an analyst</option><For each={props.state().case?.members ?? []}>{m=><option value={m.id}>{m.name}</option>}</For></select>
        <Show when={props.state().case?.members_has_more}><p>Only the first 200 active team members are listed.</p></Show>
        <label for="question-status">Assessment</label><select id="question-status" value={status()} onChange={e=>setStatus(e.currentTarget.value as Question['status'])}><option value="to_verify">To verify</option><option value="supported">Supported</option><option value="contradicted">Contradicted</option><option value="unknown">Unknown</option></select>
        <p>Evidence references (up to 20). Open evidence to check its contents under your permissions.</p>
        <For each={props.state().case?.recent_evidence ?? []}>{item=><label class="evidence-choice"><input type="checkbox" checked={links().includes(item.id)} onChange={()=>setLinks(previous=>previous.includes(item.id) ? previous.filter(id=>id!==item.id) : [...previous,item.id])} /> Evidence by {item.actor_name} · {item.recorded_at}</label>}</For>
        <Show when={links().some(id=>!props.state().case?.recent_evidence.some(e=>e.id===id))}><p>Older linked references are preserved when you save.</p></Show>
        <div class="actions"><button type="submit">Save question</button><button type="button" class="quiet" onClick={()=>{select(null);setOpened(false);}}>Cancel editing</button></div>
      </fieldset>
    </form></Show>
  </section>;
}
