import { createEffect, createSignal, For, Show } from 'solid-js';
import { Workspace, type State } from '../workspace';
import { questionExamples } from '../examples';

export default function SqlProposal(props:{app:Workspace;state:()=>State;sql:()=>string;from:()=>string;to:()=>string;apply:(sql:string)=>void;blocked:()=>boolean}) {
  const [question,setQuestion]=createSignal('');
  const [refine,setRefine]=createSignal(false);
  const proposal=()=>props.state().sqlProposal;
  const candidate=()=>{const value=proposal()?.proposal;return value?.kind==='candidate' ? value : null;};
  const clarification=()=>{const value=proposal()?.proposal;return value?.kind==='needs_clarification' ? value : null;};
  createEffect(()=>`${props.sql()}\n${props.from()}\n${props.to()}`,()=>props.app.invalidateSqlProposal());
  createEffect(()=>props.state().notice?.kind==='denied',denied=>{if(denied){setQuestion('');setRefine(false);}});
  return <Show when={props.app.searchTeam()}><details class="sql-proposal" onToggle={event=>{if(event.currentTarget.open)void props.app.readCatalogue();}}>
    <summary>Tell us what you're looking for</summary>
    <p class="muted">Ask for a SQL draft using the current UTC window. Review the suggestion, apply it, then run it when ready.</p>
    <div class="actions" role="group" aria-label="Example questions"><For each={questionExamples}>{example =>
      <button type="button" class="quiet" aria-label={`Use ${example.title} question`} disabled={props.blocked()} onClick={()=>{
        setQuestion(example.question);setRefine(false);props.app.invalidateSqlProposal();
      }}>{example.title}</button>
    }</For></div>
    <Show when={props.state().catalogue && !props.state().catalogue!.generation.available}><p>SQL suggestions are unavailable for this team.</p></Show>
    <form onSubmit={event=>{
      event.preventDefault();void props.app.generateSql({question:question(),from:props.from(),to:props.to(),...(refine() ? {previous_sql:props.sql()} : {})});
    }}>
      <label for="sql-question">What do you want to find?</label><textarea id="sql-question" rows={2} maxlength={2048} required disabled={!!props.state().pending} value={question()} onInput={event=>{setQuestion(event.currentTarget.value);props.app.invalidateSqlProposal();}} />
      <fieldset disabled={props.blocked()}>
        <label class="evidence-choice"><input type="checkbox" checked={refine()} onChange={event=>{setRefine(event.currentTarget.checked);props.app.invalidateSqlProposal();}} /> Refine the current SQL draft</label>
        <Show when={refine()}><p class="muted">Only this selected SQL is included as previous context, up to 2400 bytes.</p></Show>
        <button type="submit" disabled={!question().trim() || props.state().catalogue?.generation.available===false}>Suggest SQL</button>
      </fieldset>
    </form>
    <Show when={proposal()}><section aria-label="SQL proposal">
      <Show when={clarification()}>{item=><p role="status">{item().message}</p>}</Show>
      <Show when={candidate()}>{item=><>
        <h3>Suggested SQL</h3><pre>{item().sql}</pre>
        <For each={item().assumptions}>{assumption=><p>{assumption}</p>}</For>
        <p class="muted">Review the fields, filters and assumptions before using this draft.</p>
        <button type="button" disabled={props.blocked()} onClick={()=>{const sql=props.app.applySqlProposal();if(sql!==null)props.apply(sql);}}>Apply to SQL draft</button>
      </>}</Show>
    </section></Show>
    <Show when={props.state().appliedProposal}><p role="status">Suggested SQL applied to the draft. Run query remains a separate action.</p></Show>
    <Show when={props.state().catalogue}>{catalogue=><details><summary>Available fields</summary><p>{catalogue().relation}</p><ul><For each={catalogue().columns}>{column=><li><code>{column.name}</code> · {column.data_type}</li>}</For></ul></details>}</Show>
  </details></Show>;
}
