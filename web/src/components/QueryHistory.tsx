import { For, Show } from 'solid-js';
import { Workspace, type State, type Attempt } from '../workspace';

const status = (attempt: Attempt) => attempt.result === 'available' ? 'Result saved' : 'Result not confirmed';
export default function QueryHistory(props: { app: Workspace; state: () => State }) {
  const read = (id: string) => void props.app.recoverQuery(id);
  return <section class="panel">
    <h2>Your queries</h2><p class="muted">Personal history. Opening a result checks your current access and never reruns SQL.</p>
    <Show when={props.state().pendingQueryId}>{id => <div class="notice unknown" role="status">
      <strong>Result not confirmed</strong><p>Check whether a result was saved before starting another query.</p>
      <button type="button" disabled={props.state().busy || !!props.state().pending} onClick={() => read(id())}>Check result</button>
    </div>}</Show>
    <Show when={props.state().recoveredAttempt}>{attempt => <p role="status">{props.state().execution ? 'Saved result opened.' : status(attempt())}</p>}</Show>
    <ul class="record-list"><For each={props.state().case?.recent_queries ?? []}>{attempt => <li>
      <strong>{status(attempt)}</strong><small>{attempt.started_at ? new Date(attempt.started_at).toISOString().replace('T', ' ') : 'Submitted in this session'}</small>
      <button type="button" class="quiet" disabled={props.state().busy || !!props.state().pending} onClick={() => read(attempt.id)}>{attempt.result === 'available' ? 'Open result' : 'Check result'}</button>
      <details><summary>Execution details</summary><code>{attempt.id}</code><p>Execution: {attempt.work} · result: {attempt.result} · earlier delivery: unknown</p></details>
    </li>}</For></ul>
    <Show when={!props.state().case?.recent_queries?.length && !props.state().pendingQueryId && !props.state().recoveredAttempt}><p class="empty">No recent queries.</p></Show>
    <Show when={props.state().case?.queries_has_more}><p>Showing your 20 most recent operations.</p></Show>
    <details><summary>Find an earlier operation</summary>
      <form onSubmit={e => { e.preventDefault(); const id = new FormData(e.currentTarget).get('operation'); if (typeof id === 'string') read(id); }}>
        <label>Operation identifier<input name="operation" required pattern="[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" /></label>
        <button class="quiet" disabled={props.state().busy || !!props.state().pending}>Recover by identifier</button>
      </form>
    </details>
  </section>;
}
