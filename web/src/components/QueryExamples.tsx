import { For } from 'solid-js';
import { queryExamples } from '../examples';

export default function QueryExamples(props: { load: (sql: string) => void; blocked: () => boolean }) {
  return <details class="query-examples">
    <summary>SQL examples</summary>
    <section aria-label="Example queries">
      <p class="muted">Load an example into the editor, review it, then run it. Your UTC window stays in place. Source and field access are checked when you run.</p>
      <ul class="record-list"><For each={queryExamples}>{example => <li>
        <strong>{example.title}</strong>
        <p>{example.description}</p>
        <pre>{example.sql}</pre>
        <button type="button" class="quiet" disabled={props.blocked()} onClick={() => { if (!props.blocked()) props.load(example.sql); }}>Load {example.title}</button>
      </li>}</For></ul>
    </section>
  </details>;
}
