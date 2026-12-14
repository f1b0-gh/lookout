import { createMemo, Show } from 'solid-js';
import type { GuardSummary } from '../workspace';

export default function GuardExplanation(props: {guard?:GuardSummary; receipt:string}) {
  const verified = createMemo(() => {
    const guard = props.guard;
    return guard?.version === 1 && guard.policy_language === 'cedar'
      && Number.isSafeInteger(guard.row_policy_layers) && guard.row_policy_layers > 0
      && (guard.field_policy_language === undefined || ['cedar','dogwood'].includes(guard.field_policy_language))
      && guard.field_restrictions === 'checked' && guard.read_only === true
      && guard.diagnostics === 'protected' ? guard : null;
  });
  return <Show when={verified()}>{guard => <section class="guard-explanation" aria-label="Applied policies">
    <p><strong>Cedar · {guard().row_policy_layers} row policy {guard().row_policy_layers === 1 ? 'layer' : 'layers'}</strong></p>
    <Show when={guard().field_policy_language}>{language => <p><strong>{language() === 'dogwood' ? 'Dogwood' : 'Cedar'} · field access</strong></p>}</Show>
    <p>The SQL guard applied the selected row policies and checked field access across the query.</p>
    <p>Read-only execution.</p>
    <p class="muted">Policy details and rewritten SQL are retained in protected diagnostics for this execution.</p>
    <p class="muted">Execution receipt: <code>{props.receipt}</code></p>
  </section>}</Show>;
}
