import { Show } from 'solid-js';
import type { DetectrFinding } from '../workspace';

export default function SourceObservation(props: {
  finding: DetectrFinding;
  canPrepare: boolean;
  prepare: () => void;
}) {
  const source = () => props.finding.observation;
  return <section class="panel source-observation" aria-labelledby="source-observation-title">
    <h2 id="source-observation-title">Source observation</h2>
    <Show when={source()?.kind === 'windows.sysmon.10'} fallback={<p>Source event details are unavailable.</p>}>
      <p>Windows Sysmon event 10 · Process access</p>
      <dl>
        <dt>Caller image</dt><dd><code>{source()?.caller_image ?? 'Unknown'}</code></dd>
        <dt>Target image</dt><dd><code>{source()?.target_image ?? 'Unknown'}</code></dd>
        <dt>Granted access mask</dt><dd><code>{source()?.granted_access ?? 'Unknown'}</code></dd>
      </dl>
    </Show>
    <dl>
      <dt>Event time</dt><dd><Show when={props.finding.observed_at} fallback="Unknown">{stamp =>
        <time datetime={stamp()}>{stamp()}</time>
      }</Show></dd>
      <dt>Matched Detectr rule</dt><dd><code>{props.finding.rule_id}</code></dd>
      <dt>Source analytic confidence</dt><dd><Show when={source()?.analytic_confidence} fallback="Unknown">{confidence =>
        <>{confidence().value} on the {confidence().scale} scale</>
      }</Show></dd>
      <dt>Authorization</dt><dd>Unknown</dd>
    </dl>
    <details class="context-details"><summary>Finding provenance</summary>
      <dl>
        <dt>Source occurrence ID</dt><dd><code>{props.finding.source_event_id}</code></dd>
        <Show when={source()}>{observation => <>
          <dt>Windows EventRecordID</dt><dd><code>{observation().event_record_id ?? 'Unknown'}</code></dd>
          <dt>Source file SHA-256</dt><dd><code>{observation().source_sha256}</code></dd>
          <dt>Available to Lookout</dt><dd><time datetime={observation().available_at}>{observation().available_at}</time></dd>
        </>}</Show>
        <dt>Tenant</dt><dd><code>{props.finding.tenant}</code></dd>
        <dt>Candidate ID</dt><dd><code>{props.finding.candidate_id}</code></dd>
        <dt>Receipt SHA-256</dt><dd><code>{props.finding.receipt_sha256}</code></dd>
        <dt>Publication ID</dt><dd><code>{props.finding.publication_id}</code></dd>
      </dl>
    </details>
    <h3>Next check</h3>
    <Show when={source()?.kind === 'windows.sysmon.10'} fallback={<p>Look up the source occurrence ID in the native log and check which operation matched the rule.</p>}>
      <p>Check the service owner’s change record for approval covering this caller, target, access mask, and event time.</p>
    </Show>
    <button class="quiet" type="button" disabled={!props.canPrepare} onClick={props.prepare}>Prepare nearby event search</button>
  </section>;
}
