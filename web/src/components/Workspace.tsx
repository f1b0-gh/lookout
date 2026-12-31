import { createEffect, createMemo, createSignal, For, Show } from 'solid-js';
import Questions from './Questions';
import EventRows from './EventRows';
import CaseHunts from './CaseHunts';
import ReturnedTimeline from './ReturnedTimeline';
import Pivot from './Pivot';
import QueryHistory from './QueryHistory';
import SavedSearches from './SavedSearches';
import SqlProposal from './SqlProposal';
import QueryExamples from './QueryExamples';
import GuardExplanation from './GuardExplanation';
import SourceObservation from './SourceObservation';
import { observationWindow } from '../exploration';
import { pivot, type Draft } from '../pivots';
import { Workspace as Controller, rateLimitMessage, sourcePath, type State, type Alert, type DetectrFinding, type Execution, type Evidence, type Row } from '../workspace';

const time = (value: string) => {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString().replace('T', ' ').replace('.000Z', 'Z').replace('Z', ' UTC') : value;
};
const originText = (origin: Execution['origin']) => !origin || origin.kind==='unrecorded' ? 'SQL origin was not recorded.'
  : origin.kind==='saved_search' ? 'SQL loaded from a saved search.'
  : origin.kind==='generation' ? (origin.edited ? 'Suggested SQL, edited before execution.' : 'Suggested SQL.')
  : origin.reference_unavailable ? 'Manual SQL; the original draft reference was unavailable.' : 'Manual SQL.';
const cell = (value: unknown) => value === null ? 'null' : typeof value === 'object' ? JSON.stringify(value) : String(value ?? '');
const caseFragment = /^#case\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
const returnKey = 'lookout.return-case';
function replaceFragment(fragment = '') {
  history.replaceState(null, '', location.pathname + fragment);
}
function rememberCase() {
  // Only a validated navigation destination crosses the OIDC redirect. No
  // session, CSRF, query result or draft is persisted in browser storage.
  try {
    sessionStorage.removeItem(returnKey);
    if (caseFragment.test(location.hash)) sessionStorage.setItem(returnKey, location.hash);
  } catch { /* Storage may be disabled; signing in must still work. */ }
}

export default function Workspace() {
  const app: Controller = new Controller((input, init) => {
    const source = sourcePath(app.state.alerts.find(row => row.id === app.state.selectedAlertId));
    const sourceStart = source && (input === source+'/grant/start' || input === '/lookout'+source+'/grant/start');
    if (init?.method === 'POST' && (input === '/api/site-grant/start' || input === '/lookout/api/site-grant/start' || sourceStart)) {
      const headers = new Headers(init.headers);
      headers.set('lookout-interaction-finish', 'redirect');
      return fetch(input, {...init, headers});
    }
    return fetch(input, init);
  });
  const [state, setState] = createSignal<State>(app.state);
  createEffect(() => true, () => {
    const unsubscribe = app.subscribe(value => setState(value));
    const openLink = () => {
      if (!app.state.session) return;
      let destination = location.hash;
      try {
        destination ||= sessionStorage.getItem(returnKey) ?? '';
        sessionStorage.removeItem(returnKey);
      } catch { /* Use the current fragment when storage is unavailable. */ }
      if (destination.startsWith('#source/api/alerts/')) {
        const path = destination.slice('#source'.length);
        const alert = app.state.alerts.find(row => sourcePath(row) === path);
        if (alert) {
          replaceFragment();
          app.selectAlert(alert.id);
          void app.openSourceEvent();
        }
        return;
      }
      const match = caseFragment.exec(destination);
      if (match) { replaceFragment(destination); void app.openCase(match[1]); }
    };
    void app.connect().then(openLink);
    const focus = () => { if (app.state.session) void app.connect(); };
    const restored = (event: PageTransitionEvent) => { if (event.persisted) { app.expire(); void app.connect().then(openLink); } };
    const leaving = (event: BeforeUnloadEvent) => {
      if (app.state.pending || app.state.busy) { event.preventDefault(); event.returnValue = ''; }
    };
    window.addEventListener('focus', focus);
    window.addEventListener('pageshow', restored);
    window.addEventListener('hashchange', openLink);
    window.addEventListener('beforeunload', leaving);
    return () => {
      unsubscribe(); app.dispose();
      window.removeEventListener('focus', focus);
      window.removeEventListener('pageshow', restored);
      window.removeEventListener('hashchange', openLink);
      window.removeEventListener('beforeunload', leaving);
    };
  });
  createEffect(() => state().session?.expires_at, expires => {
    if (!expires) return;
    const timer = setTimeout(() => app.expire(), Math.max(0, Math.min(2_147_483_647, expires * 1000 - Date.now())));
    return () => clearTimeout(timer);
  });
  return <>
    <header class={`masthead${state().session ? '' : ' masthead-welcome'}`}>
      <a class="brand" href="/" aria-label="Lookout home"><span class="brand-mark" aria-hidden="true">L</span>Lookout</a>
      <Show when={state().session}><span class="workspace-name">Alert explorer</span></Show>
      <Show when={state().session}>{session => <div class="identity"><details class="identity-details"><summary>Account</summary><small>{session().subject}<br />{session().issuer}</small></details><button class="quiet" onClick={() => void app.logout()} type="button">Sign out</button></div>}</Show>
    </header>
    <main id="workspace">
      <Feedback app={app} state={state} global />
      <div class="progress" role="status" aria-live="polite">{state().busy ? 'Working…' : ''}</div>
      <Show when={state().ready} fallback={<p class="loading">Checking your session…</p>}>
        <Show when={state().session?.csrf} keyed fallback={<section class="welcome">
          <h1>Investigations</h1>
          <Show when={!state().logoutPending} fallback={
            <Show when={!state().busy} fallback={<p>Signing out…</p>}>
              <button type="button" onClick={() => void app.logout()}>Retry sign out</button>
            </Show>
          }>
            <p>Access your team’s alerts and investigations.</p>
            <a class="button" href="/auth/login" onClick={rememberCase}>Sign in</a>
          </Show>
        </section>}>
          {(_session) => <SignedIn app={app} state={state} />}
        </Show>
      </Show>
    </main>
  </>;
}

function Feedback(props: { app: Controller; state: () => State; global?: boolean; primaryWait?: number }) {
  const globalNotice = () => !props.state().session || ['session', 'denied'].includes(props.state().notice?.kind ?? '');
  return <>
    <Show when={!!props.global === globalNotice() && props.state().notice}>{notice => <div class={`notice ${notice().kind}`} role={notice().primaryRateLimit && props.primaryWait ? 'timer' : 'alert'}>
      {notice().primaryRateLimit && props.primaryWait !== undefined ? rateLimitMessage(props.primaryWait, false) : notice().message}
      <Show when={notice().authorityChanged}><button class="quiet" type="button" onClick={() => location.reload()}>Reload access</button></Show>
    </div>}</Show>
    <Show when={!props.global && props.state().pending}><div class="notice unknown" role="status">
      <strong>Original save awaiting confirmation</strong><p>Retry confirms the same save. Keep this tab open until confirmation.</p>
      <button disabled={props.state().busy} onClick={() => void props.app.retry()} type="button">Retry original save</button>
    </div></Show>
    <Show when={!props.global && props.state().createdCaseId && !props.state().case}><div class="saved" role="status"><strong>Case created</strong><p>The case was saved. Its details are temporarily unavailable.</p><button disabled={props.state().busy} onClick={() => void props.app.openCase(props.state().createdCaseId!)} type="button">Open created case</button></div></Show>
  </>;
}

function SignedIn(props: { app: Controller; state: () => State }) {
  const [search,setSearch]=createSignal('');
  const accessChanged=createMemo(()=>!!props.state().notice?.authorityChanged);
  createEffect(()=>accessChanged(),changed=>{if(changed)setSearch('');});
  const blocked=()=>props.state().busy || !!props.state().pending;
  const retryAt = () => {
    const grant = props.state().siteGrant;
    return grant?.state === 'rate_limited' ? grant.retryAt : 0;
  };
  const [now, setNow] = createSignal(Date.now());
  const returnsToApp = () => {
    const grant = props.state().siteGrant;
    return grant?.state === 'interaction' && grant.returns_to_app === true;
  };
  const sourceReturns = () => {
    const grant = props.state().sourceGrant;
    return grant?.state === 'interaction' && grant.returns_to_app === true;
  };
  const primaryWait = () => Math.max(0, Math.ceil((retryAt() - now()) / 1000));
  createEffect(retryAt, deadline => {
    if (!deadline) return;
    let timer: ReturnType<typeof setTimeout>;
    const tick = () => {
      const current = Date.now();
      setNow(current);
      const left = deadline - current;
      if (left > 0) timer = setTimeout(tick, left % 1000 || 1000);
    };
    tick();
    return () => clearTimeout(timer);
  });
  const active=()=>props.state().case?.alert ?? props.state().alerts.find(a=>a.id===props.state().selectedAlertId);
  const scope=createMemo(()=>active() ? `${active()!.id}:${props.state().selectionVersion}` : null);
  const first=createMemo(()=>!props.state().busy && !props.state().notice && !active() ? props.state().alerts[0]?.id : null);
  createEffect(()=>first(),id=>{if(id && !caseFragment.test(location.hash)) props.app.selectAlert(id);});
  const created=createMemo(()=>props.state().createdCaseId);
  createEffect(()=>created(),id=>{if(id)replaceFragment(`#case/${id}`);});
  const choose=(id:string)=>{if(blocked())return;props.app.selectAlert(id);replaceFragment();};
  const open=async(id:string)=>{await props.app.openCase(id);if(props.state().case?.id===id)replaceFragment(`#case/${id}`);};
  const filtered=()=>props.state().alerts.filter(a=>`${a.title} ${a.source} ${a.external_id} ${a.cases.map(c=>c.title).join(' ')}`.toLowerCase().includes(search().toLowerCase()));
  return <div class="workspace-grid">
    <aside class="inbox" aria-label="Alert inbox">
      <div class="section-title"><h2>Alerts</h2><button class="quiet" disabled={blocked()} onClick={()=>void props.app.connect()} type="button">Refresh</button></div>
      <Show when={props.state().siteGrant}>{grant => <div class="site-access">
        <Show when={grant().state === 'required'} fallback={<>
          <Show when={grant().state === 'pending'}>
            <button type="button" disabled={blocked()} onClick={()=>void props.app.requestSiteGrant()}>Show access request</button>
          </Show>
          <Show when={grant().state === 'interaction' && 'redirect' in grant() && (grant() as {redirect:string}).redirect}>{href =>
            <Show when={returnsToApp()} fallback={<><a href={href()} target="_blank" rel="noopener noreferrer">Open access request</a>
              <details><summary>Consent window missing?</summary>
                <a href={href()} rel="noreferrer">Open access request in this tab</a>
                <p>After reviewing the request, use Back to return to the inbox.</p>
              </details></>}>
              <a href={href()} rel="noreferrer">Open access request</a>
            </Show>}</Show>
          <Show when={!returnsToApp()}>
            <button type="button" disabled={blocked() || primaryWait() > 0} onClick={()=>void props.app.continueSiteGrant()}>Check approval</button>
          </Show>
        </>}>
          <button type="button" disabled={blocked()} onClick={()=>void props.app.requestSiteGrant()}>Request site alert access</button>
        </Show>
      </div>}</Show>
      <label class="sr-only" for="alert-search">Search alerts</label><input id="alert-search" type="search" placeholder="Search alerts…" value={search()} onInput={e=>setSearch(e.currentTarget.value)} />
      <ul class="alerts"><For each={filtered()}>{alert=><li>
        <button class="alert-card" type="button" aria-pressed={active()?.id===alert.id ? 'true' : 'false'} disabled={blocked()} onClick={()=>choose(alert.id)}>
          <strong>{alert.title}</strong><small>{alert.source} · {time(alert.observed_at)}</small>
        </button>
        <Show when={alert.cases.length}><details class="alert-investigations"><summary>Investigations ({alert.cases.length})</summary><For each={alert.cases}>{item=><button class="case-link" type="button" aria-current={props.state().case?.id===item.id ? 'page' : undefined} disabled={blocked()} onClick={()=>void open(item.id)}>{item.title}<small>{item.status} · {item.created_at ? time(item.created_at) : item.id.slice(0,8)}</small></button>}</For></details></Show>
      </li>}</For></ul>
      <Show when={!filtered().length}><p class="empty">{props.state().alerts.length ? 'No matching alerts.' : 'No alerts available.'}</p></Show>
    </aside>
    <div class="investigation">
      <Feedback app={props.app} state={props.state} primaryWait={primaryWait()} />
      <Show when={scope()} keyed fallback={<section class="start"><h1>Select an alert</h1><p>Explore its context and follow the evidence.</p></section>}>
        {(_scope)=> <Show when={active()?.detectr?.site} fallback={<AlertWorkspace app={props.app} state={props.state} blocked={blocked} />}>
          {site => <section class="case-heading"><h1>{active()?.title}</h1><p>{site()}<Show when={props.state().alerts.find(a=>a.id===active()?.id)?.observed_at}>{at => <> · {time(at())}</>}</Show></p>
            <p>Publication <code>{active()?.detectr?.publication_id}</code></p>
            <Show when={sourcePath(active())}>{path => <section aria-label="Source log">
              <a href={'.'+path()} onClick={e=>{e.preventDefault();void props.app.openSourceEvent();}}>Open source log</a>
              <Show when={props.state().sourceGrant}>{grant => <div class="site-access">
                <Show when={grant().state === 'required' || grant().state === 'pending'}>
                  <button disabled={blocked()} type="button" onClick={()=>void props.app.sourceGrantCommand('start')}>Request source log access</button>
                </Show>
                <Show when={grant().state === 'interaction' && (grant() as {redirect:string}).redirect}>{href =>
                  <Show when={sourceReturns()} fallback={<><a href={href()} target="_blank" rel="noopener noreferrer">Open source log access request</a>
                  <p>After approval, return to this tab and select Check source log approval.</p>
                  <details><summary>Access window unavailable?</summary><a href={href()} rel="noreferrer">Open source log access request in this tab</a></details></>}>
                    <a href={href()} rel="noreferrer">Open source log access request</a>
                  </Show>}</Show>
                <Show when={grant().state !== 'required' && !sourceReturns()}>
                  <button disabled={blocked()} type="button" onClick={()=>void props.app.sourceGrantCommand('continue')}>Check source log approval</button>
                </Show>
              </div>}</Show>
              <Show when={props.state().sourceContent}>{content => <pre>{content()}</pre>}</Show>
            </section>}</Show></section>}
        </Show>}
      </Show>
    </div>
  </div>;
}

function AlertContext(props: { context: string | null }) {
  return <p class="alert-context" data-testid="alert-context">{props.context ?? 'No alert context was supplied. Missing information remains unknown.'}</p>;
}

const classScore = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 2 });

function DetectrScores(props: { finding: DetectrFinding }) {
  return <section class="detectr-scores" aria-label="Kumo advice">
    <h2>Kumo advice</h2>
    <Show when={props.finding.advice.length} fallback={<p>No scores published.</p>}>
      <For each={props.finding.advice}>{item => <div>
        <h3>{item.model_revision}</h3>
        <table><caption>Uncalibrated class scores</caption>
          <thead><tr><th scope="col">Class</th><th scope="col">Class score</th></tr></thead>
          <tbody><For each={Object.entries(item.classes)}>{([name, probability]) =>
            <tr><th scope="row">{name}</th><td title={String(probability)}>{classScore.format(probability)}</td></tr>
          }</For></tbody>
        </table>
        <details class="context-details"><summary>Score provenance</summary>
          <p>Profile SHA-256 <code>{item.profile_sha256}</code></p>
          <p>Result SHA-256 <code>{item.result_sha256}</code></p>
          <p>Publication ID <code>{item.publication_id}</code></p>
        </details>
      </div>}</For>
      <Show when={props.finding.advice_has_more}><p>Showing the four most recently accepted score publications.</p></Show>
    </Show>
  </section>;
}

function AlertWorkspace(props:{app:Controller;state:()=>State;blocked:()=>boolean}) {
  const alert=()=>props.state().case?.alert ?? props.state().alerts.find(a=>a.id===props.state().selectedAlertId)!;
  const observed=()=>alert()?.detectr ? alert().detectr?.observed_at : props.state().alerts.find(a=>a.id===alert()?.id)?.observed_at;
  const [sql,setSql]=createSignal('');
  const initial=observationWindow(observed());
  const [from,setFrom]=createSignal(initial.from);
  const [to,setTo]=createSignal(initial.to);
  const [draft,setDraft]=createSignal<Draft|null>(null);
  const [pivotValue,setPivotValue]=createSignal('');
  const [pivotField,setPivotField]=createSignal('host');
  const [pivotError,setPivotError]=createSignal('');
  let record!:HTMLDetailsElement, evidencePanel!:HTMLDetailsElement, historyPanel!:HTMLDetailsElement;
  const denied=createMemo(()=>props.state().notice?.kind==='denied');
  createEffect(()=>denied(),value=>{if(value){setDraft(null);setSql('');setFrom('');setTo('');}});
  const pending=createMemo(()=>props.state().notice && props.state().pendingQueryId);
  createEffect(()=>pending(),id=>{if(id && historyPanel)historyPanel.open=true;});
  const prepare=(value:Draft)=>{props.app.invalidateSqlProposal(true);setSql(value.query.sql);setFrom(new Date(value.query.from).toISOString().slice(0,-1));setTo(new Date(value.query.to).toISOString().slice(0,-1));setDraft(value);requestAnimationFrame(()=>document.getElementById('query-sql')?.focus());};
  const openEvidence=(id:string)=>{if(record)record.open=true;if(evidencePanel)evidencePanel.open=true;void props.app.openEvidence(id);};
  const resetWindow=(minutes:number)=>{const next=observationWindow(observed(),minutes);setFrom(next.from);setTo(next.to);};
  const loadManualSql = (value: string) => {
    props.app.invalidateSqlProposal(true);
    props.app.newSearch();
    setSql(value);
    setDraft(null);
    requestAnimationFrame(() => document.getElementById('query-sql')?.focus());
  };
  return <>
    <header class="case-heading">
      <div class="section-title"><small>{alert()?.source}</small><Show when={props.state().case} fallback={<button class="quiet" type="button" disabled={props.blocked()} onClick={()=>void props.app.saveInvestigation()}>Save investigation</button>}>{current=><a href={`/#case/${current().id}`}>Share investigation</a>}</Show></div>
      <h1>{props.state().case?.title ?? alert()?.title}</h1>
      <Show when={props.state().case}>{current => <div class="actions">
        <span class="tag" role="status">Case status: {current().status}</span>
        <Show when={current().status !== 'open'}>
          <button type="button" class="quiet" disabled={props.blocked()} onClick={() => void props.app.changeStatus('open')}>Reopen case</button>
        </Show>
        <Show when={current().status === 'open'}>
          <button type="button" class="quiet" disabled={props.blocked()} onClick={() => void props.app.changeStatus('waiting')}>Mark waiting</button>
        </Show>
        <Show when={current().status !== 'closed'}>
          <button type="button" class="quiet" disabled={props.blocked()} onClick={() => void props.app.changeStatus('closed')}>Close case</button>
        </Show>
      </div>}</Show>
      <Show when={alert()?.context || !alert()?.detectr}><AlertContext context={alert()?.context ?? null} /></Show>
      <Show when={alert()?.detectr}>{finding => <>
        <SourceObservation finding={finding()} canPrepare={!props.blocked() && !!observationWindow(finding().observed_at).from}
          prepare={() => {
            resetWindow(5);
            loadManualSql('SELECT ts, id, message FROM logs ORDER BY ts DESC, id DESC LIMIT 50');
          }} />
        <DetectrScores finding={finding()} />
      </>}</Show>
      <details class="context-details"><summary>Alert details</summary><p>{alert()?.title} · {alert()?.external_id} · revision {alert()?.revision}</p><Show when={observed()}><p>Alert timestamp: {time(observed()!)}</p></Show><Show when={props.state().case}>{current=><p>Investigation: {current().status} · revision {current().revision}<Show when={current().conclusion}><span class="conclusion">Recorded conclusion: {current().conclusion}</span></Show></p>}</Show></details>
    </header>
    <section class="panel query-editor" aria-label="Event explorer">
      <h2>Search events</h2>
      <form onSubmit={event=>{event.preventDefault();void props.app.runAlertQuery({sql:sql(),from:`${from()}Z`,to:`${to()}Z`});}}>
        <fieldset disabled={props.blocked()}>
          <div class="time-window"><label>From (UTC)<input type="datetime-local" step="0.001" required value={from()} onInput={e=>setFrom(e.currentTarget.value)} /></label><label>To (UTC)<input type="datetime-local" step="0.001" required value={to()} onInput={e=>setTo(e.currentTarget.value)} /></label></div>
          <Show when={observed()}><div class="window-presets"><span>From alert timestamp:</span><button type="button" class="quiet" onClick={()=>resetWindow(5)}>± 5 min</button><button type="button" class="quiet" onClick={()=>resetWindow(60)}>± 1 hour</button></div></Show>
          <label for="query-sql">SQL</label><textarea id="query-sql" class="sql" rows={3} placeholder="Enter a SELECT query…" spellcheck={false} required maxlength={32768} value={sql()} onInput={e=>setSql(e.currentTarget.value)} />
          <div class="actions"><button type="submit">Run query</button><small>{props.state().case ? 'Results are retained in this investigation.' : 'The first run saves an investigation with this alert’s title.'}</small></div>
        </fieldset>
      </form>
      <QueryExamples blocked={props.blocked} load={loadManualSql} />
      <Show when={draft()}>{value=><div class="pivot-notice" role="status"><strong>SQL draft prepared</strong><p>{value().warning}</p><details><summary>Draft source</summary><code>{value().origin}</code></details></div>}</Show>
      <SqlProposal app={props.app} state={props.state} sql={sql} from={()=>`${from()}Z`} to={()=>`${to()}Z`} apply={value=>{setSql(value);setDraft(null);}} blocked={props.blocked} />
      <SavedSearches app={props.app} state={props.state} sql={sql} load={value=>{setSql(value);setDraft(null);}} blocked={props.blocked} />
      <details><summary>Prepare a pivot from alert context</summary>
        <label>Entity field<select value={pivotField()} onChange={e=>setPivotField(e.currentTarget.value)}><option value="host">Host</option><option value="user">User</option><option value="process">Process</option></select></label>
        <label>Entity value<input value={pivotValue()} onInput={e=>setPivotValue(e.currentTarget.value)} maxlength={2048} /></label>
        <button type="button" disabled={props.blocked() || !pivotValue()} onClick={()=>{try{prepare(pivot({sql:sql(),from:`${from()}Z`,to:`${to()}Z`},{[pivotField()]:pivotValue()},pivotField(),`alert:${alert().id}`));setPivotError('');}catch(e){setPivotError(e instanceof Error?e.message:'Enter a source query and window first.');}}}>Prepare alert SQL draft</button><Show when={pivotError()}><p role="alert">{pivotError()}</p></Show>
      </details>
    </section>
    <Show when={props.state().execution} keyed>{execution=><Results prepare={prepare} openEvidence={openEvidence} execution={execution} app={props.app} state={props.state} blocked={props.blocked} />}</Show>
    <Show when={props.state().case?.id} keyed>{caseId=><CaseHunts caseId={caseId} session={props.state().session!} from={from()} to={to()} readEvidence={(id,at,fields)=>{
      // The analyst opens the verified hot ID through the existing governed
      // execution, selection and evidence-saving workflow.
      const literal=String(id);
      if(!/^-?[0-9]{1,19}$/.test(literal))return;
      const projection=[...new Set(["id","ts",...fields.filter(f=>["host_group","tier","owner","src_ip","dst_ip","message","host_id","host_name"].includes(f))])].join(", ");
      void props.app.runQuery({sql:"SELECT "+projection+" FROM logs WHERE id = "+literal+" LIMIT 2",from:new Date(Math.floor(at/1000)).toISOString(),to:new Date(Math.floor(at/1000)+1).toISOString()});
    }}/>}</Show>
    <Show when={props.state().case}>
      <details class="workspace-disclosure query-history" ref={historyPanel}><summary>Your queries</summary><QueryHistory app={props.app} state={props.state}/></details>
      <details class="workspace-disclosure investigation-record" ref={record}><summary>Investigation notebook <span>{props.state().case?.questions?.length ?? 0} questions · {props.state().case?.recent_evidence.length ?? 0} evidence items</span></summary>
        <Questions app={props.app} state={props.state} blocked={props.blocked} openEvidence={openEvidence} />
        <details class="evidence-section" ref={evidencePanel}><summary>Saved evidence</summary>
          <ul class="record-list"><For each={props.state().case?.recent_evidence ?? []}>{item=><li><button type="button" class="text-button" aria-label={`Open evidence by ${item.actor_name}`} disabled={props.state().busy} onClick={()=>void props.app.openEvidence(item.id)}>{props.state().evidence?.id===item.id ? props.state().evidence!.label : `Evidence by ${item.actor_name}`}</button><small>{time(item.recorded_at)}</small></li>}</For></ul>
          <Show when={!props.state().case?.recent_evidence.length}><p class="empty">No evidence saved yet.</p></Show>
          <Show when={props.state().case?.evidence_has_more}><p class="muted">Showing the 20 most recent evidence references.</p></Show>
          <Show when={props.state().evidence} keyed>{evidence=><EvidenceDetail evidence={evidence} prepare={prepare} disabled={props.blocked()} />}</Show>
        </details>
        <details><summary>Activity</summary><ol class="record-list"><For each={props.state().case?.recent_activity ?? []}>{item=><li><strong>{item.kind.replaceAll('_',' ')}</strong><span>{item.actor_name}</span><small>{time(item.recorded_at)}</small></li>}</For></ol><Show when={props.state().case?.activity_has_more}><p class="muted">Showing the 20 most recent activities.</p></Show></details>
      </details>
    </Show>
  </>;
}

function Results(props: { openEvidence:(id:string)=>void; prepare:(draft:Draft)=>void; execution: Execution; app: Controller; state: () => State; blocked: () => boolean }) {
  const [selected, setSelected] = createSignal<number[]>([]);
  const [label, setLabel] = createSignal('');
  const [note, setNote] = createSignal('');
  const [pivotError, setPivotError] = createSignal('');
  const explore = (row: Row, field: string) => {
    if (!('from' in props.execution.query)) return;
    try { props.prepare(pivot(props.execution.query, row, field, `query:${props.execution.id}`)); setPivotError(''); }
    catch (error) { setPivotError(error instanceof Error ? error.message : 'Cannot prepare this pivot.'); }
  };
  return <section class="panel results">
    <div class="section-title"><h2>Query results</h2><span class="tag" role="status">{props.execution.truncated ? 'Partial result' : 'Confirmed'} · {props.execution.rows.length} {props.execution.rows.length===1 ? 'row' : 'rows'} returned</span></div>
    <Show when={props.execution.truncated}>
      <p class="notice" role="alert">Result truncated. More rows matched than Lookout returned. Narrow the time window or filters before drawing conclusions.</p>
    </Show>
    <Show when={props.execution.truncated === undefined && props.execution.rows.length === 201}>
      <p class="notice" role="alert">This older result reached the row limit. More rows may have matched.</p>
    </Show>
    <details><summary>SQL guard and query</summary><GuardExplanation guard={props.execution.guard} receipt={props.execution.id} /><p>{originText(props.execution.origin)}</p><p>Submitted SQL</p><pre>{props.execution.query.sql}</pre><p>{'from' in props.execution.query ? `${time(props.execution.query.from)} to ${time(props.execution.query.to)} (end excluded)` : 'Event window restricted by your current permissions.'}</p></details>
    <Show when={'from' in props.execution.query ? props.execution.query : null}>{query=><Pivot query={query()} rows={props.execution.rows} origin={`query:${props.execution.id}`} prepare={props.prepare} disabled={props.blocked()} />}</Show>
    <Show when={'from' in props.execution.query ? props.execution.query : null}>{query=><ReturnedTimeline rows={props.execution.rows} query={query()} origin={`query:${props.execution.id}`} prepare={props.prepare} disabled={props.blocked()} />}</Show>
    <Show when={pivotError()}><p role="alert">{pivotError()}</p></Show>
    <Rows explore={'from' in props.execution.query ? explore : undefined} rows={props.execution.rows} selected={selected()} disabled={props.blocked()} selectionDisabled={!!props.state().saved} toggle={index => setSelected(previous => previous.includes(index) ? previous.filter(i => i !== index) : [...previous, index].sort((a, b) => a - b))} />
    <Show when={selected().length > 0 || props.state().saved} fallback={<p>{props.execution.rows.length ? 'Select rows to save an observation and note.' : 'No matching rows were returned.'}</p>}>
      <Show when={!props.state().saved}><form onSubmit={event => { event.preventDefault(); void props.app.saveEvidence({ label: label(), note: note(), row_indices: selected() }); }}>
        <fieldset disabled={props.blocked() || !!props.state().saved}>
          <p class="muted">{selected().length} rows selected</p>
          <label for="evidence-label">Evidence label</label><input id="evidence-label" value={label()} onInput={e => setLabel(e.currentTarget.value)} required maxlength={256} />
          <label for="evidence-note">Investigation note</label><textarea id="evidence-note" value={note()} onInput={e => setNote(e.currentTarget.value)} rows={4} required maxlength={8192} placeholder="Record what you observed, what remains uncertain, and the next check." />
          <div class="actions"><button disabled={!selected().length} type="submit">Save evidence and note</button></div>
        </fieldset>
      </form></Show>
    </Show>
    <Show when={props.state().saved}>{saved => <div class="saved" role="status"><strong>Evidence and note saved</strong><p>Case revision {saved().revision}. Another authorized analyst can open this evidence from the case.</p><button class="quiet" disabled={props.state().busy} onClick={() => props.openEvidence(saved().evidence_id)} type="button">Read saved evidence</button></div>}</Show>
  </section>;
}

function Rows(props: { rows: Row[]; selected?: number[]; toggle?: (index: number) => void; explore?: (row: Row, field: string) => void; disabled?: boolean; selectionDisabled?:boolean }) {
  return <EventRows {...props} />;
}

function EvidenceDetail(props: { evidence: Evidence; prepare:(draft:Draft)=>void; disabled:boolean }) {
  const window = () => 'from' in props.evidence.query ? props.evidence.query : null;
  const [pivotError, setPivotError] = createSignal('');
  const explore = (row: Row, field: string) => {
    const query = window(); if (!query) return;
    try { props.prepare(pivot(query, row, field, `evidence:${props.evidence.id}`)); setPivotError(''); }
    catch (error) { setPivotError(error instanceof Error ? error.message : 'Cannot prepare this pivot.'); }
  };
  return <section class="panel evidence">
    <p class="eyebrow">Saved observation</p><h2>{props.evidence.label}</h2>
    <p>Saved by <strong>{props.evidence.actor.name}</strong> · {time(props.evidence.recorded_at)}</p>
    <Show when={props.evidence.query.truncated}>
      <p class="notice" role="alert">The original result was truncated. This observation contains selected rows from a partial result.</p>
    </Show>
    <Show when={window()}>{query=><Pivot query={query()} rows={props.evidence.rows} origin={`evidence:${props.evidence.id}`} prepare={props.prepare} disabled={props.disabled} />}</Show>
    <Show when={pivotError()}><p role="alert">{pivotError()}</p></Show>
    <Rows rows={props.evidence.rows} explore={window() ? explore : undefined} disabled={props.disabled} />
    <details><summary>Original query and event window</summary><pre>{props.evidence.query.sql}</pre>
      <Show when={window()} fallback={<p class="muted">Event window restricted by your current permissions.</p>}>{value => <p>{time(value().from)} to {time(value().to)} (end excluded)</p>}</Show>
    </details>
    <h3>Investigation notes</h3><For each={props.evidence.notes}>{note => <article class="note"><p data-testid="evidence-note">{note.body}</p><small>{note.actor.name} · {time(note.recorded_at)}</small></article>}</For>
    <Show when={props.evidence.notes_has_more}><p class="muted">Only the 20 most recent notes are available here.</p></Show>
  </section>;
}
