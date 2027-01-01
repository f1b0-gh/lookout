export type Session = { issuer: string; subject: string; csrf: string; expires_at: number };
export type DetectrFinding = {
  tenant: string; publication_id: string; candidate_id: string; receipt_sha256: string;
  source_event_id: string; observed_at?: string | null; rule_id: string;
  observation?: {
    kind: 'windows.sysmon.10';
    source_sha256: string;
    available_at: string;
    event_record_id?: string;
    caller_image?: string;
    target_image?: string;
    granted_access?: string;
    analytic_confidence?: { value: string; scale: string };
  } | null;
  advice: { publication_id: string; result_sha256: string; profile_sha256: string;
    model_revision: string; classes: Record<string, number> }[];
  advice_has_more: boolean;
  site?: string;
  source_event_path?: string;
};
export type Alert = { detectr?: DetectrFinding | null; id: string; team_id?: string; title: string; source: string; external_id: string; revision: string; observed_at: string; context: string | null;
  cases: { id: string; title: string; status: string; revision: number; created_at?: string }[] };
export type Reference = { id: string; actor_id: string; actor_name: string; recorded_at: string };
export type Case = { id: string; title: string; team_id: string; revision: number; status: string; conclusion: string | null;
  alert: Pick<Alert, 'id' | 'title' | 'source' | 'external_id' | 'revision' | 'context' | 'detectr'>;
  recent_evidence: Reference[]; recent_activity: (Reference & { kind: string })[];
  evidence_has_more: boolean; activity_has_more: boolean; questions?:Question[]; members?:{id:string;name:string}[]; members_has_more?:boolean; recent_queries?:Attempt[]; queries_has_more?:boolean };
export type Question = { id:string; objective:string; assignee_id:string; assignee_name:string; status:'to_verify'|'supported'|'contradicted'|'unknown'; revision:number; updated_by:string; updated_at:string; evidence_ids:string[] };
export type Attempt = { id:string; started_at:string|null; work:'started'|'completed'; result:'unconfirmed'|'available'; delivery:'unknown' };
export type Query = { sql: string; from: string; to: string; search_id?:string; search_revision?:number; proposal_id?:string };
export type Row = Record<string, unknown>;
export type GuardSummary = {version:1;policy_language:'cedar';row_policy_layers:number;field_policy_language?:'cedar'|'dogwood';field_restrictions:'checked';read_only:true;diagnostics:'protected'};
export type Execution = { id: string; rows: Row[]; query: {sql:string} & ({from:string;to:string}|{window_availability:'restricted'}); completion: 'complete'; truncated?:boolean; guard?:GuardSummary; origin?:{kind:'manual'|'saved_search'|'generation'|'unrecorded';edited?:boolean;reference_unavailable?:boolean} };
export type Evidence = { id: string; label: string; rows: Row[]; actor: { id: string; name: string }; recorded_at: string;
  query: { id: string; sql: string; truncated?: boolean } & ({ from: string; to: string } | { window_availability: 'restricted' });
  notes: { id: string; body: string; recorded_at: string; actor: { id: string; name: string } }[];
  notes_has_more: boolean; availability: 'available' };
export type Saved = { evidence_id: string; note_id: string; revision: number };
export type Notice = { kind: 'info' | 'denied' | 'unavailable' | 'unknown' | 'session' | 'invalid'; message: string; inboxRead?: boolean; authorityChanged?: boolean; primaryRateLimit?: boolean };
export type SavedSearch = {id:string;team_id:string;owner_id:string;visibility:'private'|'team';title:string;sql:string;revision:number;updated_by:string;updated_at:string};
export type SqlProposal = {id:string|null;proposal:{kind:'candidate';sql:string;assumptions:string[]}|{kind:'needs_clarification';message:string};reference_time:string;expires_in_seconds:number;catalogue_digest:string;from:string;to:string;expiresAt:number};
export type Catalogue = {relation:string;columns:{name:string;data_type:string}[];digest:string;generation:{available:boolean;provider:string|null}};
export type AppliedProposal = {id:string;from:string;to:string;sql:string;expiresAt:number};
export type SearchReceipt = {id:string;revision:number;request_key:string;deleted:boolean};
type Mutation = { kind: 'case' | 'status' | 'evidence' | 'question' | 'search' | 'search-delete'; path: string; body: string; team?:string };
type SiteGrant = {state:'required'|'checking'|'pending'|'ready'} | {state:'interaction';redirect:string;returns_to_app?:boolean};
type GrantView = SiteGrant | {state:'rate_limited'; retryAt:number};

export function rateLimitMessage(wait: number, source: boolean) {
  const check = source ? 'Check source log approval' : 'Check approval';
  return wait > 0
    ? `The access service is limiting requests. Wait ${wait} ${wait === 1 ? 'second' : 'seconds'}, then select ${check}.`
    : `Select ${check} to resume the same request.`;
}

function rateLimitNotice(retryAt: number, source: boolean) {
  const wait = Math.max(0, Math.ceil((retryAt - Date.now()) / 1000));
  const failure = new Failure('info', rateLimitMessage(wait, source));
  if (!source) failure.notice.primaryRateLimit = true;
  return failure;
}

export function sourcePath(alert: Pick<Alert, 'id' | 'detectr'> | undefined): string | null {
  const occurrence = alert?.detectr?.source_event_id;
  if (!alert?.detectr?.site || !occurrence || !/^[0-9a-f]{64}$/.test(occurrence)
      || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(alert.id)) return null;
  const path = `/api/alerts/${alert.id}/source-events/${occurrence}`;
  return alert.detectr.source_event_path === path ? path : null;
}

function publicInteraction(raw: string): string {
  const interaction = /^https:\/\/(?:gnap|home)\.gnappy\.org(\/gnap\/interact\/[0-9a-f]{64})$/.exec(raw);
  if (!interaction || interaction[0] !== raw)
    throw new Failure('invalid', 'The access request returned an invalid interaction.');
  return 'https://home.gnappy.org' + interaction[1];
}

export type State = { sourceGrant: (GrantView & {path:string}) | null; sourceContent: string | null; siteGrant: GrantView | null; ready: boolean; logoutPending: boolean; session: Session | null; alerts: Alert[]; selectedAlertId: string | null; selectionVersion:number; case: Case | null;
  execution: Execution | null; evidence: Evidence | null; saved: Saved | null;
  catalogue:Catalogue|null;sqlProposal:SqlProposal|null;appliedProposal:AppliedProposal|null;
  savedSearches:SavedSearch[];searchNextAfter:string|null;loadedSearch:SavedSearch|null;searchReceipt:SearchReceipt|null;
  pendingQueryId:string|null; recoveredAttempt:Attempt|null; questionSaved:{id:string;revision:number;request_key:string}|null; busy: boolean; notice: Notice | null; pending: Mutation | null; createdCaseId: string | null };
const empty = (): State => ({ sourceGrant:null, sourceContent:null, siteGrant: null, ready: false, logoutPending: false, session: null, alerts: [], selectedAlertId: null, selectionVersion:0, case: null, execution: null,
  evidence: null, saved: null, savedSearches:[],searchNextAfter:null,loadedSearch:null,searchReceipt:null,catalogue:null,sqlProposal:null,appliedProposal:null, pendingQueryId:null, recoveredAttempt:null, questionSaved:null, busy: false, notice: null, pending: null, createdCaseId: null });
const canonicalId = (id: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id);
class Failure extends Error {
  notice: Notice;
  constructor(kind: Notice['kind'], message: string, authorityChanged = false) { super(message); this.notice = { kind, message, ...(authorityChanged ? {authorityChanged:true} : {}) }; }
}
class Stale extends Error {}
class GrantReplyUnavailable extends Error {}
const validQuery=(q:Query)=>{
  const from=Date.parse(q.from),to=Date.parse(q.to);
  return !!q.sql.trim() && new TextEncoder().encode(q.sql).length<=32768
    && Number.isFinite(from) && Number.isFinite(to) && to>from && to-from<=31*86400000;
};

/** Memory-only state. The Rust API owns authorization. A session generation
 * prevents late replies from restoring data after logout or expiry. */
export class Workspace {
  state: State = empty();
  #fetch: typeof fetch;
  #generation = 0;
  #draftVersion = 0;
  #reconnectRequested = false;
  #siteGrantTimer?: ReturnType<typeof setTimeout>;
  #controller = new AbortController();
  #listeners = new Set<(state: State) => void>();
  #sessionChanges?: BroadcastChannel;
  constructor(fetcher: typeof fetch = fetch) {
    this.#fetch = fetcher.bind(globalThis);
    if (typeof window !== 'undefined' && typeof window.BroadcastChannel === 'function') {
      this.#sessionChanges = new window.BroadcastChannel('lookout-session');
      this.#sessionChanges.onmessage = event => {
        if (event.data === 'signed-out') this.expire();
      };
    }
  }
  subscribe(listener: (state: State) => void) {
    this.#listeners.add(listener);
    listener(this.state);
    return () => { this.#listeners.delete(listener); };
  }
  #update(patch: Partial<State>) {
    this.state = { ...this.state, ...patch };
    for (const listener of this.#listeners) listener(this.state);
  }
  #stopSiteGrantPolling() {
    clearTimeout(this.#siteGrantTimer);
    this.#siteGrantTimer = undefined;
  }
  #scheduleSiteGrantCheck(recoverOnFailure = true) {
    this.#stopSiteGrantPolling();
    const generation = this.#generation;
    this.#siteGrantTimer = setTimeout(() => {
      this.#siteGrantTimer = undefined;
      if (generation !== this.#generation || !this.state.session ||
          !['checking', 'interaction', 'pending'].includes(this.state.siteGrant?.state ?? '')) return;
      if (this.state.session.expires_at * 1000 <= Date.now()) { this.expire(); return; }
      if (this.state.busy || this.state.pending) { this.#scheduleSiteGrantCheck(recoverOnFailure); return; }
      void this.siteGrantCommand('continue', recoverOnFailure);
    }, 5000);
  }
  #unconfirmedSiteGrant(action: 'start'|'continue', recoverOnFailure: boolean) {
    const previous = this.state.siteGrant;
    if (!previous || previous.state === 'required' || previous.state === 'rate_limited') {
      this.#update({siteGrant:{state:'checking'}});
    }
    if (recoverOnFailure) this.#scheduleSiteGrantCheck(false);
    const message = action === 'start'
      ? 'Lookout could not confirm the access request.'
      : 'Lookout could not check approval.';
    return new Failure('unavailable', message + (recoverOnFailure
      ? ' Keep this tab open. It will check the same request again automatically.'
      : ' Select Check approval to check the same request again.'));
  }
  #clear() {
    this.#stopSiteGrantPolling();
    this.#generation++;
    this.#reconnectRequested = false;
    this.#controller.abort();
    this.#controller = new AbortController();
    this.#update({ ...empty(), ready: true });
  }
  expire() {
    this.#clear();
    this.#update({ notice: { kind: 'session', message: 'Your session ended. Sign in to continue.' } });
  }
  dispose() {
    this.#sessionChanges?.close();
    this.#listeners.clear();
    this.#clear();
  }

  async #request<T>(path: string, generation: number, body?: string, csrf = this.state.session?.csrf): Promise<T> {
    const grantCommand = path === '/api/site-grant/start' || path === '/api/site-grant/continue';
    const source = sourcePath(this.state.alerts.find(alert => alert.id === this.state.selectedAlertId));
    const sourceCommand = source !== null && (path === source+'/grant/start' || path === source+'/grant/continue');
    const previous = sourceCommand ? this.state.sourceGrant : this.state.siteGrant;
    if ((grantCommand || sourceCommand) && previous?.state === 'rate_limited' && Date.now() < previous.retryAt)
      throw rateLimitNotice(previous.retryAt, sourceCommand);
    const method = body !== undefined ? 'POST' : 'GET';
    try {
      const response = await this.#fetch(path, {
        method, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        keepalive: path === '/auth/logout',
        headers: method === 'POST' ? { 'content-type': 'application/json', 'x-csrf-token': csrf ?? '' } : {},
        ...(body !== undefined && body !== '' ? { body } : {}),
        signal: AbortSignal.any([this.#controller.signal, AbortSignal.timeout(50_000)]),
      });
      if (generation !== this.#generation) throw new Stale();
      if (response.status === 401) {
        if (path === '/auth/session' && !this.state.ready && !this.state.session) {
          // Let a normal challenge finish before navigation. A stalled body
          // must not prevent the user from starting authentication.
          await response.body?.pipeTo(new WritableStream(), {
            signal: AbortSignal.timeout(250),
          }).catch(() => {});
        }
        throw new Failure('session', 'Your session ended. Sign in to continue.');
      }
      if (response.status === 429 && (grantCommand || sourceCommand)) {
        // The holder normalizes Retry-After to whole seconds and enforces it across documents.
        const header = response.headers.get('Retry-After');
        const seconds = header !== null && /^[0-9]+$/.test(header) ? Number(header) : 5;
        const retryAt = Math.min(Number.MAX_SAFE_INTEGER, Date.now() + seconds * 1000);
        // Only the holder knows whether GNAP replaced or ended the continuation.
        const limited = {state:'rate_limited' as const, retryAt};
        if (sourceCommand) this.#update({sourceGrant:{...limited, path:source}, sourceContent:null});
        else this.#update({siteGrant:limited});
        throw rateLimitNotice(retryAt, sourceCommand);
      }
      if (response.status === 204) return undefined as T;
      if ([502, 503, 504].includes(response.status)) {
        // A relay failure can arrive after the holder accepted the operation.
        if (grantCommand) throw new GrantReplyUnavailable();
        if (path === '/api/alerts')
          throw new Failure('unavailable', 'Lookout could not load the alerts. Select Refresh in the inbox to try again.');
      }
      const value = response.status === 403 ? (await response.json().catch(() => null)) ?? {} : await response.json();
      if (generation !== this.#generation) throw new Stale();
      if (response.ok) return value as T;
      // Never display raw diagnostics or interpolate them into HTML.
      if (response.status === 429 && value.error === 'grant_rate_limited') {
        const header = response.headers.get('Retry-After');
        const seconds = header !== null && /^[1-5]$/.test(header) ? Number(header) : 5;
        throw new Failure('info', `Another access request just started. Try again in ${seconds} ${seconds === 1 ? 'second' : 'seconds'}.`);
      }
      if (response.status === 409 && value.error === 'site_grant_conflict' && (grantCommand || sourceCommand)) {
        if (sourceCommand && source) this.#update({sourceGrant:{state:'checking',path:source}, sourceContent:null});
        else this.#update({siteGrant:{state:'checking'}});
        const check = sourceCommand ? 'Check source log approval' : 'Check approval';
        throw new Failure('info', `Approval is unconfirmed. Select ${check} to check the existing request.`);
      }
      if (value.error === 'outcome_unknown') throw new Failure('unknown', 'Confirmation was lost. The operation may have been saved.');
      if (value.error === 'authority_changed') throw new Failure('denied', 'Permissions changed. Reload access before reopening this case.', true);
      if (response.status === 403) {
        if (source && (path === source || path.startsWith(source + '/grant/'))) {
          const previous = this.state.sourceGrant;
          if (path === source && previous?.state === 'rate_limited' &&
              (value.error === 'site_grant_pending' || value.error === 'site_grant_required')) {
            this.#update({sourceContent:null});
            throw rateLimitNotice(previous.retryAt, true);
          }
          const state = value.error === 'site_grant_required' ? {state:'required' as const}
            : value.error === 'site_grant_pending' ? (previous?.state === 'interaction' ? previous : {state:'pending' as const})
            : null;
          this.#update({sourceGrant:state ? {...state,path:source} : null, sourceContent:null});
          if (state) throw new Failure('info', state.state === 'required' ? 'Request access to read this source log.' : 'Source log approval is pending.');
        }
        if (path === '/api/alerts' || grantCommand) {
          const previous = this.state.siteGrant;
          if (path === '/api/alerts' && previous?.state === 'rate_limited' &&
              (value.error === 'site_grant_pending' || value.error === 'site_grant_required')) {
            this.#update({...empty(), session:this.state.session, ready:true, busy:true, siteGrant:previous});
            throw rateLimitNotice(previous.retryAt, false);
          }
          const siteGrant: SiteGrant | null = value.error === 'site_grant_required' ? {state:'required'}
            : value.error === 'site_grant_pending'
              ? (this.state.siteGrant?.state === 'interaction' ? this.state.siteGrant : {state:'pending'}) : null;
          this.#update({...empty(),session:this.state.session,ready:true,busy:true,siteGrant});
          if (siteGrant && siteGrant.state !== 'required') this.#scheduleSiteGrantCheck();
          else this.#stopSiteGrantPolling();
          if (path === '/api/site-grant/continue' && siteGrant?.state === 'required')
            throw new Failure('denied','There is no current access request. Select Request site alert access to continue.');
          if (siteGrant?.state === 'required' && value.access === 'alert_and_linked_log')
            throw new Failure('denied', 'Request read access to the A1 alert and its linked source log.');
          if (siteGrant) throw new Failure('denied', siteGrant.state === 'required'
            ? 'Reading these alerts requires a site access grant.' : 'Your site access request is awaiting approval.');
        }
        throw new Failure('denied', 'Access refused under your current permissions.');
      }
      if (response.status === 409 && path.endsWith('/status'))
        throw new Failure('invalid', 'The case has changed. Refresh it before changing its status.');
      if (response.status === 400 || response.status === 409 || response.status === 422)
        throw new Failure('invalid', 'The request was refused. Check its values or resolve the original operation.');
      throw new Failure('unavailable', 'This information is unavailable. Try reading it again later.');
    } catch (error) {
      if (generation !== this.#generation || error instanceof Stale) throw new Stale();
      if (error instanceof Failure || error instanceof GrantReplyUnavailable) throw error;
      if (grantCommand && (error instanceof TypeError || error instanceof DOMException && error.name === 'TimeoutError'))
        throw new GrantReplyUnavailable();
      throw new Failure(method === 'POST' ? 'unknown' : 'unavailable', method === 'POST'
        ? 'Confirmation was lost. The operation may have been saved.'
        : 'Could not read this information. Check your connection and try again.');
    }
  }
  async #run(work: (generation: number) => Promise<void>, keepNotice = false) {
    if (this.state.busy) return;
    const generation = this.#generation;
    this.#update({ busy: true, ...(keepNotice ? {} : { notice: null }) });
    try { await work(generation); }
    catch (error) {
      if (generation !== this.#generation || error instanceof Stale) return;
      const notice = error instanceof Failure ? error.notice : { kind: 'unavailable' as const, message: 'This operation is unavailable.' };
      if (notice.kind === 'session') this.#clear();
      else if ('authorityChanged' in notice && notice.authorityChanged) {
        const session = this.state.session;
        this.#clear();
        this.#update({session});
      }
      if (notice.kind==='denied') this.#update({savedSearches:[],searchNextAfter:null,loadedSearch:null,searchReceipt:null,catalogue:null,sqlProposal:null,appliedProposal:null});
      if (!(keepNotice && this.state.notice?.kind === 'unknown' && notice.kind !== 'session')) this.#update({ notice });
    } finally {
      if (generation === this.#generation) {
        this.#update({ busy: false, ready: true });
        if (this.#reconnectRequested) {
          this.#reconnectRequested = false;
          await this.connect();
        }
      }
    }
  }
  async openSourceEvent() {
    await this.#run(async generation => {
      const alert = this.state.alerts.find(alert => alert.id === this.state.selectedAlertId);
      const path = sourcePath(alert);
      if (!path || !alert) return;
      this.#update({sourceContent:null});
      const result = await this.#request<{alert_id:string;source_event_id:string;content:string}>(path, generation);
      if (result.alert_id !== alert.id || result.source_event_id !== alert.detectr?.source_event_id ||
          typeof result.content !== 'string' || !result.content.length)
        throw new Failure('invalid', 'The source log does not match the selected alert.');
      this.#update({sourceContent:result.content, sourceGrant:null});
    });
  }
  async sourceGrantCommand(action:'start'|'continue') {
    let ready = false;
    await this.#run(async generation => {
      const path = sourcePath(this.state.alerts.find(alert => alert.id === this.state.selectedAlertId));
      if (!path) return;
      let grant: SiteGrant;
      try {
        grant = await this.#request<SiteGrant>(path+'/grant/'+action, generation, '');
      } catch (error) {
        if (!(error instanceof Failure) || !['unknown','unavailable'].includes(error.notice.kind)) throw error;
        if (!this.state.sourceGrant || this.state.sourceGrant.state === 'required') {
          this.#update({sourceGrant:{state:'checking',path}});
        }
        throw new Failure('unavailable','Lookout could not confirm the source log request. Select Check source log approval to check the same request.');
      }
      if (grant.state === 'interaction') grant.redirect = publicInteraction(grant.redirect);
      else if (grant.state !== 'ready' && grant.state !== 'pending') throw new Failure('invalid','Invalid source log approval status.');
      ready = grant.state === 'ready';
      const previous = this.state.sourceGrant;
      this.#update({sourceGrant:ready ? null : grant.state === 'pending' && previous?.state === 'interaction' ? previous : {...grant,path}});
    });
    if (ready) await this.openSourceEvent();
  }
  async requestSiteGrant() {
    await this.siteGrantCommand('start');
  }
  async continueSiteGrant() {
    await this.siteGrantCommand('continue');
  }
  private async siteGrantCommand(action:'start'|'continue', recoverOnFailure = true) {
    await this.#run(async generation => {
      if (!this.state.session) return;
      this.#stopSiteGrantPolling();
      let grant: SiteGrant;
      try {
        grant = await this.#request<SiteGrant>(`/api/site-grant/${action}`,generation,'');
      } catch (error) {
        if (error instanceof GrantReplyUnavailable) throw this.#unconfirmedSiteGrant(action, recoverOnFailure);
        throw error;
      }
      if (grant.state === 'interaction') {
        grant.redirect = publicInteraction(grant.redirect);
      } else if (grant.state !== 'ready' && grant.state !== 'pending') {
        throw new Failure('unavailable','The access request is unavailable.');
      }
      const ready = grant.state === 'ready';
      const previous = this.state.siteGrant;
      const view = grant.state === 'pending' && previous?.state === 'interaction' ? previous : grant;
      this.#update({siteGrant:ready ? null : view, notice:ready ? null : {kind:'info',message:grant.state === 'interaction'
        ? (grant.returns_to_app === true
          ? 'Review the access request. You will return to Lookout after your decision.'
          : 'Open the access request and review it with the account you used for Lookout. After you submit your decision, return to this tab. The inbox checks again automatically.')
        : view.state === 'pending'
          ? 'GNAP reports that approval is pending. Select Show access request to review it, or keep this tab open if you already submitted your decision.'
          : 'GNAP reports that approval is pending. If you already submitted your decision, keep this tab open. This inbox checks again automatically.'}});
      if (ready) this.#reconnectRequested = true;
      else if (view.state !== 'interaction' || view.returns_to_app !== true) this.#scheduleSiteGrantCheck();
    });
  }
  #inboxFailure(error: unknown): never {
    if (error instanceof Failure) {
      error.notice.inboxRead = true;
      this.#update({alerts:[]});
    }
    throw error;
  }
  async connect() {
    if (this.state.busy) { this.#reconnectRequested = true; return; }
    this.#update({sourceContent:null});
    const firstVisit = !this.state.ready && !this.state.session;
    await this.#run(async generation => {
      let session: Session;
      try { session = await this.#request<Session>('/auth/session', generation); }
      catch (error) {
        // Anonymous discovery is expected; losing an established session is not.
        if (firstVisit && error instanceof Failure && error.notice.kind === 'session') return;
        this.#inboxFailure(error);
      }
      if (!Number.isFinite(session.expires_at) || session.expires_at * 1000 <= Date.now()
          || !session.csrf || !session.subject || !session.issuer)
        throw new Failure('session', 'Your session ended. Sign in to continue.');
      const changed = this.state.session && (this.state.session.csrf !== session.csrf
        || this.state.session.subject !== session.subject || this.state.session.issuer !== session.issuer);
      if (changed) this.#update({ ...empty(), busy: true });
      this.#update({ session });
      const alerts = await this.#request<Alert[]>('/api/alerts', generation)
        .catch(error => this.#inboxFailure(error));
      const selected = alerts.find(row => row.id === this.state.selectedAlertId);
      this.#update({ alerts, siteGrant:null,
        sourceGrant:this.state.sourceGrant?.path === sourcePath(selected) ? this.state.sourceGrant : null,
        ...(this.state.notice?.inboxRead ? {notice:null} : {}),
      });
      this.#stopSiteGrantPolling();
      const open = this.state.case;
      if (open?.alert.detectr) {
        try {
          this.#update({ case: await this.#request<Case>(`/api/cases/${open.id}`, generation) });
        } catch (error) {
          if (error instanceof Failure && error.notice.kind === 'denied')
            throw new Failure('denied', 'Access to this investigation changed.', true);
          throw error;
        }
      }
    }, true);
  }
  async #endBrowserSession(generation: number, csrf?: string) {
    if (csrf) {
      try {
        await this.#request('/auth/logout', generation, '', csrf);
        return;
      } catch (error) {
        // Logout returns 403 when the cached CSRF token no longer matches the cookie.
        if (!(error instanceof Failure && error.notice.kind === 'denied')) throw error;
      }
    }
    const current = await this.#request<Session>('/auth/session', generation);
    await this.#request('/auth/logout', generation, '', current.csrf);
  }
  async logout() {
    const csrf = this.state.session?.csrf;
    if (!csrf && (!this.state.logoutPending || this.state.busy)) return;
    this.#clear();
    this.#update({ logoutPending: true });
    await this.#run(async generation => {
      try { await this.#endBrowserSession(generation, csrf); }
      catch (error) {
        if (error instanceof Stale) throw error;
        if (!(error instanceof Failure && error.notice.kind === 'session'))
          throw new Failure('unknown', 'Lookout could not confirm sign-out. Your browser session may still be active.');
      }
      this.#update({ logoutPending: false });
      this.#sessionChanges?.postMessage('signed-out');
    });
  }
  selectAlert(id: string) {
    if (!this.state.session || this.state.busy || this.state.pending || !this.state.alerts.some(a=>a.id===id)) return;
    if(!this.state.case && this.state.selectedAlertId===id) return;
    this.#update({selectedAlertId:id,sourceGrant:null,sourceContent:null,selectionVersion:this.state.selectionVersion+1,case:null,execution:null,evidence:null,saved:null,pendingQueryId:null,
      recoveredAttempt:null,questionSaved:null,createdCaseId:null,notice:null,savedSearches:[],searchNextAfter:null,loadedSearch:null,searchReceipt:null,catalogue:null,sqlProposal:null,appliedProposal:null});
  }
  async saveInvestigation() {
    const alert=this.state.alerts.find(a=>a.id===this.state.selectedAlertId);
    if(this.state.case || !alert) return;
    if(this.state.createdCaseId) {await this.openCase(this.state.createdCaseId);return;}
    let title='';
    for(const c of alert.title.trim()) {if(new TextEncoder().encode(title+c).length>256)break;title+=c;}
    await this.createCase(alert.id,title || 'Investigation');
  }
  async runAlertQuery(input:Query) {
    if(!this.state.session || this.state.busy || this.state.pending) return;
    const query={...input};
    if(!validQuery(query)) {
      this.#update({notice:{kind:'invalid',message:'Enter SQL and an increasing event window of at most 31 days.'}});return;
    }
    query.from=new Date(query.from).toISOString();
    query.to=new Date(query.to).toISOString();
    const generation=this.#generation, alertId=this.state.selectedAlertId;
    if(!this.state.case) {
      await this.saveInvestigation();
      if(generation!==this.#generation || this.state.selectedAlertId!==alertId || this.state.notice || this.state.pending) return;
    }
    if(this.state.case && this.state.case.alert.id===alertId) await this.runQuery(query);
  }
  async openCase(id: string) {
    if (!this.state.session || this.state.pending || this.state.busy) return;
    const recovering=id===this.state.createdCaseId;
    const confirmedId=recovering ? this.state.createdCaseId : null;
    await this.#run(async generation => {
      this.#update({ selectedAlertId:recovering ? this.state.selectedAlertId : null, case: null, execution: null, evidence: null, saved: null, pendingQueryId:null, recoveredAttempt:null, questionSaved:null, createdCaseId:confirmedId, savedSearches:[],searchNextAfter:null,loadedSearch:null,searchReceipt:null,catalogue:null,sqlProposal:null,appliedProposal:null });
      if (!canonicalId(id)) throw new Failure('invalid', 'Use a valid case identifier.');
      const current=await this.#request<Case>(`/api/cases/${id}`, generation);
      this.#update({ case:current, selectedAlertId:current.alert.id, createdCaseId: null });
      if(recovering) this.#update({alerts:await this.#request<Alert[]>('/api/alerts',generation)});
    });
  }
  async openEvidence(id: string) {
    const current = this.state.case;
    if (!current || this.state.busy) return;
    await this.#run(async generation => {
      this.#update({ evidence: null });
      if (!canonicalId(id)) throw new Failure('invalid', 'Use a valid evidence identifier.');
      this.#update({ evidence: await this.#request<Evidence>(`/api/cases/${current.id}/evidence/${id}`, generation) });
    });
  }
  async runQuery(query: Query) {
    const current = this.state.case;
    if (!current || this.state.pending || this.state.busy) return;
    await this.#run(async generation => {
      this.#update({ execution: null, saved: null });
      if (!validQuery(query))
        throw new Failure('invalid', 'Enter SQL and an increasing event window of at most 31 days.');
      const operation_id=crypto.randomUUID();
      this.#update({ pendingQueryId:operation_id, recoveredAttempt:null });
      try {
        const execution = await this.#request<Execution>(`/api/cases/${current.id}/queries`, generation, JSON.stringify({...this.#querySubmission(query),operation_id}));
        if (execution.completion !== 'complete' || !Array.isArray(execution.rows)) throw new Failure('unknown', 'The query did not return a confirmed result.');
        this.#update({ execution, pendingQueryId:null, case:{...current,recent_queries:[{id:operation_id,started_at:null,work:'completed' as const,result:'available' as const,delivery:'unknown' as const},...(current.recent_queries ?? [])].slice(0,20)} });
      } catch (error) {
        if (error instanceof Failure && error.notice.kind === 'unknown')
          throw new Failure('unknown', 'Query confirmation was lost. Recover this operation to check for a retained result. Running again creates a new execution.');
        throw error;
      }
    });
  }
  async recoverQuery(id:string) {
    const current=this.state.case;
    if(!current || this.state.pending || this.state.busy || !canonicalId(id)) return;
    await this.#run(async generation=>{
      this.#update({execution:null,saved:null,recoveredAttempt:null});
      const recovered=await this.#request<Attempt & {execution?:Execution}>(`/api/cases/${current.id}/queries/${id}`,generation);
      this.#update({recoveredAttempt:recovered,execution:recovered.execution ?? null,
        pendingQueryId:recovered.execution ? null : id,
        case:{...current,recent_queries:(current.recent_queries ?? []).map(item=>item.id===id ? {id:recovered.id,started_at:recovered.started_at,work:recovered.work,result:recovered.result,delivery:recovered.delivery} : item)}});
    });
  }
  async putQuestion(input:{id?:string;expected_revision?:number;objective:string;assignee_id:string;status:Question['status'];evidence_ids:string[]}) {
    const current=this.state.case;
    if(!current || this.state.pending || this.state.busy) return;
    if(!input.objective.trim() || new TextEncoder().encode(input.objective).length>4096 || !canonicalId(input.assignee_id)
       || (input.id!==undefined && !canonicalId(input.id)) || !['to_verify','supported','contradicted','unknown'].includes(input.status)
       || input.evidence_ids.length>20 || input.evidence_ids.some(id=>!canonicalId(id)) || new Set(input.evidence_ids).size!==input.evidence_ids.length) {
      this.#update({notice:{kind:'invalid',message:'Enter a question, an active team assignee and up to 20 evidence references.'}}); return;
    }
    await this.#mutate({kind:'question',path:`/api/cases/${current.id}/questions`,body:JSON.stringify({...input,id:input.id ?? crypto.randomUUID(),expected_revision:input.expected_revision ?? 0,request_key:crypto.randomUUID()})});
  }
  async changeStatus(status: 'open' | 'waiting' | 'closed') {
    const current = this.state.case;
    if (!current || this.state.pending || this.state.busy || status === current.status) return;
    await this.#mutate({
      kind: 'status', path: `/api/cases/${current.id}/status`,
      body: JSON.stringify({status, expected_revision:current.revision, request_key:crypto.randomUUID()}),
    });
  }
  async createCase(alertId: string, title: string) {
    if (!this.state.session || this.state.pending || this.state.busy) return;
    if (!canonicalId(alertId) || !title.trim() || new TextEncoder().encode(title).length > 256) {
      this.#update({ notice: { kind: 'invalid', message: 'Enter a case title of at most 256 bytes.' } });
      return;
    }
    this.#update({ createdCaseId: null });
    await this.#mutate({ kind: 'case', path: '/api/cases', body: JSON.stringify({ alert_id: alertId, title, request_key: crypto.randomUUID() }) });
  }
  async saveEvidence(input: { label: string; note: string; row_indices: number[] }) {
    const current = this.state.case, execution = this.state.execution;
    if (!current || !execution || this.state.pending || this.state.busy) return;
    const bytes = (s: string) => new TextEncoder().encode(s).length;
    if (!input.label.trim() || bytes(input.label) > 256 || !input.note.trim() || bytes(input.note) > 8192
        || !input.row_indices.length || new Set(input.row_indices).size !== input.row_indices.length
        || input.row_indices.some(i => !Number.isInteger(i) || i < 0 || i >= execution.rows.length)) {
      this.#update({ notice: { kind: 'invalid', message: 'Select rows and enter a label (256 bytes maximum) and note (8192 bytes maximum).' } });
      return;
    }
    await this.#mutate({ kind: 'evidence', path: `/api/cases/${current.id}/evidence`,
      body: JSON.stringify({ ...input, query_id: execution.id, request_key: crypto.randomUUID() }) });
  }
  #querySubmission(query:Query):Query {
    const submitted:Query={sql:query.sql,from:query.from,to:query.to},loaded=this.state.loadedSearch,proposal=this.state.appliedProposal;
    if(loaded && loaded.team_id===this.searchTeam() && loaded.sql===query.sql) {
      submitted.search_id=loaded.id;submitted.search_revision=loaded.revision;
    } else if(proposal && Date.parse(proposal.from)===Date.parse(query.from) && Date.parse(proposal.to)===Date.parse(query.to)) {
      submitted.proposal_id=proposal.id;
    }
    return submitted;
  }
  invalidateSqlProposal(resetOrigin=false) {
    this.#draftVersion++;
    this.#update({sqlProposal:null,...(resetOrigin ? {appliedProposal:null} : {})});
  }
  async readCatalogue() {
    const team=this.searchTeam();
    if(!team || !this.state.session || this.state.pending || this.state.busy)return;
    await this.#run(async generation=>{
      this.#update({catalogue:null});
      this.#update({catalogue:await this.#request<Catalogue>(`/api/teams/${team}/catalogue`,generation)});
    });
  }
  async generateSql(input:{question:string;from:string;to:string;previous_sql?:string}) {
    const team=this.searchTeam();
    if(!team || !this.state.session || this.state.pending || this.state.busy)return;
    const bytes=(text:string)=>new TextEncoder().encode(text).length;
    if(!input.question.trim() || bytes(input.question)>2048 || input.question.includes('\0')
       || !validQuery({sql:'SELECT 1',from:input.from,to:input.to})
       || (input.previous_sql!==undefined && (!input.previous_sql.trim() || bytes(input.previous_sql)>2400 || input.previous_sql.includes('\0')))) {
      this.#update({notice:{kind:'invalid',message:'Enter a question (2048 bytes maximum), a valid UTC window and, if selected, previous SQL of at most 2400 bytes.'}});return;
    }
    const version=this.#draftVersion,from=new Date(input.from).toISOString(),to=new Date(input.to).toISOString();
    await this.#run(async generation=>{
      this.#update({sqlProposal:null});
      try {
        const response=await this.#request<Omit<SqlProposal,'from'|'to'|'expiresAt'>>(`/api/teams/${team}/sql-proposals`,generation,JSON.stringify({question:input.question,from,to,...(input.previous_sql!==undefined ? {previous_sql:input.previous_sql} : {})}));
        if(version!==this.#draftVersion || team!==this.searchTeam())return;
        if(!Number.isFinite(response.expires_in_seconds) || response.expires_in_seconds<=0 || response.expires_in_seconds>900
           || (response.proposal.kind==='candidate' && (!response.id || !canonicalId(response.id) || !response.proposal.sql.trim() || bytes(response.proposal.sql)>32768)))
          throw new Failure('unavailable','The SQL proposal was unavailable. Your draft has not changed.');
        this.#update({sqlProposal:{...response,from,to,expiresAt:Date.now()+response.expires_in_seconds*1000}});
      } catch(error) {
        if(error instanceof Failure && error.notice.kind==='unknown')
          throw new Failure('unknown','The proposal response was lost. Your SQL has not changed. You may explicitly request another proposal.');
        throw error;
      }
    });
  }
  applySqlProposal():string|null {
    const current=this.state.sqlProposal;
    if(!current || !this.state.session || this.state.pending || this.state.busy || current.proposal.kind!=='candidate' || !current.id)return null;
    const expired=current.expiresAt<=Date.now();
    const generation=this.#generation;
    const applied={id:current.id,from:current.from,to:current.to,sql:current.proposal.sql,expiresAt:current.expiresAt};
    this.#update({loadedSearch:null,appliedProposal:applied,...(expired ? {notice:{kind:'unavailable' as const,message:'This generation reference expired. You can still run the draft as manual SQL; generation provenance may be unavailable.'}} : {})});
    return generation===this.#generation && this.state.appliedProposal===applied ? current.proposal.sql : null;
  }
  searchTeam():string|null {
    const team=this.state.case?.team_id ?? this.state.alerts.find(a=>a.id===this.state.selectedAlertId)?.team_id;
    return team && canonicalId(team) ? team : null;
  }
  async listSavedSearches(next=false) {
    const team=this.searchTeam(),after=next ? this.state.searchNextAfter : null;
    if(!team || !this.state.session || this.state.pending || this.state.busy || (next && !after))return;
    await this.#run(async generation=>{
      this.#update({savedSearches:[],searchNextAfter:null});
      const page=await this.#request<{items:SavedSearch[];next_after:string|null}>(`/api/teams/${team}/searches${after ? `/after/${after}` : ''}`,generation);
      this.#update({savedSearches:page.items,searchNextAfter:page.next_after});
    });
  }
  async loadSavedSearch(id:string):Promise<SavedSearch|null> {
    const team=this.searchTeam();
    if(!team || !this.state.session || this.state.pending || this.state.busy || !canonicalId(id))return null;
    const startingGeneration=this.#generation;
    let loaded:SavedSearch|null=null;
    await this.#run(async generation=>{
      this.#update({loadedSearch:null,searchReceipt:null,sqlProposal:null,appliedProposal:null});
      loaded=await this.#request<SavedSearch>(`/api/teams/${team}/searches/${id}`,generation);
      this.#update({loadedSearch:loaded});
    });
    return startingGeneration===this.#generation && this.state.loadedSearch===loaded && this.searchTeam()===team ? loaded : null;
  }
  newSearch() {
    if(!this.state.busy && !this.state.pending)this.#update({loadedSearch:null,searchReceipt:null});
  }
  async saveSearch(input:{title:string;sql:string;visibility:SavedSearch['visibility'];update:boolean}) {
    const team=this.searchTeam(),loaded=this.state.loadedSearch;
    if(!team || !this.state.session || this.state.pending || this.state.busy)return;
    const bytes=(text:string)=>new TextEncoder().encode(text).length;
    if(!input.title.trim() || bytes(input.title)>256 || input.title.includes('\0')
       || !input.sql.trim() || bytes(input.sql)>32768 || input.sql.includes('\0')
       || !['private','team'].includes(input.visibility) || (input.update && (!loaded || loaded.team_id!==team))) {
      this.#update({notice:{kind:'invalid',message:'Enter a title (256 bytes maximum) and SQL (32768 bytes maximum). Load a search before updating it.'}});return;
    }
    await this.#mutate({kind:'search',team,path:`/api/teams/${team}/searches`,body:JSON.stringify({
      id:input.update ? loaded!.id : crypto.randomUUID(),expected_revision:input.update ? loaded!.revision : 0,
      title:input.title,sql:input.sql,visibility:input.visibility,request_key:crypto.randomUUID()})});
  }
  async deleteSearch() {
    const team=this.searchTeam(),loaded=this.state.loadedSearch;
    if(!team || !loaded || loaded.team_id!==team || !this.state.session || this.state.pending || this.state.busy)return;
    await this.#mutate({kind:'search-delete',team,path:`/api/teams/${team}/searches/${loaded.id}/delete`,body:JSON.stringify({
      id:loaded.id,expected_revision:loaded.revision,request_key:crypto.randomUUID()})});
  }
  async retry() { if (this.state.pending) await this.#mutate(this.state.pending); }
  async #mutate(command: Mutation) {
    await this.#run(async generation => {
      let confirmed = false;
      try {
        const result = await this.#request<Saved & { id: string }>(command.path, generation, command.body);
        confirmed = true;
        this.#update({ pending: null });
        if(command.kind==='search' || command.kind==='search-delete') {
          const original=JSON.parse(command.body);
          this.#update({searchReceipt:{id:result.id,revision:result.revision,request_key:original.request_key,deleted:command.kind==='search-delete'}});
          if(command.kind==='search-delete')this.#update({loadedSearch:null});
          else {
            const current=await this.#request<SavedSearch>(`/api/teams/${command.team}/searches/${result.id}`,generation);
            if(current.revision!==result.revision || current.sql!==original.sql)
              throw new Failure('invalid','The save was confirmed, but the search has changed again. Reload it before editing further.');
            this.#update({loadedSearch:current});
          }
          this.#update({savedSearches:[],searchNextAfter:null});
          const page=await this.#request<{items:SavedSearch[];next_after:string|null}>(`/api/teams/${command.team}/searches`,generation);
          this.#update({savedSearches:page.items,searchNextAfter:page.next_after});
          return;
        }
        if(command.kind==='question') this.#update({questionSaved:{id:result.id,revision:result.revision,request_key:JSON.parse(command.body).request_key}});
        if (command.kind === 'evidence') this.#update({ saved: result });
        else if(command.kind==='case') this.#update({ case: null, execution: null, evidence: null, saved: null, pendingQueryId:null, recoveredAttempt:null, questionSaved:null, createdCaseId: result.id });
        const id = command.kind === 'case' ? result.id : this.state.case!.id;
        this.#update({ case: await this.#request<Case>(`/api/cases/${id}`, generation) });
        if (command.kind === 'case' || command.kind === 'status') this.#update({ alerts: await this.#request<Alert[]>('/api/alerts', generation), siteGrant:null });
      } catch (error) {
        if (confirmed && command.kind === 'status' && error instanceof Failure && error.notice.kind !== 'session')
          throw new Failure(error.notice.kind === 'denied' ? 'denied' : 'unavailable','Status saved. Refresh the investigation to see the latest details.', error.notice.authorityChanged);
        if((command.kind==='search' || command.kind==='search-delete') && error instanceof Failure && error.notice.kind==='invalid')
          throw new Failure('invalid',confirmed ? 'The save was confirmed, but the search changed again. Reload it before editing further.' : 'The search changed or the request was refused. Reload its current revision before saving your edits.');
        if(confirmed && command.kind==='question' && error instanceof Failure && error.notice.kind!=='session') throw new Failure(error.notice.kind==='denied' ? 'denied' : 'unavailable','Question saved. The case could not be refreshed; reopen it before editing further.',error.notice.authorityChanged);
        if (!confirmed && error instanceof Failure && error.notice.kind === 'unknown') this.#update({ pending: command });
        throw error;
      }
    });
  }
}
