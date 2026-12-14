export type HuntPredicate = { scope:'component'|'context'; name:string; op:'equal'|'wildcard'|'range'; value:string };
export type SourceDiagnostic = {
  tier:'hot'|'lake'|null; stage:'coverage'|'qualification'|'search'|'hydration'|'recheck';
  start_us:number; end_us:number;
} & ({reason:'server_refusal';code:60|81|115|164|497|516} |
     {reason:'outside_inventory'|'source_unavailable'|'timed_out'|'resource_limit'|'verification_failed'});
export type HuntRequest = {
  request_id:string; hunt_id:string; hunt_reason:string; actor:{issuer:string; subject:string};
  status:string; start_us:number; end_us:number; expires_us:number|null;
  ended_us:number|null; end_actor:{issuer:string;subject:string}|null;
  matched_count:number; available_count:number; problem:string|null; gaps:{start_us:number;end_us:number}[];
  diagnostics?:SourceDiagnostic[]; retry_scheduled?:boolean;
  searched_start_us:number|null; searched_end_us:number|null;
};
export type HuntRow = {
  tenant:string; producer:string; occurrence_id:string; event_time_us:number;
  status:string; hot_id:string|null; payload:Record<string,unknown>|null; next_provenance_cursor?:string|null; provenance:{request_id:string;iocs:string[]}[];
};
export type LinkedHunt = Pick<HuntRequest,'request_id'|'hunt_id'|'hunt_reason'|'actor'|'expires_us'>;
export type UrsusPage = {revision:string;rows:{ordinal:number;occurrence_id:string;event_time_us:number}[]};
export type HuntView = {ursus_page?:UrsusPage;linked_requests?:LinkedHunt[];next_history_cursor?:string|null;valid_until_us:number|null;requests:HuntRequest[];rows:HuntRow[];has_more:boolean;next_cursor:string|null};
export function sourceKey(row:Pick<HuntRow,'tenant'|'producer'|'occurrence_id'>) {
  return JSON.stringify([row.tenant,row.producer,row.occurrence_id]);
}
function atom(input:string):string {
  const value=input.trim();
  if(!value) throw new Error('Enter an indicator value.');
  if(/^(?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)$/.test(value))return value;
  if(/^\d+(?:\.\d+){3}$/.test(value))return JSON.stringify(value);
  if(/^[\d"{[\-]/.test(value)) {
    let parsed:unknown;
    try {parsed=JSON.parse(value);} catch {throw new Error('Use a valid JSON value or quote the text.');}
    if(typeof parsed!=='string')throw new Error('A single scalar value is required.');
    return value;
  }
  return JSON.stringify(input);
}
export type IpEndpoint = 'src_ip'|'dst_ip'|'either_ip';
type EventFilterInputs = {owner?:string; endpoint?:IpEndpoint; address?:string; hostId?:string; hostName?:string};

export function eventFilters({owner, endpoint='src_ip', address, hostId, hostName}:EventFilterInputs) {
  const filters:{field:'owner'|IpEndpoint|'host.id'|'host.name';value:string}[]=[];
  const textFilter=(field:'owner'|'host.id'|'host.name',value?:string)=>{
    if(!value)return;
    if(new TextEncoder().encode(value).length>256 || /[\p{Cc}\p{Cs}]/u.test(value))
      throw new Error(`Enter ${field} using at most 256 UTF-8 bytes without control characters.`);
    filters.push({field,value});
  };
  textFilter('owner',owner);
  if(address)filters.push({field:endpoint,value:address});
  textFilter('host.id',hostId);
  textFilter('host.name',hostName);
  return filters.length?filters:undefined;
}
export function encodeLookup(label:string,definition:string,conditions:HuntPredicate[]):string {
  if(!label.trim() || !definition.trim() || !conditions.length)throw new Error('Enter an indicator, its definition and at least one condition.');
  const predicates=conditions.map(p=>{
    if(!p.name.trim())throw new Error('Enter the indicator member name.');
    const base=JSON.stringify({scope:p.scope,name:p.name,op:p.op}).slice(0,-1);
    if(p.op==='wildcard')return base+',"pattern":'+JSON.stringify(p.value)+'}';
    if(p.op==='equal')return base+',"value":'+atom(p.value)+'}';
    const ends=p.value.split('..');
    if(ends.length!==2 || !ends.some(s=>s.trim()))throw new Error('Enter a range as lower..upper. Either bound may be empty.');
    return base+ends.map((end,i)=>!end.trim()?'':','+JSON.stringify(i?'upper':'lower')+':{"inclusive":true,"value":'+atom(end)+'}').join('')+'}';
  });
  return '{"ioc":'+JSON.stringify(label)+',"definition":'+JSON.stringify(definition)+',"predicates":['+predicates.join(',')+']}';
}
export function statusText(s:{status:string;found:number;available:number}):string {
  if(s.status==='incomplete')return `Incomplete · ${s.found} logs found`;
  if(s.status==='authorization_wait')return `Waiting for authorization · ${s.found} logs found so far`;
  if(s.status==='searching')return `Searching · ${s.found} logs found so far`;
  if(s.status==='ready' && !s.found)return 'No matches in the searched window';
  if(s.status==='publishing'||s.status==='ready')return `${s.available} of ${s.found} logs available`+(s.found>s.available?` · ${s.found-s.available} in preparation`:'');
  return ({released:'Released',expired:'Expired',failed:'Search failed'} as Record<string,string>)[s.status]??'Status unavailable';
}

export function huntTime(us:number):string {
  if (!Number.isSafeInteger(us)) return 'Time outside the display range';
  const ms=Math.floor(us/1000);
  const remainder=String(us-ms*1000).padStart(3,'0');
  return new Date(ms).toISOString().replace('Z',remainder+'Z');
}

export function diagnosticText(d:SourceDiagnostic):string {
  const stage={coverage:'Source coverage',qualification:'Source verification',search:'Indicator search',
    hydration:'Original log read',recheck:'Final source verification'}[d.stage];
  const refusal:Record<number,string>={60:'table unavailable',81:'database unavailable',
    115:'unknown setting',164:'read-only policy rejected the request',497:'access denied',516:'authentication failed'};
  const reason=d.reason==='server_refusal'
    ? refusal[d.code]+' (Antalya '+d.code+')'
    : {outside_inventory:'no source covers this period',source_unavailable:'source unavailable',
        timed_out:'source read timed out',resource_limit:'source read exceeded a resource limit',
        verification_failed:'source results could not be verified'}[d.reason];
  return [d.tier==='hot'?'Hot storage':d.tier==='lake'?'Lake storage':'Source inventory',stage,reason,
    huntTime(d.start_us)+' to '+huntTime(d.end_us)+' (end exclusive)'].join(' · ');
}

export function diagnosticReason(d:SourceDiagnostic):string {
  if(d.reason==='server_refusal'){
    if(d.code===164)return 'A read-only storage policy blocked the search.';
    if(d.code===497 || d.code===516)return 'Storage denied access to the requested data.';
    if(d.code===60 || d.code===81)return 'The requested data source is unavailable.';
    return 'Storage rejected a setting required by the search.';
  }
  return {outside_inventory:'No source covers this period.',source_unavailable:'A data source is unavailable.',
    timed_out:'A data source did not respond in time.',resource_limit:'A storage resource limit interrupted the search.',
    verification_failed:'The source data could not be verified.'}[d.reason];
}

export function searchProblemText(problem:string|null):string {
  const reasons:Record<string,string>={outside_retention:'The requested period is outside retention.',
    coverage_incomplete:'Source coverage is incomplete.',search_interrupted:'The search was interrupted.',
    search_timed_out:'The search timed out.',search_page_limit:'A result page exceeded the size limit.',
    invalid_search_page:'The search returned an invalid result page.',search_boundary_changed:'The search boundary changed.',search_checkpoint_invalid:'The saved search position could not be verified.',
    source_identity_conflict:'Source copies disagree.',
    source_projection_mismatch:'The enrolled source could not verify the original event metadata.',
    source_scope_mismatch:'A log fell outside the authorized scope.',
    unsupported_original_payload:'An original log could not be verified.'};
  return reasons[problem??'']??'The search could not be verified.';
}
