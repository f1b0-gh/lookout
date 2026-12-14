import type { Row } from './workspace';

/** UTC values for the event editor's millisecond-resolution inputs. */
export function observationWindow(value?: string | null, minutes = 5): {from: string; to: string} {
  const stamp = Date.parse(value ?? '');
  const from = new Date(stamp - minutes * 60_000);
  const to = new Date(stamp + minutes * 60_000);
  if (!Number.isFinite(from.getTime()) || !Number.isFinite(to.getTime())
      || from.getUTCFullYear() < 1 || to.getUTCFullYear() > 9999) {
    return {from: '', to: ''};
  }
  return {from: from.toISOString().slice(0, -1), to: to.toISOString().slice(0, -1)};
}

/** Explicit bounded decoding; callers render the returned string as text. */
export function decodeBytes(value:string, encoding:'hex'|'base64'):string {
  if(value.length>8194) throw new Error('Byte preview is limited to 4 KiB.');
  let bytes:Uint8Array;
  if(encoding==='hex') {
    const hex=value.startsWith('\\x') ? value.slice(2) : value;
    if(!/^(?:[0-9a-fA-F]{2})*$/.test(hex)) throw new Error('Expected complete hexadecimal bytes.');
    bytes=Uint8Array.from(hex.match(/../g) ?? [], byte=>parseInt(byte,16));
  } else {
    if(value.length%4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
      throw new Error('Expected canonical base64.');
    const decoded=atob(value);
    if(btoa(decoded)!==value) throw new Error('Expected canonical base64.');
    bytes=Uint8Array.from(decoded,c=>c.charCodeAt(0));
  }
  if(bytes.length>4096) throw new Error('Byte preview is limited to 4 KiB.');
  try { return new TextDecoder('utf-8',{fatal:true}).decode(bytes); }
  catch { throw new Error('These bytes are not valid UTF-8 text.'); }
}

export type Bin = {from:string;to:string;count:number};
/** Distribution of the returned sample only; never a count of the source. */
export function returnedHistogram(rows:Row[],field:string,from:string,to:string):{bins:Bin[];excluded:number} {
  if([from,to].some(value=>/\.\d{4,}/.test(value)))
    throw new Error('This window has finer than millisecond precision; keep its original SQL and time bounds.');
  const start=Date.parse(from),end=Date.parse(to);
  if(!Number.isFinite(start) || !Number.isFinite(end) || end<=start || end-start>31*86400000)
    throw new Error('Use an increasing window of at most 31 days.');
  const count=Math.min(10,end-start);
  const boundaries=Array.from({length:count+1},(_,i)=>start+Math.floor((end-start)*i/count));
  const bins=boundaries.slice(0,-1).map((value,i)=>({from:new Date(value).toISOString(),to:new Date(boundaries[i+1]).toISOString(),count:0}));
  let excluded=0;
  for(const row of rows) {
    const value=row[field];
    // Never guess a timezone or silently round original nanosecond event times.
    if(typeof value!=='string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) { excluded++; continue; }
    const stamp=Date.parse(value);
    const index=Number.isFinite(stamp) ? boundaries.findIndex((boundary,i)=>i<count && stamp>=boundary && stamp<boundaries[i+1]) : -1;
    if(index<0) excluded++; else bins[index].count++;
  }
  return {bins,excluded};
}
