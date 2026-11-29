import type { Query, Row } from './workspace';
export type Draft = { query: Query; origin: string; warning: string };
const identifier=/^[a-zA-Z_][a-zA-Z0-9_]*$/;
/** Draft only. Authorization, field mapping, SQL admission and execution remain
 * server-owned. A pivot deliberately replaces filters; it is not query lineage. */
export function pivot(source: Query,row: Row,field:string,origin:string,widenMs=0): Draft {
  // Deliberately restricted grammar: bare column projections (or *) and one
  // named relation. Strings, functions, aliases and comments are not mappings.
  const parsed=source.sql.match(/^\s*select\s+(\*|(?:(?:[a-zA-Z_][\w]*|"[a-zA-Z_][\w]*")\s*,\s*)*(?:[a-zA-Z_][\w]*|"[a-zA-Z_][\w]*"))\s+from\s+([a-zA-Z_][\w]*(?:\.[a-zA-Z_][\w]*)?)(?=\s+(?:where|order\s+by|limit|offset)\b|\s*;?\s*$)/i);
  const relation=parsed?.[2];
  const projection=parsed?.[1]==='*' ? null : parsed?.[1]?.split(',').map(c=>c.trim().replaceAll('"',''));
  const columns=Object.keys(row);
  if(!relation || /\b(join|union|intersect|except)\b/i.test(source.sql)
      || !identifier.test(field) || !columns.includes(field) || !columns.length || columns.length>100 || columns.some(c=>!identifier.test(c) || (projection!==null && !projection?.includes(c))))
    throw new Error('Use a simple single-source query with original column names, without expressions or aliases, to prepare a pivot.');
  if([source.from,source.to].some(value=>/\.\d{4,}/.test(value)))
    throw new Error('This event window has finer than millisecond precision; prepare its SQL manually to preserve the window.');
  const value=row[field];
  let literal:string;
  if(typeof value==='string' && value.length<=2048 && !/[\\\x00-\x1f\x7f]/.test(value)) literal=`'${value.replaceAll("'","''")}'`;
  else if(typeof value==='number' && Number.isFinite(value) && (!Number.isInteger(value) || Number.isSafeInteger(value))) literal=String(value);
  else if(typeof value==='boolean') literal=value ? 'TRUE' : 'FALSE';
  else throw new Error('This value cannot be used as a pivot.');
  const from=Date.parse(source.from),to=Date.parse(source.to);
  if(!Number.isFinite(from) || !Number.isFinite(to) || !Number.isFinite(widenMs) || widenMs<0 || to<=from || to-from+2*widenMs>31*86400000)
    throw new Error('Use an increasing event window of at most 31 days.');
  return { query:{sql:`SELECT ${columns.map(c=>`"${c}"`).join(', ')} FROM ${relation} WHERE "${field}" = ${literal} LIMIT 100`,
      from:widenMs ? new Date(from-widenMs).toISOString() : source.from,to:widenMs ? new Date(to+widenMs).toISOString() : source.to},origin,
    warning:`This draft replaces the original filters with ${field}. Review its scope before running.${widenMs ? ' It widens the event window on both sides.' : ' The event window is unchanged.'}` };
}
