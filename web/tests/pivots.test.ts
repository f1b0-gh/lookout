import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as pivots from '../src/pivots.ts';
const source={sql:'SELECT host, owner FROM events WHERE owner = \'alice\'',from:'2026-11-01T00:00:00Z',to:'2026-11-02T00:00:00Z'};
test('pivot keeps the event window, escapes values and discloses replaced filters',()=>{
  const draft=pivots.pivot(source,{host:"lab' OR 1=1 --",owner:'alice'},'host','evidence:one');
  assert.equal(draft.query.from,source.from);
  assert.equal(draft.query.to,source.to);
  assert.match(draft.query.sql,/host" = 'lab'' OR 1=1 --'/);
  assert.match(draft.warning,/replaces/);
  assert.equal(draft.origin,'evidence:one');
});
test('unsafe identifiers, ambiguous sources and oversized windows are refused',()=>{
  for(const field of ['x; DROP TABLE users','host\\name']) assert.throws(()=>pivots.pivot(source,{[field]:'x'},field,'query:one'));
  assert.throws(()=>pivots.pivot({...source,sql:'SELECT host FROM events JOIN secrets ON true'},{host:'x'},'host','query:one'));
  assert.throws(()=>pivots.pivot(source,{host:'x\\y'},'host','query:one'));
  assert.throws(()=>pivots.pivot(source,{host:'x'},'host','query:one',31*86400000));
  const wider=pivots.pivot(source,{host:'x'},'host','query:one',3600000);
  assert.match(wider.warning,/widens/);
  assert.equal(Date.parse(wider.query.from),Date.parse(source.from)-3600000);
});
test('quoted FROM text, aliases and undeclared result columns cannot change pivot source',()=>{
  for(const sql of ["SELECT 'x FROM decoy ' AS host FROM events",'SELECT user AS host FROM events','SELECT user host FROM events']) {
    assert.throws(()=>pivots.pivot({...source,sql},{host:'lab-a'},'host','query:one'));
  }
  assert.throws(()=>pivots.pivot({...source,sql:'SELECT user FROM events'},{host:'lab-a'},'host','query:one'));
});
test('pivot refuses timestamp precision that the browser cannot represent',()=>{
  assert.throws(()=>pivots.pivot({...source,from:'2026-11-01T00:00:00.000123Z'},{host:'lab-a'},'host','query:one'));
});
test('a rounded large integer cannot become an exact-value pivot',()=>{
  assert.throws(()=>pivots.pivot({...source,sql:'SELECT process FROM events'},{process:9007199254740992},'process','query:one'));
});
