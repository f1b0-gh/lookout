import { test } from 'node:test';
import assert from 'node:assert/strict';
import { diagnosticText, eventFilters, encodeLookup, huntTime, searchProblemText, statusText, sourceKey } from '../src/hunts.ts';

test('large integer indicators retain the exact JSON number token', () => {
  assert.match(encodeLookup('big pid', 'pid', [{name:'pid',scope:'component',op:'equal',value:'9007199254740993'}]), /"value":9007199254740993/);
  assert.throws(() => encodeLookup('pid', 'pid', [{name:'pid',scope:'component',op:'equal',value:'1},"tenant":"other"'}]));
});
test('optional event filters preserve exact values outside indicator predicates', () => {
  assert.equal(eventFilters({}), undefined);
  assert.deepEqual(eventFilters({owner:' Red '}), [{field:'owner', value:' Red '}]);
  assert.deepEqual(eventFilters({address:'::ffff:192.0.2.1'}), [{field:'src_ip', value:'::ffff:192.0.2.1'}]);
  assert.deepEqual(eventFilters({hostId:' Id-1 ', hostName:'Relay.Example'}), [{field:'host.id', value:' Id-1 '}, {field:'host.name', value:'Relay.Example'}]);
  assert.throws(() => eventFilters({hostName:'é'.repeat(129)}));
  assert.throws(() => eventFilters({hostId:'id\u0000'}));
  assert.throws(() => eventFilters({owner:'é'.repeat(129)}));
  assert.throws(() => eventFilters({owner:'red\u0085'}));
});
test('one IP address produces one filter for the chosen endpoint', () => {
  assert.deepEqual(eventFilters({endpoint:'dst_ip', address:'192.0.2.8'}), [{field:'dst_ip', value:'192.0.2.8'}]);
  assert.deepEqual(eventFilters({endpoint:'either_ip', address:'2001:0DB8::7'}), [{field:'either_ip', value:'2001:0DB8::7'}]);
  assert.equal(eventFilters({endpoint:'either_ip', address:''}), undefined);
});
test('source refusals identify the policy, source and exact UTC period', () => {
  const message=diagnosticText({stage:'qualification',tier:'lake',start_us:1,end_us:19,
    reason:'server_refusal',code:164});
  assert.match(message,/Lake storage.*Source verification.*read-only policy.*164/);
  assert.match(message,/\.000001Z to .*\.000019Z \(end exclusive\)/);
  assert.match(huntTime(-1),/23:59:59\.999999Z/);
  assert.equal(searchProblemText('source_projection_mismatch'),'The enrolled source could not verify the original event metadata.');
  assert.equal(searchProblemText('private upstream text'),'The search could not be verified.');
});
test('incomplete zero cannot become no matches and preparation has a known total', () => {
  assert.match(statusText({status:'incomplete',found:0,available:0}), /Incomplete.*0 logs/);
  assert.match(statusText({status:'publishing',found:4,available:3}), /3 of 4 logs available.*1 in preparation/);
});
test('source identity cannot collide across tenant, producer or occurrence', () => {
  assert.notEqual(sourceKey({tenant:'a,b',producer:'c',occurrence_id:'x'}),sourceKey({tenant:'a',producer:'b,c',occurrence_id:'x'}));
});
