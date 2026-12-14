import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeBytes, observationWindow, returnedHistogram } from '../src/exploration.ts';

test('the event editor uses a five-minute window on each side of the source time', () => {
  assert.deepEqual(observationWindow('2026-11-27T00:03:00.123456789Z'), {
    from: '2026-11-26T23:58:00.123',
    to: '2026-11-27T00:08:00.123',
  });
  for (const missing of [null, undefined, '', 'unavailable']) {
    assert.deepEqual(observationWindow(missing), { from: '', to: '' });
  }
});

test('byte inspection decodes text only and refuses invalid or oversized input', () => {
  assert.equal(decodeBytes('\\x48656c6c6f', 'hex'), 'Hello');
  assert.equal(decodeBytes('PHNjcmlwdD4=', 'base64'), '<script>');
  for (const [value, encoding] of [['fff','hex'],['gg','hex'],['ff','hex'],['abc$','base64'],['00'.repeat(4097),'hex']] as const)
    assert.throws(()=>decodeBytes(value, encoding));
});
test('histogram counts only returned rows inside a half-open explicit UTC interval', () => {
  const histogram = returnedHistogram([{ts:'2026-11-01T00:00:00Z'},{ts:'2026-11-01T00:00:05Z'},{ts:'2026-11-01T00:00:10Z'},{ts:'bad'},{ts:'2026-11-01T00:00:00.000001Z'}], 'ts', '2026-11-01T00:00:00Z','2026-11-01T00:00:10Z');
  assert.equal(histogram.bins.reduce((sum,b)=>sum+b.count,0),2);
  assert.equal(histogram.excluded,3);
  assert.equal(histogram.bins[0].from,'2026-11-01T00:00:00.000Z');
  assert.equal(histogram.bins.at(-1)?.to,'2026-11-01T00:00:10.000Z');
  assert.throws(()=>returnedHistogram([], 'ts', 'bad', 'bad'));
  assert.throws(()=>returnedHistogram([], 'ts', '2026-11-01T00:00:00.000001Z', '2026-11-01T00:00:10.000001Z'));
});
