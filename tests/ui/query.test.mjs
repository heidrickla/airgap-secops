import test from 'node:test';
import assert from 'node:assert/strict';
import { tokenize, highlight, errorRange, byteToCharIndex, presetSeconds, PRESETS } from '../../ui/query.js';

const types = (q) => tokenize(q).filter((t) => t.type !== 'ws').map((t) => `${t.type}:${t.text}`);

test('tokenizer marks pipes, commands, fields, values and keywords', () => {
  assert.deepEqual(types('sshd user=root | stats count by host'), [
    'word:sshd', 'field:user', 'op:=', 'value:root', 'pipe:|', 'command:stats', 'word:count', 'keyword:by', 'word:host',
  ]);
});

test('operators, quoted strings, numbers, functions and boolean keywords', () => {
  assert.deepEqual(types('a!=1 AND NOT "x y" | where count>20'), [
    'field:a', 'op:!=', 'number:1', 'keyword:AND', 'keyword:NOT', 'string:"x y"', 'pipe:|', 'command:where', 'field:count', 'op:>', 'number:20',
  ]);
  assert.ok(types('| eval n = len(host)').includes('func:len'));
});

test('a command word in the search stage is just a word', () => {
  assert.equal(tokenize('stats').find((t) => t.type !== 'ws').type, 'word');
});

test('tokens cover the query text exactly, so the overlay lines up with the textarea', () => {
  for (const q of ['', 'a | b', 'x="unterminated', 'host=web* | head 5  \n| sort -count', 'é=ü | ✓']) {
    assert.equal(tokenize(q).map((t) => t.text).join(''), q);
  }
});

test('highlight escapes html and keeps the text identical', () => {
  const h = highlight('msg="<b>&"', undefined);
  assert.ok(h.includes('&lt;b&gt;&amp;'));
  assert.equal(h.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>')  .replace(/&quot;/g, '"').replace(/&amp;/g, '&'), 'msg="<b>&"\n');
});

test('error underline lands on the token at the byte offset', () => {
  const q = 'host=web1 | frobnicate x';
  const at = q.indexOf('frobnicate');
  assert.deepEqual(errorRange(q, at), { start: at, end: at + 'frobnicate'.length });
  const h = highlight(q, at);
  assert.match(h, /<span class="[^"]*tk-err[^"]*">frobnicate<\/span>/);
  assert.ok(!/tk-err[^>]*>host/.test(h));
});

test('error offsets are bytes: multibyte text before the error shifts the character index', () => {
  const q = 'user=é | bogus';
  const byteAt = Buffer.byteLength('user=é | ');
  assert.equal(byteToCharIndex(q, byteAt), q.indexOf('bogus'));
  assert.deepEqual(errorRange(q, byteAt), { start: q.indexOf('bogus'), end: q.length });
});

test('an offset at the end underlines the last token; no offset means no underline', () => {
  assert.deepEqual(errorRange('a | stats', 9), { start: 4, end: 9 });
  assert.equal(errorRange('a', undefined), null);
  assert.ok(!highlight('a', undefined).includes('tk-err'));
});

test('time presets', () => {
  assert.deepEqual(PRESETS.map((p) => p.id), ['-15m', '-1h', '-24h', '-7d', '-30d']);
  assert.equal(presetSeconds('-15m'), 900);
  assert.equal(presetSeconds('-7d'), 604800);
  assert.equal(presetSeconds('2026-01-01'), null);
});
