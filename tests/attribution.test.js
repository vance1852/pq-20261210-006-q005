import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { sha256 } from '../common/contracts.js';
import { readCapture } from '../capture/protocol.js';
import { ImageCatalog } from '../images/catalog.js';
import { inspectElf } from '../images/elf.js';
import { attributeCapture } from '../resolve/attribution.js';
import { traceWindow } from '../resolve/trace.js';
import { makeCapture, makeHeader, normalEvents, prepareRig, sample, skidSample } from '../samples/rig.js';import { elfBytes, locations, logicalMap, logicalPc } from '../samples/synthetic-elf.js';

const begin = { kind: 'begin', phase: 'stabilize' };
const end = { kind: 'end', phase: 'stabilize' };
const header = makeHeader('address-check', 'v1');
const shaped = events => makeCapture(header, events);

async function catalogue(t) {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-attribution-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const catalog = new ImageCatalog(join(directory, 'vault'));
  return {
    directory,
    catalog,
    async add(bytes) {
      const digest = sha256(bytes);
      const path = join(directory, digest);
      await writeFile(path, bytes);
      return catalog.register(path);
    },
  };
}

test('ELF uses sized executable functions, collapsed aliases and half-open boundaries', () => {
  const info = inspectElf(elfBytes({ customSymbols: [
    { name: 'weak_alias', offset: 16, size: 16, bind: 2 },
    { name: 'stable_alias', offset: 16, size: 16 },
    { name: 'fuse', offset: 16, size: 16 },
    { name: 'zero_size', offset: 32, size: 0 },
    { name: 'data', offset: 32, size: 16, type: 1 },
    { name: 'undefined_label', offset: 48, size: 16, section: 0 },
  ] }));
  assert.equal(info.buildId, 'ab'.repeat(16));
  assert.equal(info.arch, 'x86_64');
  assert.equal(info.type, 'dyn');
  assert.equal(info.symbolCount, 1);
  assert.deepEqual(info.symbolAt(0x4010n), {
    name: 'fuse', aliases: ['fuse', 'stable_alias', 'weak_alias'],
    start: '0x4010', end: '0x4020', offset: '0x0',
  });
  assert.equal(info.symbolAt(0x401fn).offset, '0xf');
  assert.deepEqual(info.symbolAt(0x4020n), { reason: 'no-symbol' });
  assert.deepEqual(info.symbolAt(0x4030n), { reason: 'no-symbol' });
});

test('unequal overlapping functions preserve an ambiguous subrange', () => {
  const info = inspectElf(elfBytes({ customSymbols: [
    { name: 'outer', offset: 16, size: 24 },
    { name: 'inner', offset: 24, size: 8 },
    { name: 'next', offset: 40, size: 4 },
  ] }));
  assert.equal(info.symbolAt(0x4017n).name, 'outer');
  assert.equal(info.symbolAt(0x4018n).reason, 'ambiguous-symbol');
  assert.equal(info.symbolAt(0x401fn).reason, 'ambiguous-symbol');
  assert.equal(info.symbolAt(0x4020n).name, 'outer');
  assert.equal(info.symbolAt(0x4028n).name, 'next');
});

test('rejects broken object metadata with controlled diagnostics', () => {
  assert.throws(() => inspectElf(Buffer.alloc(40)), { code: 'INVALID_ELF', message: /ELF header/ });
  assert.throws(() => inspectElf(elfBytes({ machine: 3 })), { code: 'INVALID_ELF', message: /machine/ });
  assert.throws(() => inspectElf(elfBytes({ type: 1 })), { code: 'INVALID_ELF', message: /executable or shared/ });
  const missingExec = elfBytes();
  missingExec.writeUInt32LE(4, 68);
  assert.throws(() => inspectElf(missingExec), /no file-backed executable/);
  const badNote = elfBytes();
  badNote.writeUInt32LE(0xffff, 0x184);
  assert.throws(() => inspectElf(badNote), /truncated ELF note body/);
  const badSymbols = elfBytes();
  badSymbols.writeUInt32LE(1, locations.sectionStart + 3 * 64 + 40);
  assert.throws(() => inspectElf(badSymbols), /invalid ELF symbol or string table/);
  const missingStrings = elfBytes();
  missingStrings.writeUInt32LE(8000, locations.symbolStart + 24);
  assert.throws(() => inspectElf(missingStrings), /outside its string table/);
});

test('symbol-free program remains a known image with an unresolved function', () => {
  const bytes = elfBytes();
  bytes.writeBigUInt64LE(0n, 40);
  bytes.writeUInt16LE(0, 60);
  const info = inspectElf(bytes);
  assert.equal(info.symbolCount, 0);
  assert.equal(info.buildId, 'ab'.repeat(16));
  assert.equal(info.symbolAt(0x4010n).reason, 'no-symbol');
});

test('relocated address and a caller on a function boundary use different attribution rules', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const base = 0xffff800000010000n;
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest, base)] },
    begin, sample(logicalPc(32, base), 3, [logicalPc(32, base)]), end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const phase = attribution.phases[0];
  const first = phase.leaves[0].example;
  assert.equal(phase.resolved, 3);
  assert.equal(phase.completeStacks, 3);
  assert.equal(first.seq, 3);
  assert.equal(first.frames[0].symbol, 'rig_trim');
  assert.equal(first.frames[0].fileOffset, '0x1020');
  assert.equal(first.frames[0].virtual, '0x4020');
  assert.equal(first.frames[1].symbol, 'rig_fuse');
  assert.equal(first.frames[1].symbolOffset, '0xf');
  assert.equal(first.frames[1].pc, first.frames[0].pc);
  assert.notEqual(first.frames[1].lookup, first.frames[0].lookup);
});

test('architecture disagreement, unmapped file padding and zero return remain distinct', async t => {
  const { add, catalog } = await catalogue(t);
  const right = await add(elfBytes());
  const wrong = await add(elfBytes({ machine: 183 }));
  const otherBase = 0x70000000n;
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(right.digest), logicalMap(wrong.digest, otherBase, 'other')] },
    begin,
    sample(logicalPc(16, otherBase), 2),
    sample(logicalPc(256), 3),
    sample(logicalPc(16), 4, ['0x0']),
    end,
  ]);
  const [phase] = (await attributeCapture(data, catalog.view())).phases;
  assert.equal(phase.observed, 9);
  assert.equal(phase.resolved, 4);
  assert.equal(phase.completeStacks, 0);
  assert.deepEqual(phase.unresolvedLeaves.map(({ reason, weight }) => [reason, weight]),
    [['outside-file-code', 3], ['wrong-machine', 2]]);
  assert.equal(phase.partialCallers[0].reason, 'invalid-return');
  assert.equal(phase.partialCallers[0].example.leaf.symbol, 'rig_fuse');
});

test('relocation is disallowed for a fixed-address ET_EXEC artifact', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes({ type: 2 }));
  const data = shaped([
    { kind: 'snapshot', mappings: [
      logicalMap(entry.digest, 0x4000n, 'fixed'), logicalMap(entry.digest, 0x9000n, 'relocated'),
    ] },
    begin, sample('0x4010', 6), sample('0x9010', 3), end,
  ]);
  const [phase] = (await attributeCapture(data, catalog.view())).phases;
  assert.equal(phase.resolved, 6);
  assert.equal(phase.leaves[0].example.frames[0].virtual, '0x4010');
  assert.equal(phase.unresolvedLeaves[0].reason, 'outside-file-code');
  assert.equal(phase.unresolvedLeaves[0].weight, 3);
});

test('trace crosses a recorder gap and same-address load with immutable digest attribution', async t => {
  const { add, catalog } = await catalogue(t);
  const before = await add(elfBytes());
  const after = await add(elfBytes({ identity: 0xde, customSymbols: [
    { name: 'replacement', offset: 16, size: 16 },
  ] }));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(before.digest)] },
    begin, sample(logicalPc(16), 4),
    { kind: 'gap', lostSamples: 5 }, sample(logicalPc(16), 3),
    { kind: 'map', mapping: logicalMap(after.digest) }, sample(logicalPc(16), 6), end,
  ]);
  const result = await attributeCapture(data, catalog.view());
  const [phase] = result.phases;
  assert.equal(phase.observed, 13);
  assert.equal(phase.lost, 5);
  assert.equal(phase.resolved, 10);
  assert.equal(phase.firstGap, 4);
  const trace = await traceWindow(data, catalog.view(result.sources), 3, 7);
  assert.equal(trace.before.complete, true);
  assert.equal(trace.after.complete, false);
  assert.equal(trace.before.mappings[0].image, before.digest);
  assert.equal(trace.after.mappings[0].image, after.digest);
  assert.deepEqual(trace.records.map(row => row.kind), ['sample', 'gap', 'sample', 'map', 'sample']);
  assert.equal(trace.records[0].frames[0].symbol, 'rig_fuse');
  assert.equal(trace.records[2].frames[0].reason, 'map-gap');
  assert.equal(trace.records[4].frames[0].symbol, 'replacement');
  assert.equal(trace.records[4].frames[0].installedAt, 6);
  await assert.rejects(traceWindow(data, catalog.view(result.sources), 3, 10), { code: 'SEQUENCE_NOT_FOUND' });
});

test('content bytes, rather than a shared path or build ID, identify observed native mappings', async t => {
  const { directory, catalog } = await catalogue(t);
  const rig = prepareRig(directory);
  const installed = await catalog.register(rig.images[0]);
  const other = await catalog.register(rig.images[1]);
  const observed = rig.observe(rig.images[0]);
  assert.notEqual(installed.buildId, other.buildId);
  assert.notEqual(installed.digest, other.digest);
  assert.equal(installed.digest, sha256(await readFile(rig.images[0])));
  const attribution = await attributeCapture(shaped(normalEvents(observed, installed.digest, 4, 16)), catalog.view());
  const leaf = attribution.phases[0].leaves.find(item => item.name === 'rig_fuse');
  assert.equal(leaf.example.frames[0].pc, observed.fuse);
  assert.equal(leaf.example.frames[0].image, installed.digest);
  assert.equal(leaf.example.frames[1].symbol, 'rig_cycle');
  assert.equal(leaf.weight, 4);
  assert.equal(attribution.phases[0].completeStacks, 20);
});

test('a precise sample is responsible for its own instruction and records no window', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, sample(logicalPc(16), 5), end,
  ]);
  const [phase] = (await attributeCapture(data, catalog.view())).phases;
  assert.equal(phase.responsibility.attributed, 5);
  assert.equal(phase.responsibility.precise, 5);
  assert.equal(phase.responsibility.skid, 0);
  const leaf = phase.leaves.find(item => item.name === 'rig_fuse');
  assert.equal(leaf.precise, 5);
  assert.equal(leaf.example.mode, 'precise');
  assert.equal(leaf.example.responsibility.outcome, 'unique');
  assert.deepEqual(leaf.example.responsibility.missing, []);
  assert.equal(leaf.example.window, undefined);
});

test('a skid window inside one function names that function without promoting the successor address', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  // The reported PC is in a later function (rig_cycle); the window lies in rig_fuse.
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    skidSample(logicalPc(48), 7, { start: logicalPc(16), end: logicalPc(28) }),
    end,
  ]);
  const [phase] = (await attributeCapture(data, catalog.view())).phases;
  assert.equal(phase.responsibility.attributed, 7);
  assert.equal(phase.responsibility.skid, 7);
  assert.equal(phase.responsibility.precise, 0);
  assert.equal(phase.leaves.length, 1);
  const leaf = phase.leaves[0];
  assert.equal(leaf.name, 'rig_fuse');
  assert.equal(leaf.skid, 7);
  assert.equal(leaf.precise, 0);
  assert.equal(leaf.example.mode, 'skid');
  assert.deepEqual(leaf.example.responsibility.candidates.map(item => item.name), ['rig_fuse']);
  assert.equal(leaf.example.responsibility.displayed.symbol ?? leaf.example.frames[0].symbol, 'rig_cycle');
  assert.deepEqual(leaf.example.window, { start: logicalPc(16), end: logicalPc(28) });
});

test('a window spanning several functions is limited to candidates and keeps its observed path', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    skidSample(logicalPc(32), 9, { start: logicalPc(16), end: logicalPc(64) }, [logicalPc(64)]),
    end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const [phase] = attribution.phases;
  assert.equal(phase.responsibility.attributed, 0);
  assert.equal(phase.responsibility.limitedWeight, 9);
  assert.equal(phase.leaves.length, 0);
  assert.equal(phase.responsibility.limited.length, 1);
  const group = phase.responsibility.limited[0];
  assert.deepEqual(group.candidates.map(item => item.name), ['rig_cycle', 'rig_fuse', 'rig_trim']);
  assert.deepEqual(group.observedAt, [3]);
  assert.equal(group.skid, 9);
  const example = group.examples[0];
  assert.equal(example.mode, 'skid');
  assert.equal(example.responsibility.spansFunctions, true);
  assert.equal(example.frames[0].symbol, 'rig_trim');
  assert.equal(example.responsibility.positions[1].symbol, 'rig_cycle');
  const trace = await traceWindow(data, catalog.view(attribution.sources), 3, 3);
  assert.equal(trace.records[0].responsibility.outcome, 'limited');
  assert.equal(trace.records[0].responsibility.displayed.name, 'rig_trim');
});

test('a window outside function bytes or executable segments reports its specific missing evidence', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    // Padding inside the executable segment but between sized functions.
    skidSample(logicalPc(16), 3, { start: logicalPc(0x48), end: logicalPc(0x50) }),
    // Unmapped bytes: outside any executable mapping.
    skidSample(logicalPc(16), 2, { start: '0x70000000', end: '0x70000010' }),
    end,
  ]);
  const [phase] = (await attributeCapture(data, catalog.view())).phases;
  assert.equal(phase.responsibility.attributed, 0);
  assert.equal(phase.responsibility.limitedWeight, 0);
  const reasons = phase.responsibility.unresolved.map(item => [item.reason, item.weight]);
  assert.ok(reasons.some(([reason]) => reason === 'outside-function-bytes'));
  assert.ok(reasons.some(([reason]) => reason === 'window-not-fully-mapped'));
});

test('skid records require an explicit bounded window and cannot borrow precise semantics', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const header = makeHeader('address-check', 'v1');
  const drain = bytes => [...readCapture(bytes).events];
  const unbounded = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, { kind: 'sample', mode: 'skid', frames: [{ pc: logicalPc(16), role: 'pc' }], weight: 1 }, end,
  ]);
  assert.throws(() => drain(unbounded), /skid sample must declare/);
  const oversized = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    { kind: 'sample', mode: 'skid', skid: { start: logicalPc(16), end: '0x60002000' },
      frames: [{ pc: logicalPc(16), role: 'pc' }], weight: 1 },
    end,
  ]);
  assert.throws(() => drain(oversized), /at most 4096 bytes/);
  const withWindow = makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    { kind: 'sample', mode: 'precise', skid: { start: logicalPc(16), end: logicalPc(32) },
      frames: [{ pc: logicalPc(16), role: 'pc' }], weight: 1 },
    end,
  ]);
  assert.throws(() => drain(withWindow), /precise sample cannot declare/);
  const attribution = await attributeCapture(makeCapture(header, [
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, skidSample(logicalPc(16), 4, { start: logicalPc(16), end: logicalPc(32) }), end,
  ]), catalog.view());
  assert.equal(attribution.phases[0].leaves[0].name, 'rig_fuse');
});
