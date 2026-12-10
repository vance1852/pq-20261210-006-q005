import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { jsonBytes, sha256 } from '../common/contracts.js';
import { CaseVault } from '../vault/cases.js';
import { makeCapture, makeHeader, makePolicy, sample } from '../samples/rig.js';
import { elfBytes, logicalMap, logicalPc } from '../samples/synthetic-elf.js';

async function lab(t) {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-vault-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const root = join(directory, 'vault');
  const vault = new CaseVault(root);
  const binary = join(directory, 'rig.so');
  const binaryBytes = elfBytes();
  const image = sha256(binaryBytes);
  await writeFile(binary, binaryBytes);
  const policy = join(directory, 'policy.json');
  const alternate = join(directory, 'alternate.json');
  await writeFile(policy, jsonBytes(makePolicy()));
  await writeFile(alternate, jsonBytes(makePolicy({ maxUnknownBp: 2000 })));
  const capture = join(directory, 'run.ndjson');
  const data = (run = 'run-a', release = 'v1', observed = 18) => makeCapture(makeHeader(run, release), [
    { kind: 'snapshot', mappings: [logicalMap(image)] },
    { kind: 'begin', phase: 'stabilize' },
    sample(logicalPc(16), 2), sample(logicalPc(32), observed),
    { kind: 'end', phase: 'stabilize' },
  ]);
  await writeFile(capture, data());
  return { vault, root, binary, image, policy, alternate, capture, data };
}

test('late-arriving bytes produce an explicit second review while prior report and trace remain stable', async t => {
  const { vault, binary, image, policy, capture } = await lab(t);
  const first = await vault.commit('test-case', 0, capture, policy);
  assert.equal(first.outcome, 'hold');
  assert.equal(first.reused, false);
  assert.deepEqual(first.sources, [{ digest: image, available: false, buildId: null }]);
  const duplicate = await vault.commit('test-case', 0, capture, policy);
  assert.equal(duplicate.receipt, first.receipt);
  assert.equal(duplicate.reused, true);
  await vault.register(binary);
  const earlier = await vault.trace('test-case', 1, 3, 4);
  assert.equal(earlier.records[0].frames[0].reason, 'image-unavailable');
  const second = await vault.commit('test-case', 1, capture, policy);
  assert.equal(second.revision, 2);
  assert.equal(second.outcome, 'pass');
  assert.equal(second.sources[0].buildId, 'ab'.repeat(16));
  const revived = await vault.trace('test-case', 2, 3, 4);
  assert.equal(revived.records[0].frames[0].symbol, 'rig_fuse');
  assert.equal(revived.records[1].frames[0].symbol, 'rig_trim');
  assert.notEqual(revived.receipt, earlier.receipt);
  assert.equal((await vault.replay('test-case', 1)).receipt, first.receipt);
  assert.equal((await vault.replay('test-case')).receipt, second.receipt);
  const latest = await vault.read('test-case');
  assert.equal(latest.receipt.parent, first.receipt);
  assert.equal(latest.receipt.revision, 2);
  assert.deepEqual(latest.report.seal, { lost: 0, observed: 20, sequence: 6 });
});

test('conflicting parallel writers cannot both replace the same parent revision', async t => {
  const { vault, root, binary, policy, alternate, capture } = await lab(t);
  await vault.register(binary);
  await vault.commit('race', 0, capture, policy);
  const one = await vault.read('race', 1);
  const different = join(root, 'changed.ndjson');
  const newCapture = JSON.parse((await readFile(capture, 'utf8')).split('\n')[0]);
  const data = makeCapture(newCapture, [
    { kind: 'snapshot', mappings: [] },
    { kind: 'begin', phase: 'stabilize' }, sample('0x10', 12), { kind: 'end', phase: 'stabilize' },
  ]);
  await writeFile(different, data);
  const replies = await Promise.allSettled([
    vault.commit('race', 1, capture, alternate), new CaseVault(root).commit('race', 1, different, policy),
  ]);
  const accepted = replies.filter(reply => reply.status === 'fulfilled');
  const rejected = replies.filter(reply => reply.status === 'rejected');
  assert.equal(accepted.length, 1);
  assert.equal(rejected.length, 1);
  assert.equal(rejected[0].reason.code, 'STALE_REVISION');
  const records = await vault.history('race');
  assert.equal(records.length, 2);
  assert.equal(records[1].parent, one.receipt.digest);
  assert.equal(records[1].digest, accepted[0].value.receipt);
  assert.equal((await vault.replay('race', 2)).replayed, true);
});

test('equivalent concurrent commits return the same durable receipt', async t => {
  const { vault, binary, root, policy, capture } = await lab(t);
  await vault.register(binary);
  const results = await Promise.all([
    vault.commit('equivalent', 0, capture, policy),
    new CaseVault(root).commit('equivalent', 0, capture, policy),
  ]);
  assert.equal(results[0].receipt, results[1].receipt);
  assert.deepEqual(results.map(result => result.reused).sort(), [false, true]);
  assert.deepEqual(await readdir(join(root, 'cases', 'equivalent')), ['0001.json']);
  assert.equal((await vault.history('equivalent')).length, 1);
});

test('malformed input, stale expectations and identity changes leave the accepted revision intact', async t => {
  const { vault, policy, capture, data } = await lab(t);
  const first = await vault.commit('fixed', 0, capture, policy);
  await writeFile(capture, data('another-run'));
  await assert.rejects(vault.commit('fixed', 1, capture, policy), { code: 'CASE_IDENTITY' });
  await writeFile(capture, data('run-a', 'v1', 15));
  await assert.rejects(vault.commit('fixed', 0, capture, policy), { code: 'STALE_REVISION' });
  await writeFile(capture, data().subarray(0, data().length - 2));
  await assert.rejects(vault.commit('fixed', 1, capture, policy), { code: 'UNSEALED_CAPTURE' });
  const history = await vault.history('fixed');
  assert.deepEqual(history.map(record => record.digest), [first.receipt]);
  await assert.rejects(vault.read('fixed', 2), { code: 'CASE_NOT_FOUND' });
});

test('an interrupted staging write has no published receipt and later correction can proceed', async t => {
  const { vault, root, policy, capture, alternate } = await lab(t);
  const first = await vault.commit('interrupted', 0, capture, policy);
  const stage = join(root, 'cases', 'interrupted', '.stage-killed-writer');
  await writeFile(stage, '{"revision":2');
  assert.equal((await vault.history('interrupted')).length, 1);
  const second = await vault.commit('interrupted', 1, capture, alternate);
  assert.equal((await vault.history('interrupted'))[1].parent, first.receipt);
  assert.equal(second.revision, 2);
  assert.equal(await readFile(stage, 'utf8'), '{"revision":2');
});

test('replay checks the content of evidence, including formerly available images', async t => {
  const { vault, root, binary, image, policy, capture } = await lab(t);
  await vault.register(binary);
  await vault.commit('corruption', 0, capture, policy);
  const { receipt } = await vault.read('corruption');
  const imagePath = join(root, 'objects', 'images', image);
  await unlink(imagePath);
  await assert.rejects(vault.replay('corruption'), { code: 'EVIDENCE_INTEGRITY', message: /pinned image.*unavailable/ });
  await vault.register(binary);
  assert.equal((await vault.replay('corruption')).replayed, true);
  const capturePath = join(root, 'objects', 'capture', receipt.capture);
  const original = await readFile(capturePath);
  await writeFile(capturePath, Buffer.concat([original, Buffer.from('\n')]));
  await assert.rejects(vault.replay('corruption'), { code: 'EVIDENCE_INTEGRITY', message: /raw capture.*different bytes/ });
});

test('receipt chain detects rewritten predecessors and revision gaps', async t => {
  const { vault, root, capture, policy, alternate } = await lab(t);
  await vault.commit('chain', 0, capture, policy);
  await vault.commit('chain', 1, capture, alternate);
  const directory = join(root, 'cases', 'chain');
  const original = await readFile(join(directory, '0001.json'));
  const rewritten = { ...JSON.parse(original), capture: 'a'.repeat(64) };
  await writeFile(join(directory, '0001.json'), jsonBytes(rewritten));
  await assert.rejects(vault.history('chain'), { code: 'EVIDENCE_INTEGRITY', message: /place in history/ });
  await unlink(join(directory, '0001.json'));
  await assert.rejects(vault.history('chain'), { code: 'EVIDENCE_INTEGRITY', message: /missing or unexpected revision/ });
});

test('committed skid evidence exposes responsible candidates and joint limits through show and trace', async t => {
  const { vault, binary, image, policy } = await lab(t);
  await vault.register(binary);
  const directory = await mkdtemp(join(tmpdir(), 'airbench-skid-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const capture = join(directory, 'skid.ndjson');
  const jointPolicy = join(directory, 'joint.json');
  // A window spanning rig_fuse and rig_trim leaves two candidates for one batch. Both
  // are watched and both would cross their cap if the whole batch were theirs, but the
  // batch is shared, so the crossings cannot all be true at once.
  const data = makeCapture(makeHeader('run-skid', 'v1'), [
    { kind: 'snapshot', mappings: [logicalMap(image)] },
    { kind: 'begin', phase: 'stabilize' },
    { kind: 'sample', mode: 'skid', weight: 10,
      skid: { start: logicalPc(16), end: logicalPc(0x50) }, frames: [{ pc: logicalPc(0x50), role: 'pc' }] },
    { kind: 'end', phase: 'stabilize' },
  ]);
  await writeFile(capture, data);
  await writeFile(jointPolicy, jsonBytes(makePolicy({ maxLostBp: 10000, maxUnknownBp: 10000,
    minCompleteStackBp: 0, mode: 'skid', watch: [
      { symbol: 'rig_fuse', maxShareBp: 6000, maxIncreaseBp: 0 },
      { symbol: 'rig_trim', maxShareBp: 6000, maxIncreaseBp: 0 },
    ] })));
  const review = await vault.commit('skid-case', 0, capture, jointPolicy);
  assert.equal(review.phases[0].mode, 'skid');
  const phase = review.phases[0];
  assert.equal(phase.outcome, 'hold');
  assert.equal(phase.joint.length, 1);
  const joint = phase.joint[0];
  assert.deepEqual(joint.candidates.map(item => item.name), ['rig_cycle', 'rig_fuse', 'rig_trim']);
  assert.equal(joint.outcome, 'cannot-exceed-jointly');
  assert.deepEqual(joint.observedAt, [3]);
  assert.ok(joint.missing.includes('outside-function-bytes'));
  const trace = await vault.trace('skid-case', 1, 3, 3);
  assert.equal(trace.records[0].mode, 'skid');
  assert.equal(trace.records[0].responsibility.outcome, 'limited');
  assert.deepEqual(trace.records[0].responsibility.candidates.map(item => item.name),
    ['rig_cycle', 'rig_fuse', 'rig_trim']);
  assert.equal((await vault.replay('skid-case', 1)).replayed, true);
});
