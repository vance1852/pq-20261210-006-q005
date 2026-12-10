import assert from 'node:assert/strict';
import test from 'node:test';
import { compareReleases } from '../review/compare.js';
import { qualify, readPolicy } from '../review/qualification.js';
import { makeHeader, makePolicy } from '../samples/rig.js';

const watched = 'rig_fuse';
const defaultPolicy = makePolicy();
const target = (weight, image = 'a'.repeat(64), start = '0x4010') => ({ name: watched, image, start, weight });

function phase({
  profile = 'rig-standard', observed = 20, lost = 0, resolved = observed,
  completeStacks = resolved, leaves = [target(3)],
} = {}) {
  return {
    id: 'stabilize', profile, observed, lost, resolved, completeStacks, leaves,
    gaps: lost > 0 ? 1 : 0, firstGap: lost > 0 ? 4 : null, unresolvedLeaves: [], partialCallers: [],
  };
}

function trial(run, release, row, policy = defaultPolicy, settings = {}) {
  return {
    header: { ...makeHeader(run, release), ...settings },
    policyDigest: 'pinned-policy-a',
    qualification: qualify({ phases: [row] }, policy),
  };
}

test('quality thresholds apply to their own denominators and withhold approval when evidence fails', () => {
  const policy = makePolicy({ minObserved: 100, maxLostBp: 500, maxUnknownBp: 300, minCompleteStackBp: 9000 });
  const tested = phase({ observed: 40, lost: 10, resolved: 35, completeStacks: 30, leaves: [target(25)] });
  const report = qualify({ phases: [tested] }, policy);
  assert.equal(report.outcome, 'hold');
  assert.deepEqual(report.phases[0].rates, { lostBp: 2000, unknownLeafBp: 1250, completeStackBp: 7500 });
  assert.deepEqual(report.phases[0].reasons, [
    'insufficient-samples', 'loss-over-limit', 'unknown-leaves-over-limit', 'incomplete-stacks',
    'watched-function-over-limit',
  ]);
  assert.equal(report.phases[0].watch[0].outcome, 'exceeds-limit');
});

test('conservative upper share withholds a decision on unresolved sample or gap weight', () => {
  const policy = makePolicy({ maxLostBp: 1000, maxUnknownBp: 2000, minCompleteStackBp: 0 });
  const tested = phase({ observed: 18, lost: 2, resolved: 15, leaves: [target(7)] });
  const report = qualify({ phases: [tested] }, policy);
  const watch = report.phases[0].watch[0];
  assert.equal(watch.minimumWeight, 7);
  assert.equal(watch.maximumWeight, 12);
  assert.equal(watch.minimumShareBp, 3500);
  assert.equal(watch.maximumShareBp, 6000);
  assert.equal(watch.outcome, 'uncertain');
  assert.equal(report.outcome, 'hold');
  assert.deepEqual(report.phases[0].reasons, ['watched-function-unsettled']);
});

test('a threshold printed as equal can be exceeded in exact arithmetic', () => {
  const policy = makePolicy({ maxUnknownBp: 10000, watch: [
    { symbol: watched, maxShareBp: 3333, maxIncreaseBp: 3333 },
  ] });
  const tested = phase({ observed: 300, leaves: [target(100)] });
  const report = qualify({ phases: [tested] }, policy);
  assert.equal(report.phases[0].watch[0].minimumShareBp, 3333);
  assert.equal(report.phases[0].watch[0].outcome, 'exceeds-limit');
  assert.equal(report.outcome, 'fail');
});

test('duplicate watched names from different builds do not become one unqualified bucket', () => {
  const tested = phase({ leaves: [target(3), target(4, 'b'.repeat(64), '0x5000')] });
  const report = qualify({ phases: [tested] }, defaultPolicy);
  assert.equal(report.outcome, 'hold');
  const watch = report.phases[0].watch[0];
  assert.equal(watch.outcome, 'ambiguous');
  assert.equal(watch.minimumWeight, null);
  assert.equal(watch.maximumShareBp, null);
  assert.deepEqual(watch.candidates.map(candidate => candidate.start), ['0x4010', '0x5000']);
});

test('policy must cover exact phase IDs and schema defects are rejected', () => {
  const policy = readPolicy(Buffer.from(JSON.stringify(defaultPolicy)));
  assert.deepEqual(policy, defaultPolicy);
  const other = { ...phase(), id: 'lift-check' };
  assert.throws(() => qualify({ phases: [other] }, policy), { code: 'INVALID_POLICY', message: /exactly/ });
  const duplicate = { ...policy, phases: [policy.phases[0], policy.phases[0]] };
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(duplicate))), /duplicate phase rule/);
  const broken = makePolicy({ watch: [{ symbol: watched, maxShareBp: 10001, maxIncreaseBp: 0 }] });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(broken))), /maxShareBp must be/);
  const repeated = makePolicy({ watch: [...policy.phases[0].watch, ...policy.phases[0].watch] });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(repeated))), /duplicate watch/);
});

test('empty phases do not produce fabricated zero-valued denominator rates', () => {
  const tested = phase({ observed: 0, leaves: [] });
  const report = qualify({ phases: [tested] }, defaultPolicy);
  const result = report.phases[0];
  assert.equal(result.watch[0].outcome, 'no-evidence');
  assert.equal(result.watch[0].minimumShareBp, null);
  assert.deepEqual(result.rates, { lostBp: null, unknownLeafBp: null, completeStackBp: null });
  assert.equal(report.outcome, 'hold');
});

test('compatible releases compare normalized shares and accept a proved regression from a failing phase', () => {
  const before = trial('run-a', 'r1', phase({ observed: 50, leaves: [target(5)] }));
  const after = trial('run-b', 'r2', phase({ observed: 20, leaves: [target(10, 'b'.repeat(64))] }));
  const comparison = compareReleases(before, after);
  assert.equal(before.qualification.outcome, 'pass');
  assert.equal(after.qualification.outcome, 'fail');
  assert.equal(comparison.outcome, 'regression');
  assert.deepEqual(comparison.releases, { baseline: 'r1', candidate: 'r2' });
  assert.equal(comparison.phases[0].watch[0].minimumDeltaBp, 4000);
  assert.equal(comparison.phases[0].watch[0].maximumDeltaBp, 4000);
});

test('different policy bytes or rig setup may not produce a comparative recommendation', () => {
  const before = trial('run-a', 'r1', phase());
  const after = trial('run-b', 'r2', phase(), defaultPolicy, { rig: 'ground-b', periodNs: 250000 });
  after.policyDigest = 'pinned-policy-b';
  const comparison = compareReleases(before, after);
  assert.equal(comparison.outcome, 'incomparable');
  assert.deepEqual(comparison.blockers, ['different-review-policy', 'different-rig', 'different-periodNs']);
  assert.deepEqual(comparison.phases, []);
  const profileOnly = trial('run-b', 'r2', phase({ profile: 'warm' }));
  assert.deepEqual(compareReleases(before, profileOnly).phases[0].blockers, ['phase-profile-differs']);
});

test('delta confidence accounts for independent missing weight in both captures', () => {
  const policy = makePolicy({ maxLostBp: 2000, maxUnknownBp: 2000, minCompleteStackBp: 0,
    watch: [{ symbol: watched, maxShareBp: 10000, maxIncreaseBp: 1000 }],
  });
  const before = trial('run-a', 'r1', phase({ observed: 20, resolved: 18, leaves: [target(5)] }), policy);
  const after = trial('run-b', 'r2', phase({ observed: 18, lost: 2, resolved: 18, leaves: [target(7)] }), policy);
  const comparison = compareReleases(before, after);
  assert.equal(comparison.outcome, 'inconclusive');
  assert.equal(comparison.phases[0].watch[0].minimumDeltaBp, 0);
  assert.equal(comparison.phases[0].watch[0].maximumDeltaBp, 2000);
  const unobserved = trial('run-c', 'r3', phase({ leaves: [] }), policy);
  const stillUnobserved = trial('run-d', 'r4', phase({ leaves: [] }), policy);
  assert.equal(compareReleases(unobserved, stillUnobserved).phases[0].watch[0].reason,
    'function-unobserved-in-both-runs');
});

function skidTarget(weight, precise = 0, skid = weight - precise, image = 'a'.repeat(64), start = '0x4010') {
  return { name: watched, image, start, weight, precise, skid };
}

test('precise policy refuses to count skid-window weight as measured responsibility', () => {
  const policy = makePolicy({ mode: 'precise', watch: [{ symbol: watched, maxShareBp: 1000, maxIncreaseBp: 0 }] });
  const leaves = [skidTarget(8)];
  const report = qualify({ phases: [phase({ observed: 20, resolved: 20, leaves })] }, policy);
  const watch = report.phases[0].watch[0];
  assert.equal(report.phases[0].mode, 'precise');
  assert.equal(watch.preciseWeight, 0);
  assert.equal(watch.skidWeight, 8);
  assert.equal(watch.minimumWeight, 0);
  assert.equal(watch.maximumWeight, 8);
  assert.equal(watch.outcome, 'uncertain');
});

test('mixed and skid policies count limited-window responsibility but keep the modes auditable', () => {
  const skid = qualify({ phases: [phase({ observed: 20, resolved: 20, leaves: [skidTarget(9)] })] },
    makePolicy({ mode: 'skid', watch: [{ symbol: watched, maxShareBp: 4000, maxIncreaseBp: 0 }] }));
  assert.equal(skid.phases[0].watch[0].minimumWeight, 9);
  assert.equal(skid.phases[0].watch[0].outcome, 'exceeds-limit');
  const mixed = qualify({ phases: [phase({ observed: 20, leaves: [skidTarget(9, 3)] })] },
    makePolicy({ watch: [{ symbol: watched, maxShareBp: 4000, maxIncreaseBp: 0 }] }));
  assert.equal(mixed.phases[0].watch[0].preciseWeight, 3);
  assert.equal(mixed.phases[0].watch[0].skidWeight, 6);
  assert.equal(mixed.phases[0].watch[0].minimumWeight, 9);
});

test('joint limits ask whether competing candidates can cross their caps simultaneously', () => {
  const group = {
    candidates: [
      { name: 'rig_fuse', image: 'a'.repeat(64), start: '0x4010' },
      { name: 'rig_trim', image: 'a'.repeat(64), start: '0x4020' },
    ],
    weight: 10,
    precise: 0,
    skid: 10,
    missing: [],
    observedAt: [4],
    examples: [],
  };
  const row = phase({
    observed: 20, resolved: 10,
    leaves: [skidTarget(5, 5, 0)],
  });
  row.leaves.push({ name: 'rig_trim', image: 'a'.repeat(64), start: '0x4020', weight: 0, precise: 0, skid: 0 });
  row.responsibility = { attributed: 5, limitedWeight: 10, limited: [group] };
  const policy = makePolicy({ watch: [
    { symbol: 'rig_fuse', maxShareBp: 5000, maxIncreaseBp: 0 },
    { symbol: 'rig_trim', maxShareBp: 5000, maxIncreaseBp: 0 },
  ] });
  const report = qualify({ phases: [row] }, policy);
  assert.equal(report.phases[0].joint.length, 1);
  const joint = report.phases[0].joint[0];
  assert.deepEqual(joint.members.map(member => member.symbol), ['rig_fuse', 'rig_trim']);
  // rig_fuse needs 6 more samples to top 50% of 20; rig_trim needs 11. The shared
  // unresolved pool holds exactly 5, so both crossings cannot hold at once.
  assert.deepEqual(joint.members.map(member => member.neededWeight), [6, 11]);
  assert.equal(joint.outcome, 'cannot-exceed-jointly');
  assert.equal(report.phases[0].watch.find(item => item.symbol === 'rig_trim').outcome, 'uncertain');
});

test('joint limits confirm simultaneous crossings only when the shared pool covers every deficit', () => {
  const group = {
    candidates: [
      { name: 'rig_fuse', image: 'a'.repeat(64), start: '0x4010' },
      { name: 'rig_trim', image: 'a'.repeat(64), start: '0x4020' },
    ],
    weight: 4,
    precise: 0,
    skid: 4,
    missing: [],
    observedAt: [4],
    examples: [],
  };
  const row = phase({
    observed: 20, resolved: 6,
    leaves: [
      { name: 'rig_fuse', image: 'a'.repeat(64), start: '0x4010', weight: 3, precise: 3, skid: 0 },
      { name: 'rig_trim', image: 'a'.repeat(64), start: '0x4020', weight: 3, precise: 3, skid: 0 },
    ],
  });
  row.responsibility = { attributed: 6, limitedWeight: 4, limited: [group] };
  const policy = makePolicy({ watch: [
    { symbol: 'rig_fuse', maxShareBp: 3000, maxIncreaseBp: 0 },
    { symbol: 'rig_trim', maxShareBp: 3000, maxIncreaseBp: 0 },
  ] });
  const report = qualify({ phases: [row] }, policy);
  const joint = report.phases[0].joint[0];
  // Each needs 4 more samples to top 30% of 20 and the shared group holds 4, so both
  // crossings fit and the individual uncertainties stand.
  assert.deepEqual(joint.members.map(member => member.neededWeight), [4, 4]);
  assert.equal(joint.outcome, 'uncertain-jointly');
  assert.equal(report.outcome, 'hold');
});

test('joint groups carry the observed positions and missing evidence needed for review', () => {
  const group = {
    candidates: [
      { name: 'rig_fuse', image: 'a'.repeat(64), start: '0x4010' },
      { name: 'rig_trim', image: 'a'.repeat(64), start: '0x4020' },
    ],
    weight: 6,
    precise: 0,
    skid: 6,
    missing: ['outside-function-bytes'],
    observedAt: [4],
    examples: [{ seq: 4, mode: 'skid', window: { start: '0x60000010', end: '0x60000040' },
      responsibility: { positions: [{ index: 0, pc: '0x60000030', symbol: 'rig_cycle' }], missing: ['outside-function-bytes'] } }],
  };
  const row = phase({ observed: 20, resolved: 8, leaves: [] });
  row.responsibility = { attributed: 8, limitedWeight: 6, limited: [group] };
  const policy = makePolicy({ watch: [
    { symbol: 'rig_fuse', maxShareBp: 4000, maxIncreaseBp: 0 },
    { symbol: 'rig_trim', maxShareBp: 4000, maxIncreaseBp: 0 },
  ] });
  const report = qualify({ phases: [row] }, policy);
  const joint = report.phases[0].joint[0];
  assert.deepEqual(joint.missing, ['outside-function-bytes']);
  assert.deepEqual(joint.observedAt, [4]);
  assert.equal(joint.examples[0].responsibility.positions[0].symbol, 'rig_cycle');
});

test('a comparison across evidence modes is limited to what both modes jointly support', () => {
  // The candidate's rig_fuse weight arrived only through skid windows. A change can
  // only be claimed from precise weight on both sides, so the recorded difference is
  // reported as a mode caveat rather than a proved regression.
  const policy = makePolicy({ maxUnknownBp: 10000, watch: [{ symbol: watched, maxShareBp: 10000, maxIncreaseBp: 1000 }] });
  const before = trial('run-a', 'r1', phase({ leaves: [skidTarget(5, 5)] }), policy);
  const after = trial('run-b', 'r2', phase({ leaves: [skidTarget(7)] }), policy);
  after.qualification.phases[0].mode = 'skid';
  const comparison = compareReleases(before, after);
  assert.deepEqual(comparison.phases[0].caveats, ['different-evidence-mode:mixed:skid']);
  assert.deepEqual(comparison.phases[0].blockers, []);
  // Skid-only weight is not precise responsibility, so the candidate's proven minimum
  // is zero and only a drop to zero can be jointly supported.
  assert.equal(comparison.phases[0].watch[0].candidateMinimumWeight, 0);
  assert.equal(comparison.phases[0].watch[0].minimumDeltaBp, -2500);
  assert.equal(comparison.phases[0].outcome, 'within-limit');

  // Two precise runs with the same evidence mode still prove a regression.
  const preciseAfter = trial('run-b', 'r2', phase({ leaves: [target(12)] }), policy);
  const shared = compareReleases(trial('run-a', 'r1', phase({ leaves: [target(5)] }), policy), preciseAfter);
  assert.deepEqual(shared.phases[0].blockers, []);
  assert.deepEqual(shared.phases[0].caveats, []);
  assert.equal(shared.phases[0].outcome, 'regression');
});

test('mode must be one of the accepted responsibility modes', () => {
  const broken = makePolicy({ mode: 'sampled' });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(broken))), /phase mode must be/);
});

test('joint conclusions are compared group by group and mark a moved batch as changed', () => {
  const group = (outcome, symbols) => ({
    candidates: symbols.map(name => ({ name, image: 'a'.repeat(64), start: `0x${name.length}000` })),
    weight: 6,
    observedAt: [4],
    examples: [],
    missing: [],
    outcome,
    members: symbols.map(name => ({ symbol: name, maxShareBp: 4000, minimumWeight: 2,
      maximumWeight: 6, neededWeight: 2, outcome: 'uncertain' })),
    minimumWeight: 4,
    maximumWeight: 10,
    minimumShareBp: 2000,
    maximumShareBp: 5000,
  });
  const policy = makePolicy({ maxUnknownBp: 10000 });
  const base = trial('run-a', 'r1', phase({ observed: 20, resolved: 16, leaves: [] }), policy);
  const candidate = trial('run-b', 'r2', phase({ observed: 20, resolved: 16, leaves: [] }), policy);
  base.qualification.phases[0].joint = [group('uncertain-jointly', ['rig_fuse', 'rig_trim'])];
  candidate.qualification.phases[0].joint = [group('cannot-exceed-jointly', ['rig_fuse', 'rig_trim'])];
  const comparison = compareReleases(base, candidate);
  const joint = comparison.phases[0].joint[0];
  assert.deepEqual(joint.symbols, ['rig_fuse', 'rig_trim']);
  assert.equal(joint.baselineOutcome, 'uncertain-jointly');
  assert.equal(joint.candidateOutcome, 'cannot-exceed-jointly');
  assert.equal(joint.outcome, 'changed');
  assert.deepEqual(joint.minimumShareBp, { baseline: 2000, candidate: 2000 });
});

test('a skid successor address is never accepted as precise measured responsibility', () => {
  const policy = makePolicy({ mode: 'precise', maxUnknownBp: 10000,
    watch: [{ symbol: watched, maxShareBp: 1000, maxIncreaseBp: 0 }] });
  // The displayed successor is rig_fuse, but all of the weight arrived through a skid
  // window, so no precise responsibility exists for the watch.
  const row = phase({ observed: 20, resolved: 20, leaves: [skidTarget(20)] });
  row.watchSource = 'skid';
  const report = qualify({ phases: [row] }, policy);
  const watch = report.phases[0].watch[0];
  assert.equal(watch.minimumWeight, 0);
  assert.equal(watch.preciseWeight, 0);
  assert.equal(watch.outcome, 'uncertain');
  assert.equal(report.outcome, 'hold');
});
