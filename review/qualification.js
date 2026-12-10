import {
  decode, fields, identifier, integer, orderedText, parseJson, rateBasisPoints,
  requireEvidence, textField,
} from '../common/contracts.js';

export const POLICY_LIMIT = 64 * 1024;
const MAX_WATCHED = 16;
const MAX_WEIGHT = 500000000;
const BASIS = 10000;
const MODES = ['precise', 'skid', 'mixed'];

function basisPoints(value, label) {
  return integer(value, label, 0, BASIS);
}

export function readPolicy(bytes) {
  const policy = parseJson(decode(bytes, 'review policy'), 'review policy');
  fields(policy, ['schema', 'id', 'phases'], 'review policy');
  requireEvidence(policy.schema === 1, 'INVALID_POLICY', 'unsupported policy schema');
  identifier(policy.id, 'review policy id');
  requireEvidence(Array.isArray(policy.phases) && policy.phases.length > 0 && policy.phases.length <= 32,
    'INVALID_POLICY', 'policy requires one to 32 phase rules');
  const ids = new Set();
  for (const rule of policy.phases) {
    fields(rule, ['phase', 'minObserved', 'maxLostBp', 'maxUnknownBp', 'minCompleteStackBp', 'watch'],
      'phase rule', ['mode']);
    identifier(rule.phase, 'phase rule id');
    requireEvidence(!ids.has(rule.phase), 'INVALID_POLICY', `duplicate phase rule ${rule.phase}`);
    ids.add(rule.phase);
    integer(rule.minObserved, 'minObserved', 1, MAX_WEIGHT);
    basisPoints(rule.maxLostBp, 'maxLostBp');
    basisPoints(rule.maxUnknownBp, 'maxUnknownBp');
    basisPoints(rule.minCompleteStackBp, 'minCompleteStackBp');
    if (Object.hasOwn(rule, 'mode')) {
      requireEvidence(MODES.includes(rule.mode), 'INVALID_POLICY',
        'phase mode must be precise, skid or mixed');
    }
    requireEvidence(Array.isArray(rule.watch) && rule.watch.length <= MAX_WATCHED,
      'INVALID_POLICY', `at most ${MAX_WATCHED} watched functions are allowed in a phase`);
    const names = new Set();
    for (const contract of rule.watch) {
      fields(contract, ['symbol', 'maxShareBp', 'maxIncreaseBp'], 'watched function');
      textField(contract.symbol, 'watched symbol', 512);
      requireEvidence(!names.has(contract.symbol), 'INVALID_POLICY', `duplicate watch ${contract.symbol}`);
      names.add(contract.symbol);
      basisPoints(contract.maxShareBp, 'maxShareBp');
      basisPoints(contract.maxIncreaseBp, 'maxIncreaseBp');
    }
  }
  return policy;
}

function above(numerator, denominator, cap) {
  return denominator > 0 && numerator * BASIS > denominator * cap;
}

function below(numerator, denominator, floor) {
  return denominator > 0 && numerator * BASIS < denominator * floor;
}

// Smallest integer weight strictly above a basis-point cap, so the joint test works in
// exact sample counts instead of rounded ratios.
function breakWeight(cap, total) {
  return total > 0 ? Math.floor(cap * total / BASIS) + 1 : null;
}

// How much definite weight of a function a policy mode counts. Precise observations are
// the sampled instruction. Skid observations are the observed window: when that window
// holds exactly one function, that function is responsible even though the reported
// successor address is not. A precise-mode rule refuses to treat skid weight as direct
// address evidence; a mixed rule accepts both but keeps them separately auditable.
function credited(leaf, mode) {
  const precise = leaf.precise ?? leaf.weight;
  const skid = leaf.skid ?? 0;
  if (mode === 'precise') return precise;
  if (mode === 'skid') return skid;
  return precise + skid;
}

function phaseUnknown(phase) {
  if (!phase.responsibility) return phase.observed - phase.resolved;
  const { attributed = 0, limitedWeight = 0 } = phase.responsibility;
  return phase.responsibility.unresolvedWeight ??
    (phase.observed - attributed - limitedWeight);
}

function limitedWeightFor(phase, symbol) {
  return (phase.responsibility?.limited ?? [])
    .filter(group => group.candidates.some(candidate => candidate.name === symbol))
    .reduce((total, group) => total + group.weight, 0);
}

// Weight that could still turn out to be this one function without contradicting the
// capture: unresolved leaves, captured loss, batches that name it as a candidate, and
// weight of its own leaf that this policy mode declines to measure (for example skid
// window weight read under a precise rule). Weight credited to another named function
// cannot be this function and is therefore excluded.
function ceilingPool(phase, mode, leaf) {
  const uncredited = leaf ? leaf.weight - credited(leaf, mode) : 0;
  return phaseUnknown(phase) + phase.lost + uncredited;
}

function assessWatch(watch, phase, mode) {
  const matches = (phase.leaves ?? []).filter(leaf => leaf.name === watch.symbol);
  const candidates = matches.map(({ image, start, weight, precise = weight, skid = 0 }) =>
    ({ image, start, weight, precise, skid }));
  const total = phase.observed + phase.lost;
  const unambiguous = matches.length <= 1;
  const leaf = matches[0] ?? null;
  const weight = unambiguous ? credited(leaf ?? { weight: 0, precise: 0, skid: 0 }, mode) : null;
  const reachable = unambiguous ? weight + ceilingPool(phase, mode, leaf) +
    limitedWeightFor(phase, watch.symbol) : null;
  let outcome = 'within-limit';
  if (!unambiguous) outcome = 'ambiguous';
  else if (!total) outcome = 'no-evidence';
  else if (above(weight, total, watch.maxShareBp)) outcome = 'exceeds-limit';
  else if (above(reachable, total, watch.maxShareBp)) outcome = 'uncertain';
  return {
    symbol: watch.symbol,
    maxShareBp: watch.maxShareBp,
    maxIncreaseBp: watch.maxIncreaseBp,
    candidates,
    minimumWeight: weight,
    maximumWeight: reachable,
    preciseWeight: unambiguous ? leaf?.precise ?? 0 : null,
    skidWeight: unambiguous ? leaf?.skid ?? 0 : null,
    minimumShareBp: weight === null ? null : rateBasisPoints(weight, total),
    maximumShareBp: reachable === null ? null : rateBasisPoints(reachable, total),
    outcome,
  };
}

// Individually, several watched functions that share the same limited observations can
// each look able to pass their cap once the common unresolved pool is added. The joint
// question is whether these crossings can hold at the same time. One sample supports at
// most one responsible function, so the extra samples needed to push every member over
// its own cap must fit inside that single shared pool.
function assessJoint(watch, phase, mode, stats) {
  const groups = phase.responsibility?.limited ?? [];
  const total = phase.observed + phase.lost;
  const joint = [];
  for (const group of groups) {
    const names = new Set(group.candidates.map(candidate => candidate.name));
    const members = watch.filter(contract => names.has(contract.symbol))
      .map(contract => stats.get(contract.symbol))
      .filter(Boolean);
    if (members.length < 2) continue;
    const base = {
      candidates: group.candidates,
      weight: group.weight,
      observedAt: group.observedAt,
      examples: group.examples,
      missing: group.missing,
    };
    if (!total) {
      joint.push({ ...base, members, outcome: 'no-evidence' });
      continue;
    }
    const needs = members.map(member => member.minimumWeight === null
      ? null : Math.max(0, breakWeight(member.maxShareBp, total) - member.minimumWeight));
    const definite = members.reduce((sum, member) => sum + (member.minimumWeight ?? 0), 0);
    // Every limited batch that names any member is one column of samples that could
    // only ever lift one of these functions at a time; unresolved leaves and captured
    // loss are one more. The joint ceiling adds those columns once, never once per
    // member, and the deficit test asks whether all deficits fit inside them.
    const columns = groups.filter(other => other.candidates.some(candidate =>
      names.has(candidate.name)));
    const shared = columns.reduce((sum, other) => sum + other.weight, 0) +
      phaseUnknown(phase) + phase.lost;
    const ceiling = Math.min(total, definite + shared);
    const needed = needs.reduce((sum, need) => sum + need, 0);
    let outcome;
    if (needs.includes(null)) outcome = 'inconclusive';
    // Every member is already over its cap on definite weight alone, so the crossings
    // coincide and the group is a proved joint breach.
    else if (needs.every(need => need === 0)) outcome = 'exceeds-limit-jointly';
    // All deficits fit in the shared columns, so each member could reach its cap, but
    // the split between them is not fixed by the evidence.
    else if (needed <= shared) outcome = 'uncertain-jointly';
    else outcome = 'cannot-exceed-jointly';
    joint.push({
      ...base,
      members: members.map((member, index) => ({
        symbol: member.symbol,
        maxShareBp: member.maxShareBp,
        minimumWeight: member.minimumWeight,
        maximumWeight: member.maximumWeight,
        neededWeight: needs[index],
        outcome: member.outcome,
      })),
      minimumWeight: definite,
      maximumWeight: ceiling,
      minimumShareBp: rateBasisPoints(definite, total),
      maximumShareBp: rateBasisPoints(ceiling, total),
      outcome,
    });
  }
  return joint.sort((a, b) => b.weight - a.weight ||
    orderedText(a.candidates[0].name, b.candidates[0].name));
}

function evaluatePhase(phase, rule) {
  const { observed, lost, resolved, completeStacks } = phase;
  const total = observed + lost;
  const unknown = phaseUnknown(phase);
  const mode = rule.mode ?? 'mixed';
  const reasons = [];
  if (observed < rule.minObserved) reasons.push('insufficient-samples');
  if (above(lost, total, rule.maxLostBp)) reasons.push('loss-over-limit');
  if (above(unknown, observed, rule.maxUnknownBp)) reasons.push('unknown-leaves-over-limit');
  if (below(completeStacks, observed, rule.minCompleteStackBp)) reasons.push('incomplete-stacks');
  const watch = rule.watch.map(contract => assessWatch(contract, phase, mode));
  const stats = new Map(watch.map(item => [item.symbol, item]));
  const joint = assessJoint(rule.watch, phase, mode, stats);
  const canJudge = reasons.length === 0;
  const violated = watch.some(item => item.outcome === 'exceeds-limit') ||
    joint.some(item => item.outcome === 'exceeds-limit-jointly');
  const uncertain = watch.some(item => ['ambiguous', 'uncertain', 'no-evidence'].includes(item.outcome)) ||
    joint.some(item => ['uncertain-jointly', 'inconclusive', 'no-evidence'].includes(item.outcome));
  if (violated) reasons.push('watched-function-over-limit');
  if (uncertain) reasons.push('watched-function-unsettled');
  let outcome = 'pass';
  if (!canJudge) outcome = 'hold';
  else if (violated) outcome = 'fail';
  else if (uncertain) outcome = 'hold';
  return {
    ...phase,
    outcome,
    reasons,
    mode,
    rates: {
      lostBp: rateBasisPoints(lost, total),
      unknownLeafBp: rateBasisPoints(unknown, observed),
      completeStackBp: rateBasisPoints(completeStacks, observed),
    },
    watch: watch.sort((a, b) => orderedText(a.symbol, b.symbol)),
    joint,
  };
}

export function qualify(attribution, policy) {
  const rules = new Map(policy.phases.map(rule => [rule.phase, rule]));
  requireEvidence(attribution.phases.length === rules.size &&
    attribution.phases.every(phase => rules.has(phase.id)), 'INVALID_POLICY',
  'policy must cover exactly the capture phases');
  const phases = attribution.phases.map(phase => evaluatePhase(phase, rules.get(phase.id)));
  const outcome = phases.some(phase => phase.outcome === 'hold') ? 'hold' :
    phases.some(phase => phase.outcome === 'fail') ? 'fail' : 'pass';
  return {
    policy: policy.id,
    outcome,
    phases,
  };
}
