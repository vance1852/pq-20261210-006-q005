import { orderedText, requireEvidence } from '../common/contracts.js';

function phaseBlockers(base, candidate) {
  const blockers = [];
  if (base.profile !== candidate.profile) blockers.push('phase-profile-differs');
  if (base.outcome === 'hold') blockers.push('baseline-phase-has-insufficient-evidence');
  if (candidate.outcome === 'hold') blockers.push('candidate-phase-has-insufficient-evidence');
  if (base.observed + base.lost === 0) blockers.push('baseline-phase-empty');
  if (candidate.observed + candidate.lost === 0) blockers.push('candidate-phase-empty');
  return blockers;
}

function weight(watch, key) {
  return BigInt(watch[key]);
}

function deltaBasisPoints(numerator, denominator) {
  const scaled = numerator * 10000n;
  const sign = scaled < 0n ? -1n : 1n;
  const absolute = scaled * sign;
  const whole = absolute / denominator;
  const remainder = absolute % denominator;
  const twice = remainder * 2n;
  const roundUp = twice > denominator || (twice === denominator && sign > 0n);
  return Number(sign * (whole + (roundUp ? 1n : 0n)));
}

// A comparison spanning two evidence modes may only claim changes that both modes can
// jointly support. Precise address proof is acceptable to either mode; window-only
// weight is not, because a reported successor address is not a measured responsibility
// address. When the modes differ, both sides are restricted to their precise weight for
// the proven minimum, while their conservative ceilings are left untouched.
function restrict(item) {
  if (item.preciseWeight === null) return item;
  return { ...item, minimumWeight: item.preciseWeight };
}

function modeBlockers(base, candidate) {
  if (base.mode && candidate.mode && base.mode !== candidate.mode) {
    return [`different-evidence-mode:${base.mode}:${candidate.mode}`];
  }
  return [];
}

function compareWatch(base, candidate, baseTotal, candidateTotal) {
  const limits = { symbol: base.symbol, maxIncreaseBp: base.maxIncreaseBp };
  if (base.minimumWeight === null || candidate.minimumWeight === null) {
    return { ...limits, outcome: 'inconclusive', reason: 'ambiguous-function' };
  }
  if (!base.candidates.length && !candidate.candidates.length) {
    return { ...limits, outcome: 'inconclusive', reason: 'function-unobserved-in-both-runs' };
  }
  const baseWeight = BigInt(baseTotal);
  const candidateWeight = BigInt(candidateTotal);
  const denominator = baseWeight * candidateWeight;
  const lower = weight(candidate, 'minimumWeight') * baseWeight - weight(base, 'maximumWeight') * candidateWeight;
  const upper = weight(candidate, 'maximumWeight') * baseWeight - weight(base, 'minimumWeight') * candidateWeight;
  const limit = BigInt(base.maxIncreaseBp) * denominator;
  const outcome = lower * 10000n > limit ? 'regression' : upper * 10000n <= limit ? 'within-limit' : 'inconclusive';
  return {
    ...limits,
    baselineMinimumWeight: base.minimumWeight,
    candidateMinimumWeight: candidate.minimumWeight,
    minimumDeltaBp: deltaBasisPoints(lower, denominator),
    maximumDeltaBp: deltaBasisPoints(upper, denominator),
    outcome,
  };
}

function compareJoint(base, candidate, baseTotal, candidateTotal) {
  const baseLimits = new Map();
  for (const item of base) {
    baseLimits.set(item.members.map(member => member.symbol).sort().join('|'), item);
  }
  const joint = [];
  for (const item of candidate) {
    const key = item.members.map(member => member.symbol).sort().join('|');
    const before = baseLimits.get(key);
    if (!before) continue;
    baseLimits.delete(key);
    const symbols = item.members.map(member => member.symbol);
    joint.push({
      symbols,
      baselineOutcome: before.outcome,
      candidateOutcome: item.outcome,
      // The joint conclusion is only a shared change when both runs classify the
      // group the same way. Otherwise the batch that could not be split moved.
      outcome: before.outcome === item.outcome ? before.outcome : 'changed',
      minimumShareBp: {
        baseline: before.minimumShareBp,
        candidate: item.minimumShareBp,
      },
      maximumShareBp: {
        baseline: before.maximumShareBp,
        candidate: item.maximumShareBp,
      },
    });
  }
  for (const [key, before] of baseLimits) {
    joint.push({
      symbols: before.members.map(member => member.symbol),
      baselineOutcome: before.outcome,
      candidateOutcome: null,
      outcome: 'not-observed-in-candidate',
    });
  }
  return joint.sort((a, b) => orderedText(a.symbols.join('|'), b.symbols.join('|')));
}

function phaseComparison(base, candidate) {
  const blockers = phaseBlockers(base, candidate);
  const modes = modeBlockers(base, candidate);
  if (blockers.length) {
    return { phase: base.id, outcome: 'inconclusive', blockers: [...blockers, ...modes], watch: [], joint: [] };
  }
  const crossMode = modes.length > 0;
  const baseTotal = base.observed + base.lost;
  const candidateTotal = candidate.observed + candidate.lost;
  const candidateWatch = new Map(candidate.watch.map(watch => [watch.symbol, watch]));
  requireEvidence(base.watch.length === candidateWatch.size &&
    base.watch.every(watch => candidateWatch.get(watch.symbol)?.maxIncreaseBp === watch.maxIncreaseBp),
  'EVIDENCE_INTEGRITY', `watch policy disagrees within comparable phase ${base.id}`);
  const restrictEvidence = item => crossMode ? restrict(item) : item;
  const watch = base.watch.map(item => compareWatch(restrictEvidence(item),
    restrictEvidence(candidateWatch.get(item.symbol)), baseTotal, candidateTotal));
  if (!watch.length) blockers.push('no-shared-watch-contract');
  const joint = compareJoint(base.joint ?? [], candidate.joint ?? [], baseTotal, candidateTotal);
  const regression = watch.some(item => item.outcome === 'regression');
  const outcome = regression ? 'regression' :
    blockers.length || watch.some(item => item.outcome === 'inconclusive') ? 'inconclusive' : 'within-limit';
  return { phase: base.id, outcome, blockers, caveats: modes, watch, joint };
}

export function compareReleases(base, candidate) {
  const blockers = [];
  if (base.header.run === candidate.header.run) blockers.push('same-run');
  if (base.header.release === candidate.header.release) blockers.push('same-release');
  if (base.policyDigest !== candidate.policyDigest) blockers.push('different-review-policy');
  for (const key of ['rig', 'workload', 'arch', 'pageSize', 'periodNs']) {
    if (base.header[key] !== candidate.header[key]) blockers.push(`different-${key}`);
  }
  const basePhases = base.qualification.phases;
  const candidatePhases = candidate.qualification.phases;
  const sameSchedule = basePhases.length === candidatePhases.length &&
    basePhases.every((phase, index) => phase.id === candidatePhases[index].id);
  if (!sameSchedule) blockers.push('different-phase-order');
  const releases = { baseline: base.header.release, candidate: candidate.header.release };
  if (blockers.length) return { releases, outcome: 'incomparable', blockers, phases: [] };
  const phases = basePhases.map((phase, index) => phaseComparison(phase, candidatePhases[index]));
  const outcome = phases.some(phase => phase.outcome === 'regression') ? 'regression' :
    phases.some(phase => phase.outcome === 'inconclusive') ? 'inconclusive' : 'within-limit';
  return { releases, outcome, blockers, phases };
}
