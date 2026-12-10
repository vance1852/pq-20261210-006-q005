import { hex, MAX_ADDRESS, orderedText, requireEvidence } from '../common/contracts.js';
import { MappingEpochs } from '../capture/epochs.js';
import { readCapture } from '../capture/protocol.js';

const MAX_PHASE_SYMBOLS = 4096;
const MAX_CAPTURE_SYMBOLS = 8192;
export const MAX_RESPONSIBILITY_CANDIDATES = 8;
const MAX_GROUP_EXAMPLES = 3;
const MAX_GROUP_OBSERVED = 32;

function linkAddress(image, mapping, lookup, pageSize) {
  const page = BigInt(pageSize);
  const fileOffset = mapping.offset + lookup - mapping.start;
  if (fileOffset > MAX_ADDRESS) return { reason: 'outside-file-code' };
  const candidates = new Map();
  for (const segment of image.loads) {
    if (segment.offset % page !== segment.address % page ||
      fileOffset < segment.offset || fileOffset >= segment.offset + segment.length) continue;
    const virtual = segment.address + (fileOffset - segment.offset);
    const slide = lookup - virtual;
    if (slide % page !== 0n || (image.type === 'exec' && slide !== 0n)) continue;
    candidates.set(virtual, segment.index);
  }
  if (!candidates.size) return { reason: 'outside-file-code' };
  if (candidates.size > 1) return { reason: 'ambiguous-segment' };
  const [virtual, segment] = candidates.entries().next().value;
  return { virtual, segment, fileOffset };
}

function segmentRuntimeRange(segment, mapping) {
  const delta = segment.offset - mapping.offset;
  if (delta >= 0n) return { start: mapping.start + delta, end: mapping.start + delta + segment.length };
  const before = -delta;
  if (before > mapping.start) return null;
  const start = mapping.start - before;
  return { start, end: start + segment.length };
}

// Map a runtime window onto the file-backed executable ranges of one image mapping.
// A window that leaves the mapping, the selected executable segments or a page with an
// unexpected slide is not represented; its bytes are reported as uncovered so that a
// caller cannot mistake a partial traversal for complete evidence.
function linkWindow(image, mapping, start, end, pageSize) {
  const page = BigInt(pageSize);
  const ranges = [];
  for (const segment of image.loads) {
    const runtime = segmentRuntimeRange(segment, mapping);
    if (!runtime) continue;
    const rangeStart = start > runtime.start ? start : runtime.start;
    const rangeEnd = end < runtime.end ? end : runtime.end;
    if (rangeStart >= rangeEnd) continue;
    const fileOffset = mapping.offset + (rangeStart - mapping.start);
    if (fileOffset < 0n || fileOffset > MAX_ADDRESS) continue;
    const virtual = segment.address + (fileOffset - segment.offset);
    const slide = rangeStart - virtual;
    if (slide % page !== 0n || (image.type === 'exec' && slide !== 0n)) continue;
    ranges.push({
      runtimeStart: rangeStart,
      runtimeEnd: rangeEnd,
      virtualStart: virtual,
      virtualEnd: virtual + (rangeEnd - rangeStart),
    });
  }
  return ranges;
}

function identity(frame) {
  return {
    name: frame.symbol,
    image: frame.image,
    start: frame.symbolStart,
    end: frame.symbolEnd,
  };
}

function positions(frames) {
  return frames.map((frame, index) => ({
    index,
    role: frame.role,
    pc: frame.pc,
    ...(frame.reason
      ? { reason: frame.reason }
      : { symbol: frame.symbol, image: frame.image, start: frame.symbolStart }),
  }));
}

function orderedCandidates(candidates) {
  return [...candidates].sort((a, b) => orderedText(a.name, b.name) ||
    orderedText(a.image, b.image) || orderedText(a.start, b.start));
}

function dedupe(reasons) {
  return [...new Set(reasons)];
}

async function resolveFrame(frame, header, epochs, images) {
  const pc = hex(frame.pc);
  const { role } = frame;
  if (role === 'return' && frame.pc === 0n) return { pc, role, reason: 'invalid-return' };
  const lookup = role === 'return' ? frame.pc - 1n : frame.pc;
  const location = epochs.locate(lookup);
  const evidence = { pc, role, lookup: hex(lookup), snapshotAt: location.snapshotAt, gapAt: location.gapAt };
  if (!location.mapping) return { ...evidence, reason: location.reason };
  const { mapping } = location;
  evidence.image = mapping.image;
  evidence.mapping = mapping.id;
  evidence.installedAt = mapping.installedAt;
  const image = await images.lookup(mapping.image);
  if (!image) return { ...evidence, reason: 'image-unavailable' };
  evidence.buildId = image.buildId;
  if (image.arch !== header.arch) return { ...evidence, reason: 'wrong-machine' };
  const link = linkAddress(image, mapping, lookup, header.pageSize);
  if (link.reason) return { ...evidence, reason: link.reason };
  evidence.segment = link.segment;
  evidence.virtual = hex(link.virtual);
  evidence.fileOffset = hex(link.fileOffset);
  const symbol = image.symbolAt(link.virtual);
  if (symbol.reason) return { ...evidence, reason: symbol.reason };
  return {
    ...evidence,
    symbol: symbol.name,
    symbolStart: symbol.start,
    symbolEnd: symbol.end,
    symbolOffset: symbol.offset,
  };
}

export async function resolveFrames(frames, header, epochs, images) {
  const evidence = [];
  for (const frame of frames) evidence.push(await resolveFrame(frame, header, epochs, images));
  return evidence;
}

// Responsibility is what the sampled instruction was doing. A precise sample reports
// that instruction itself. A skid sample reports an address reached after the event:
// its displayed frame may belong to the next function on the same path, so the display
// is kept only as an observed position. The observed skid window - never the displayed
// address - bounds the responsible code, and only the window can name candidates.
export async function resolveResponsibility(event, frames, header, epochs, images) {
  const displayedFrame = frames[0];
  const path = positions(frames);
  const shown = displayedFrame.reason ? null : identity(displayedFrame);
  const shownReason = displayedFrame.reason ?? null;
  if (!event.skid) {
    return {
      mode: 'precise',
      outcome: shown ? 'unique' : 'unresolved',
      symbol: shown,
      candidates: shown ? [shown] : [],
      displayed: shown,
      displayedReason: shownReason,
      positions: path,
      missing: shown ? [] : [displayedFrame.reason],
    };
  }
  const start = event.skid.start;
  const end = event.skid.end;
  const span = end - start;
  const missing = [];
  const candidates = new Map();
  const inventory = epochs.inventory();
  const mappings = epochs.intersecting(start, end);
  let covered = 0n;
  for (const mapping of mappings) {
    const image = await images.lookup(mapping.image);
    if (!image) {
      missing.push('image-unavailable');
      continue;
    }
    if (image.arch !== header.arch) {
      missing.push('wrong-machine');
      continue;
    }
    const ranges = linkWindow(image, mapping, start, end, header.pageSize);
    if (!ranges.length) {
      missing.push('outside-file-code');
      continue;
    }
    for (const range of ranges) {
      covered += range.runtimeEnd - range.runtimeStart;
      const found = image.symbolsIn(range.virtualStart, range.virtualEnd);
      if (found.ambiguous) missing.push('ambiguous-symbol');
      if (found.uncovered > 0n) missing.push('outside-function-bytes');
      for (const symbol of found.symbols) {
        candidates.set(`${mapping.image}/${symbol.start}`, {
          name: symbol.name,
          image: mapping.image,
          start: hex(symbol.start),
          end: hex(symbol.end),
        });
      }
    }
  }
  if (covered < span) {
    missing.push(!inventory.complete
      ? (inventory.gapAt === null ? 'no-inventory' : 'map-gap')
      : 'window-not-fully-mapped');
  }
  if (!candidates.size && !missing.includes('ambiguous-symbol')) missing.push('no-symbol');
  const ordered = orderedCandidates(candidates.values());
  let outcome;
  if (ordered.length > MAX_RESPONSIBILITY_CANDIDATES) {
    missing.push('candidate-overflow');
    outcome = 'unresolved';
  } else if (missing.length) {
    outcome = ordered.length ? 'limited' : 'unresolved';
  } else {
    outcome = ordered.length === 1 ? 'unique' : 'limited';
  }
  return {
    mode: 'skid',
    outcome,
    window: { start: hex(start), end: hex(end) },
    // A unique skid window names one function, but the reported address was not the
    // measured instruction. The symbol is therefore never promoted to a precise
    // attribution; consumers must key off the mode when they need address-level proof.
    symbol: outcome === 'unique' ? ordered[0] : null,
    candidates: ordered,
    displayed: shown,
    displayedReason: shownReason,
    positions: path,
    spansFunctions: ordered.length > 1,
    missing: dedupe(missing),
  };
}

function collect(map, reason, weight, example) {
  const existing = map.get(reason);
  if (existing) existing.weight += weight;
  else map.set(reason, { reason, weight, example });
}

function breakdown(map) {
  return [...map.values()].sort((a, b) => orderedText(a.reason, b.reason));
}

function exampleRecord(seq, frames, responsibility) {
  return {
    seq,
    frames,
    mode: responsibility.mode,
    ...(responsibility.window ? { window: responsibility.window } : {}),
    responsibility: {
      outcome: responsibility.outcome,
      candidates: responsibility.candidates,
      displayed: responsibility.displayed,
      displayedReason: responsibility.displayedReason,
      positions: responsibility.positions,
      ...(responsibility.spansFunctions ? { spansFunctions: true } : {}),
      missing: responsibility.missing,
    },
  };
}

class PhaseEvidence {
  #observed = 0;
  #lost = 0;
  #resolved = 0;
  #attributed = 0;
  #limited = 0;
  #completeStacks = 0;
  #gaps = 0;
  #firstGap = null;
  #leafReasons = new Map();
  #callerReasons = new Map();
  #symbols = new Map();
  #groups = new Map();
  #responsibilityReasons = new Map();

  addGap(event) {
    this.#lost += event.lostSamples;
    this.#gaps += 1;
    this.#firstGap ??= event.seq;
  }

  addSample(event, frames, responsibility) {
    const { weight, seq } = event;
    const leaf = frames[0];
    const mode = responsibility.mode;
    this.#observed += weight;
    const blocked = frames.findIndex(frame => frame.reason);
    if (blocked === -1) this.#completeStacks += weight;
    if (blocked > 0) {
      const failed = frames[blocked];
      collect(this.#callerReasons, failed.reason, weight, { seq, index: blocked, frame: failed, leaf });
    }
    if (leaf.reason) collect(this.#leafReasons, leaf.reason, weight, { seq, frame: leaf });
    else this.#resolved += weight;
    const example = exampleRecord(seq, frames, responsibility);
    if (responsibility.outcome === 'unique') {
      this.#attributed += weight;
      const symbol = responsibility.symbol;
      const key = `${symbol.image}/${symbol.start}`;
      const known = this.#symbols.get(key);
      if (known) {
        known.weight += weight;
        known[mode] += weight;
        return 0;
      }
      requireEvidence(this.#symbols.size < MAX_PHASE_SYMBOLS, 'INPUT_LIMIT',
        'phase exceeds the distinct responsible-function limit');
      this.#symbols.set(key, {
        name: symbol.name,
        image: symbol.image,
        start: symbol.start,
        end: symbol.end,
        weight,
        precise: mode === 'precise' ? weight : 0,
        skid: mode === 'skid' ? weight : 0,
        example,
      });
      return 1;
    }
    if (responsibility.outcome === 'limited') {
      this.#limited += weight;
      const key = responsibility.candidates.map(candidate => `${candidate.image}/${candidate.start}`).join('|');
      let group = this.#groups.get(key);
      if (!group) {
        requireEvidence(this.#groups.size < MAX_PHASE_SYMBOLS, 'INPUT_LIMIT',
          'phase exceeds the distinct responsibility-group limit');
        group = {
          id: key,
          candidates: responsibility.candidates,
          weight: 0,
          precise: 0,
          skid: 0,
          missing: responsibility.missing,
          examples: [],
          observedAt: [],
        };
        this.#groups.set(key, group);
      }
      group.weight += weight;
      group[mode] += weight;
      group.missing = dedupe([...group.missing, ...responsibility.missing]);
      if (group.examples.length < MAX_GROUP_EXAMPLES) group.examples.push(example);
      if (group.observedAt.length < MAX_GROUP_OBSERVED) group.observedAt.push(seq);
      return 0;
    }
    collect(this.#responsibilityReasons, responsibility.missing[0] ?? 'unresolved-responsibility',
      weight, example);
    return 0;
  }

  summarize() {
    const leaves = [...this.#symbols.values()].sort((a, b) => b.weight - a.weight ||
      orderedText(a.name, b.name) || orderedText(a.image, b.image) || orderedText(a.start, b.start));
    const limited = [...this.#groups.values()].sort((a, b) => b.weight - a.weight ||
      orderedText(a.id, b.id));
    return {
      observed: this.#observed,
      lost: this.#lost,
      resolved: this.#resolved,
      completeStacks: this.#completeStacks,
      gaps: this.#gaps,
      firstGap: this.#firstGap,
      unresolvedLeaves: breakdown(this.#leafReasons),
      partialCallers: breakdown(this.#callerReasons),
      leaves,
      responsibility: {
        attributed: this.#attributed,
        precise: leaves.reduce((total, leaf) => total + leaf.precise, 0),
        skid: leaves.reduce((total, leaf) => total + leaf.skid, 0),
        limitedWeight: this.#limited,
        unresolvedWeight: this.#observed - this.#attributed - this.#limited,
        limited,
        unresolved: breakdown(this.#responsibilityReasons),
      },
    };
  }
}

export async function attributeCapture(bytes, images) {
  const { header, events } = readCapture(bytes);
  const epochs = new MappingEpochs();
  const phases = new Map(header.phases.map(phase => [phase.id, new PhaseEvidence()]));
  let distinct = 0;
  let seal = null;
  for (const event of events) {
    epochs.accept(event);
    if (event.kind === 'sample') {
      const frames = await resolveFrames(event.frames, header, epochs, images);
      const responsibility = await resolveResponsibility(event, frames, header, epochs, images);
      distinct += phases.get(event.phase).addSample(event, frames, responsibility);
      requireEvidence(distinct <= MAX_CAPTURE_SYMBOLS, 'INPUT_LIMIT',
        'capture exceeds the distinct phase and function limit');
    } else if (event.kind === 'gap' && event.phase) {
      phases.get(event.phase).addGap(event);
    } else if (event.kind === 'seal') {
      seal = { sequence: event.seq, observed: event.samples, lost: event.lostSamples };
    }
  }
  return {
    header,
    seal,
    sources: images.evidence(),
    phases: header.phases.map(phase => ({
      ...phase,
      ...phases.get(phase.id).summarize(),
    })),
  };
}
