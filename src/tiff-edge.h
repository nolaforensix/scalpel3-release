// Supplemental raw-raster join evidence, not payload authentication.
#ifndef SCALPEL_TIFF_EDGE_H
#define SCALPEL_TIFF_EDGE_H

#define TIFF_EDGE_FIT 24U
#define TIFF_EDGE_JOIN 48U
#define TIFF_EDGE_SHIFTS 9U

static inline bool tiff_edge_work(TiffRawContext *c, uint64_t units);
static inline bool tiff_edge_byte(TiffRawContext *c, uint64_t at,
    uint64_t limit, uint8_t *value);
static inline bool tiff_edge_gradient(TiffRawContext *c, uint64_t at,
    uint64_t limit, uint16_t *value);
static inline bool tiff_edge_cost(TiffRawContext *c, uint64_t logical,
    uint64_t *cost);

// One unit per bounded comparison/read operation, plus conservative charges
// for raw_pair's fixed-map/index work. No work is hidden by batch_pairs.
static inline bool tiff_edge_work(TiffRawContext *c, uint64_t units) {
  if (c->paused || c->retry) {
    return false;
  }
  // The native controller accounts its slice through stop-callback ticks.
  // A direct remaining decrement would hide work from that outer budget.
  for (uint64_t i = 0; i < units; i++) {
    if (!tiff_raw_tick(c)) {
      return false;
    }
  }
  return true;
}

// The read limit makes prefix fitting independent of the current trial block.
// Prior bytes beyond candidate->count may come from the earlier virtual run;
// they are conditional route evidence, NEVER a new coverage owner. Short
// materialized prefixes do not silently supply bytes past their saved length.
static inline bool tiff_edge_byte(TiffRawContext *c, uint64_t at,
    uint64_t limit, uint8_t *value) {
  TiffRawIO *io = c->io;
  const TiffRawCandidate *p = io->candidate;
  if (!tiff_edge_work(c, 1) || at >= limit || at >= c->state->profile.extent) {
    return false;
  }
  uint64_t logical = at / io->blocksize, actual;
  if (logical < p->count) {
    if (at >= p->length) {
      return false;
    }
    actual = p->map[logical];
  }
  else {
    uint64_t delta = logical - p->count;
    if (delta >= c->trial_blocks || c->trial_actual > UINT64_MAX - delta) {
      return false;
    }
    actual = c->trial_actual + delta;
  }
  uint64_t units = 1 + (c->state->fixed_count + 63U) / 64U;
  units += c->used_slots ? 1 : (p->count + 63) / 64;
  if (!tiff_edge_work(c, units) || !tiff_raw_pair(c, logical, actual)
      || actual > UINT64_MAX / io->blocksize) {
    return false;
  }
  uint64_t offset = actual * io->blocksize + at % io->blocksize;
  if (offset < actual * io->blocksize || offset >= io->image_size) {
    return false;
  }
  if (!tiff_edge_work(c, 1)) {
    return false;
  }
  if (!io->read(io->context, offset, 1, value)) {
    c->retry = true;
    return false;
  }
  return true;
}

static inline bool tiff_edge_gradient(TiffRawContext *c, uint64_t at,
    uint64_t limit, uint16_t *value) {
  const TiffRawProfile *p = &c->state->profile;
  uint8_t left, right;
  if (!tiff_edge_work(c, 1) || at < p->start || at >= p->end
      || (at - p->start) % p->stride < p->samples
      || !tiff_edge_byte(c, at - p->samples, limit, &left)
      || !tiff_edge_byte(c, at, limit, &right)) {
    return false;
  }
  *value = (uint16_t)abs((int)right - left);
  return true;
}

// True means an applicable discrete model: UINT64_MAX is a contradiction;
// otherwise cost ranks consistent joins. False is insufficient prefix/model
// evidence or incomplete work. Callers MUST honor paused/retry before falling
// back. Recompute on retry; this helper owns no persistent state or caches.
//
// Learn ALL exact shifts [-4,4] from two successive row transitions wholly
// before logical's boundary (three complete rows). Require at least two sharp
// edge columns and two flat columns in each sampled row. Jumps must exceed48,
// the existing raw predictor's error ceiling; smooth ramps are not this model.
// Join samples must agree in edge/flat location, retain sharp edges, and have
// mean magnitude error <=8 (the existing predictor's additive floor). Neither
// existing raw-score threshold is relaxed. These are DISTINCT eligibility
// rules, not equivalent validation: polarity/interior corruption can tie.
//
// At most96 sample comparisons:24 sites x2 fitted transitions,48 join sites.
// Each site considers at most9 shifts; all reads and loops consume budget.
static inline bool tiff_edge_cost(TiffRawContext *c, uint64_t logical,
    uint64_t *cost) {
  if (!cost) {
    return false;
  }
  *cost = UINT64_MAX;
  if (!c || !c->io || !c->state || !c->io->candidate || !c->io->read
      || !c->io->status || c->paused || c->retry) {
    return false;
  }
  const TiffRawProfile *p = &c->state->profile;
  const TiffRawCandidate *owner = c->io->candidate;
  const TiffRawCandidate *real = c->coverage_owner ? c->coverage_owner : owner;
  uint64_t b = c->io->blocksize;
  if (b < 64 || c->state->fixed_count > TIFF_RAW_FIXED
      || !owner->map || !real->map || !owner->count
      || owner->count > TIFF_RAW_MAX_BYTES / 64
      || owner->length > TIFF_RAW_MAX_BYTES
      || c->used_count > owner->count || real->count > TIFF_RAW_MAX_BYTES / 64
      || !p->stride || (p->samples != 1 && p->samples != 3)
      || p->stride % p->samples || p->start >= p->end || p->end > p->extent
      || p->extent > TIFF_RAW_MAX_BYTES || p->extent > c->io->maximum
      || logical > UINT64_MAX / b || p->stride > p->end - p->start
      || (p->end - p->start) % p->stride || !tiff_edge_work(c, 1)) {
    return false;
  }
  uint64_t cut = logical * b, width = p->stride / p->samples;
  if (cut < p->start || cut >= p->end || width <= 9
      || (cut - p->start) / p->stride < 3) {
    return false;
  }
  uint64_t row = (cut - p->start) / p->stride - 1;
  uint64_t span = (width - 9) * p->samples;
  unsigned fit = span < TIFF_EDGE_FIT ? (unsigned)span : TIFF_EDGE_FIT;
  uint16_t base[2][TIFF_EDGE_FIT];
  uint64_t position[TIFF_EDGE_FIT];
  for (unsigned i = 0; i < fit; i++) {
    if (!tiff_edge_work(c, 1)) {
      return false;
    }
    position[i] = 5 * p->samples + ((2 * i + 1) * span) / (2 * fit);
  }
  for (unsigned r = 0; r < 2; r++) {
    uint64_t first_edge = UINT64_MAX, first_flat = UINT64_MAX;
    bool edges = false, flats = false;
    for (unsigned i = 0; i < fit; i++) {
      uint64_t x = position[i] / p->samples;
      uint64_t at = p->start + (row - r) * p->stride + position[i];
      if (!tiff_edge_work(c, 1) || !tiff_edge_gradient(c, at, cut, &base[r][i])) {
        return false;
      }
      if (base[r][i] > 48) {
        edges = edges || (first_edge != UINT64_MAX && x != first_edge);
        first_edge = x;
      }
      else if (!base[r][i]) {
        flats = flats || (first_flat != UINT64_MAX && x != first_flat);
        first_flat = x;
      }
      else {
        return false;
      }
    }
    if (!edges || !flats) {
      return false;
    }
  }
  unsigned shifts = 0;
  for (unsigned s = 0; s < TIFF_EDGE_SHIFTS; s++) {
    bool exact = true;
    for (unsigned r = 0; exact && r < 2; r++) {
      for (unsigned i = 0; i < fit; i++) {
        uint16_t previous;
        uint64_t at = p->start + (row - r - 1) * p->stride + position[i];
        at = at - 4 * p->samples + s * p->samples;
        if (!tiff_edge_work(c, 1) || !tiff_edge_gradient(c, at, cut, &previous)) {
          return false;
        }
        if (previous != base[r][i]) {
          exact = false;
          break;
        }
      }
    }
    if (exact) {
      shifts |= 1U << s;
    }
  }
  if (!shifts) {
    return false;
  }
  uint64_t end = p->end - cut < b ? p->end : cut + b;
  if (end - cut > p->stride) {
    end = cut + p->stride;
  }
  unsigned samples = end - cut < TIFF_EDGE_JOIN ? (unsigned)(end - cut) : TIFF_EDGE_JOIN;
  uint64_t positions[TIFF_EDGE_JOIN];
  unsigned n = 0;
  for (unsigned i = 0; i < samples; i++) {
    if (!tiff_edge_work(c, 1)) {
      return false;
    }
    uint64_t at = cut + ((2 * i + 1) * (end - cut)) / (2 * samples);
    uint64_t x = ((at - p->start) % p->stride) / p->samples;
    // All possible shifted reference pixels must precede the cut; never
    // clip a shift to the row/image edge, which would invent a match.
    if (x >= 5 && x < width - 4 && at - p->stride + 4 * p->samples < cut) {
      positions[n++] = at;
    }
  }
  uint16_t expected[TIFF_EDGE_SHIFTS][TIFF_EDGE_JOIN];
  for (unsigned s = 0; s < TIFF_EDGE_SHIFTS; s++) {
    if (!tiff_edge_work(c, 1)) {
      return false;
    }
    if (!(shifts & (1U << s))) {
      continue;
    }
    uint64_t first_edge = UINT64_MAX, first_flat = UINT64_MAX;
    bool edges = false, flats = false;
    for (unsigned i = 0; i < n; i++) {
      uint64_t at = positions[i] - p->stride - 4 * p->samples + s * p->samples;
      uint64_t x = ((at - p->start) % p->stride) / p->samples;
      if (!tiff_edge_work(c, 1) || !tiff_edge_gradient(c, at, cut, &expected[s][i])) {
        return false;
      }
      if (expected[s][i] > 48) {
        edges = edges || (first_edge != UINT64_MAX && x != first_edge);
        first_edge = x;
      }
      else if (!expected[s][i]) {
        flats = flats || (first_flat != UINT64_MAX && x != first_flat);
        first_flat = x;
      }
      else {
        return false;
      }
    }
    if (!edges || !flats) {
      return false;
    }
  }
  uint16_t current[TIFF_EDGE_JOIN];
  for (unsigned i = 0; i < n; i++) {
    if (!tiff_edge_work(c, 1) || !tiff_edge_gradient(c, positions[i], end, &current[i])) {
      return !c->paused && !c->retry;
    }
  }
  uint64_t best = UINT64_MAX;
  for (unsigned s = 0; s < TIFF_EDGE_SHIFTS; s++) {
    if (!tiff_edge_work(c, 1)) {
      return false;
    }
    if (!(shifts & (1U << s))) {
      continue;
    }
    uint64_t error = 0;
    bool consistent = true;
    for (unsigned i = 0; i < n; i++) {
      if (!tiff_edge_work(c, 1)) {
        return false;
      }
      if ((!current[i]) != (!expected[s][i]) || (current[i] && current[i] <= 48)) {
        consistent = false;
        break;
      }
      error += (uint64_t)abs((int)current[i] - expected[s][i]);
    }
    if (consistent && error <= 8 * n && error * 1024 / n < best) {
      best = error * 1024 / n;
    }
  }
  *cost = best;
  return true;
}

#endif
