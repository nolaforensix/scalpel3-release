#ifndef TIFF_NATIVE_LOOKAHEAD_H
#define TIFF_NATIVE_LOOKAHEAD_H

#include "tiff-progress.h"

typedef enum TiffLookaheadStage {
  TIFF_LOOK_BASE, TIFF_LOOK_BIND, TIFF_LOOK_WORK, TIFF_LOOK_READY
} TiffLookaheadStage;
typedef struct TiffLookaheadRuntime {
  TiffRawIO *original;
  TiffRawIO io;
  TiffRawState *raw;
  TiffLookaheadSession session;
  TiffLookaheadCapture capture;
  uint64_t *owner_slots, ticks;
  TiffLookaheadStage stage;
  bool intercept, hit, invalid;
} TiffLookaheadRuntime;

static inline bool tiff_lookahead_read(void *context, uint64_t at, uint64_t n, void *out);
static inline unsigned tiff_lookahead_status(void *context, uint64_t actual);
static inline int tiff_lookahead_stop(void *context);
static inline bool tiff_lookahead_adopt(void *context, const TiffRawCandidate *next);
static inline void tiff_lookahead_runtime_close(TiffLookaheadRuntime *r);
static inline TiffRawResult tiff_lookahead_invalidate(TiffLookaheadRuntime *r,
    TiffRawState *s, TiffLookaheadProgress *p, bool invalid);
static inline uint64_t tiff_lookahead_adopt_bound(const TiffRawState *s, uint32_t blocksize);
static inline bool tiff_lookahead_advanced(const TiffRawState *before,
    const TiffLookaheadProgress *previous, uint64_t old_length, uint64_t old_ticks,
    const TiffRawState *after, const TiffLookaheadProgress *current,
    uint64_t length, uint64_t ticks, TiffRawResult result);
static inline TiffRawResult tiff_raw_lookahead_search(TiffRawIO *io, TiffRawState *s,
    TiffLookaheadProgress *p, TiffLookaheadRuntime *r, uint64_t budget);

static inline bool tiff_lookahead_read(void *context, uint64_t at, uint64_t n, void *out) {
  TiffLookaheadRuntime *r = context;
  return r->original->read(r->original->context, at, n, out);
}
static inline unsigned tiff_lookahead_status(void *context, uint64_t actual) {
  TiffLookaheadRuntime *r = context;
  return r->original->status(r->original->context, actual);
}
static inline int tiff_lookahead_stop(void *context) {
  TiffLookaheadRuntime *r = context;
  if (r->original->stop && r->original->stop(r->original->context)) {
    return 1;
  }
  if (r->intercept && r->raw->phase == TIFF_RAW_EVALUATE
      && r->raw->choice_count > 1 && r->raw->eval_index == r->raw->choice_count
      && r->raw->best_blocks) {
    r->hit = true;
    return 1;
  }
  r->ticks++;
  return 0;
}
static inline bool tiff_lookahead_adopt(void *context, const TiffRawCandidate *next) {
  TiffLookaheadRuntime *r = context;
  return !r->original->adopt || r->original->adopt(r->original->context, next);
}
static inline void tiff_lookahead_runtime_close(TiffLookaheadRuntime *r) {
  tiff_la_close(&r->session);
  free(r->owner_slots);
  memset(r, 0, sizeof(*r));
}

// Invalidate ranks, not the owner. A later invocation must obtain fresh trials,
// never re-certify the old ranks under a new binding. No immediate requeue loop.
static inline TiffRawResult tiff_lookahead_invalidate(TiffLookaheadRuntime *r,
    TiffRawState *s, TiffLookaheadProgress *p, bool invalid) {
  tiff_lookahead_runtime_close(r);
  r->invalid = invalid;
  memset(p, 0, sizeof(*p));
  tiff_raw_scan_reset(s);
  return TIFF_RAW_STALE;
}

// Indexed actual adopt: two fixed checks, materialization/final-pair/map passes
// at64 slots/tick and byte hashing at4096 bytes/tick. <=65792 at64MiB/min64B.
static inline uint64_t tiff_lookahead_adopt_bound(const TiffRawState *s, uint32_t blocksize) {
  const uint64_t n = tiff_raw_blocks(s->profile.extent, blocksize);
  return 2 * s->fixed_count + 3 * ((n + 63) / 64)
      + (s->profile.extent + 4095) / 4096;
}

// Work consumed by an exhausted slice is progress, including capture/indexing.
// Do NOT treat ordinary terminal PARTIAL verification ticks as search progress.
static inline bool tiff_lookahead_advanced(const TiffRawState *before,
    const TiffLookaheadProgress *previous, uint64_t old_length, uint64_t old_ticks,
    const TiffRawState *after, const TiffLookaheadProgress *current,
    uint64_t length, uint64_t ticks, TiffRawResult result) {
  return old_length != length || memcmp(before, after, sizeof(*before))
      || memcmp(previous, current, sizeof(*previous))
      || (result == TIFF_RAW_PAUSED && ticks != old_ticks);
}

// Native-format-local controller. All calls share ONE <=200000 tick slice;
// no replenishment. Scratch indexes and staged preview preparation survive
// ordinary yields, never checkpoints; the saved frontier includes third runs.
// Fresh entry/READY domain passes remain non-atomic; native adopt rechecks pairs.
static inline TiffRawResult tiff_raw_lookahead_search(TiffRawIO *io, TiffRawState *s,
    TiffLookaheadProgress *p, TiffLookaheadRuntime *r, uint64_t budget) {
  if (!io || !s || !p || !r || !io->candidate || !io->read || !io->status
      || io->blocksize < 64 || io->blocksize > 65536
      || !io->image_size || io->image_size > INT64_MAX
      || !io->maximum || io->maximum > TIFF_RAW_MAX_BYTES
      || !io->candidate->length || io->candidate->length > io->maximum
      || io->candidate->count != tiff_raw_blocks(io->candidate->length, io->blocksize)
      || !io->candidate->map || !io->candidate->data
      || budget > TIFF_LA_CALL || (p->version && !tiff_la_valid(p))) {
    return TIFF_RAW_STALE;
  }
  if (!r->original) {
    r->original = io;
    r->io = *io;
    r->io.context = r;
    r->io.read = tiff_lookahead_read;
    r->io.status = tiff_lookahead_status;
    r->io.stop = tiff_lookahead_stop;
    r->io.adopt = tiff_lookahead_adopt;
    r->raw = s;
    r->stage = !p->version ? TIFF_LOOK_BASE
        : p->phase == TIFF_LA_READY ? TIFF_LOOK_READY : TIFF_LOOK_BIND;
  }
  if (r->original != io || r->raw != s) {
    return tiff_lookahead_invalidate(r, s, p, true);
  }
  if (r->io.image_size != io->image_size || r->io.maximum != io->maximum
      || r->io.blocksize != io->blocksize || r->io.candidate != io->candidate
      || memcmp(r->io.image_id, io->image_id, sizeof(io->image_id))) {
    return tiff_lookahead_invalidate(r, s, p, false);
  }
  const uint64_t first_tick = r->ticks;
  while (r->ticks - first_tick < budget) {
    uint64_t left = budget - (r->ticks - first_tick);
    if (r->stage == TIFF_LOOK_BASE) {
      r->intercept = true;
      r->hit = false;
      TiffRawResult result = tiff_raw_search(&r->io, s, left);
      r->intercept = false;
      if (!r->hit) {
        return result;
      }
      r->stage = TIFF_LOOK_BIND;
      continue;
    }
    if (!r->owner_slots) {
      TiffRawContext c = {.io = &r->io, .state = s, .remaining = left};
      TiffRawResult indexed = tiff_raw_make_index(&c);
      if (indexed != TIFF_RAW_PARTIAL) {
        return indexed;
      }
      r->owner_slots = c.used_slots;
      left = budget - (r->ticks - first_tick);
    }
    if (r->stage == TIFF_LOOK_BIND || r->stage == TIFF_LOOK_READY) {
      const uint64_t reserve = r->stage == TIFF_LOOK_READY
          ? tiff_lookahead_adopt_bound(s, io->blocksize) : 0;
      // Finish READY verification and adoption in the SAME slice. Reserving
      // bounded adoption work prevents a verify/adopt starvation cycle.
      if (left <= reserve) {
        return TIFF_RAW_PAUSED;
      }
      r->capture.owner_slots = r->owner_slots;
      TiffLookaheadResult got = tiff_la_capture(&r->capture, &r->io, s, left - reserve);
      if (got == TIFF_LA_YIELD || got == TIFF_LA_RESOURCE) {
        return got == TIFF_LA_YIELD ? TIFF_RAW_PAUSED : TIFF_RAW_RETRY;
      }
      if (got != TIFF_LA_DONE) {
        return tiff_lookahead_invalidate(r, s, p, got == TIFF_LA_INVALID);
      }
      if (r->stage == TIFF_LOOK_READY) {
        TiffRawState proposal = *s;
        got = tiff_la_select(p, &r->capture.binding, &proposal);
        memset(&r->capture, 0, sizeof(r->capture));
        if (got != TIFF_LA_DONE) {
          return tiff_lookahead_invalidate(r, s, p, got == TIFF_LA_INVALID);
        }
        if (proposal.ambiguous) {
          return TIFF_RAW_AMBIGUOUS;
        }
        proposal.phase = TIFF_RAW_COMMIT;
        TiffRawContext c = {.io = &r->io, .state = &proposal,
            .remaining = budget - (r->ticks - first_tick),
            .used_slots = r->owner_slots, .used_count = io->candidate->count};
        const uint64_t length = io->candidate->length;
        TiffRawResult adopted = tiff_raw_adopt(&c);
        if (io->candidate->length != length) {
          *s = proposal;
          memset(p, 0, sizeof(*p));
          tiff_lookahead_runtime_close(r);
          return adopted;
        }
        if (adopted == TIFF_RAW_PARTIAL || adopted == TIFF_RAW_STALE) {
          return tiff_lookahead_invalidate(r, s, p, false);
        }
        // Keep READY; retry gets a new domain capture, never a new certification
        // of saved ranks. Allocation/callback failure does not mutate raw source.
        return adopted;
      }
      if (!p->version) {
        got = tiff_la_start(p, &r->capture.binding, s);
        if (got != TIFF_LA_MORE) {
          return tiff_lookahead_invalidate(r, s, p, got != TIFF_LA_SKIP);
        }
      }
      got = tiff_la_attach(&r->session, p, &r->io, s, &r->capture.binding);
      memset(&r->capture, 0, sizeof(r->capture));
      if (got != TIFF_LA_MORE) {
        return tiff_lookahead_invalidate(r, s, p, got == TIFF_LA_INVALID);
      }
      r->session.owner_slots = r->owner_slots;
      r->stage = TIFF_LOOK_WORK;
      continue;
    }
    if (p->phase == TIFF_LA_READY) {
      tiff_la_close(&r->session);
      r->stage = TIFF_LOOK_READY;
      continue;
    }
    TiffLookaheadResult got = tiff_la_step(p, &r->session, left);
    if (got == TIFF_LA_YIELD || got == TIFF_LA_RESOURCE) {
      return got == TIFF_LA_YIELD ? TIFF_RAW_PAUSED : TIFF_RAW_RETRY;
    }
    if (got != TIFF_LA_MORE && got != TIFF_LA_DONE) {
      return tiff_lookahead_invalidate(r, s, p, got == TIFF_LA_INVALID);
    }
  }
  return TIFF_RAW_PAUSED;
}

#endif
