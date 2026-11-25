#ifndef TIFF_LOOKAHEAD_PROGRESS_H
#define TIFF_LOOKAHEAD_PROGRESS_H

#include "tiff-preview.h"

#define TIFF_LA_VERSION UINT64_C(0x5449464c41303032)
#define TIFF_LA_CALL UINT64_C(200000)
#define TIFF_LA_WORK UINT64_C(8000000)
#define TIFF_LA_COST UINT64_C(49152)

typedef enum TiffLookaheadPhase {
  TIFF_LA_DIAGNOSTIC, TIFF_LA_ROOT, TIFF_LA_PREVIEW, TIFF_LA_SCAN,
  TIFF_LA_CHILD, TIFF_LA_THIRD_PREVIEW, TIFF_LA_THIRD_SCAN, TIFF_LA_THIRD,
  TIFF_LA_REDUCE, TIFF_LA_READY
} TiffLookaheadPhase;
typedef enum TiffLookaheadResult {
  TIFF_LA_MORE, TIFF_LA_YIELD, TIFF_LA_RESOURCE, TIFF_LA_STALE,
  TIFF_LA_INVALID, TIFF_LA_DONE, TIFF_LA_SKIP
} TiffLookaheadResult;

// Fixed-width integers only: no bool representations, pointers, caches or IO.
typedef struct TiffLookaheadBinding {
  uint64_t image_size, maximum, blocksize, length, count;
  uint64_t image[4], bytes[4], map[4], semantics[4], eligibility[4];
} TiffLookaheadBinding;
typedef struct TiffLookaheadRun {
  uint64_t blocks, cost, done;
} TiffLookaheadRun;
typedef struct TiffLookaheadRoot {
  uint64_t actual, seed_cost;
  TiffLookaheadRun run;
  uint64_t next_actual, child_count, child_index, prepared;
  TiffRawChoice children[8];
  TiffLookaheadRun runs[8];
  uint64_t second, second_blocks, third, third_blocks, cost, complete, tied, done;
} TiffLookaheadRoot;
// Only the active child's third-run frontier is needed. Completed children
// remain represented by their cursor, transcript and the root's best route.
typedef struct TiffLookaheadThird {
  uint64_t next_actual, count, index, prepared;
  TiffRawChoice choices[8];
  TiffLookaheadRun runs[8];
} TiffLookaheadThird;
typedef struct TiffLookaheadProgress {
  uint64_t version, phase, horizon, root_count, root_index, diagnostic;
  uint64_t work, serial, transcript[4], limited, winner, tied;
  uint64_t baseline_actual, baseline_blocks, baseline_cost, baseline_ambiguous;
  TiffLookaheadBinding binding;
  TiffLookaheadRoot roots[8];
  TiffLookaheadThird third;
} TiffLookaheadProgress;

// Capture is resumable between ordinary budget yields. After a process restore
// start a NEW capture, never certify old records using a partially saved pass.
// Status contains only visibility/coverage; reservations are not owner identity.
typedef struct TiffLookaheadCapture {
  TiffLookaheadBinding binding;
  uint64_t next_actual;
  uint64_t *owner_slots;
  bool begun, done;
} TiffLookaheadCapture;

// Transient, non-copyable and NEVER serialized. Keep the real owner exclusive;
// coverage may grow. Bind at entry/resume and again at READY before application.
// No full-domain hash per trial. A final live pair check remains necessary.
typedef struct TiffLookaheadSession {
  TiffRawIO *io;
  TiffRawIO *original_io;
  TiffRawIO scoring_io;
  TiffRawState *source;
  TiffLookaheadBinding observed;
  TiffPreview preview;
  uint64_t preview_root, preview_child, preview_stage;
  uint64_t ticks;
  uint64_t *owner_slots, *preview_slots;
  bool attached;
} TiffLookaheadSession;

_Static_assert(sizeof(TiffRawChoice) == 16, "choice wire fields");
_Static_assert(sizeof(TiffLookaheadBinding) == 25 * 8, "binding wire fields");
_Static_assert(sizeof(TiffLookaheadRoot) == 57 * 8, "root wire fields");
_Static_assert(sizeof(TiffLookaheadThird) == 44 * 8, "third-run wire fields");
_Static_assert(sizeof(TiffLookaheadProgress) == (19 + 25 + 8 * 57 + 44) * 8,
               "progress wire fields");

static inline bool tiff_la_hash(const void *bytes, size_t n, uint64_t out[4]);
static inline bool tiff_la_semantics(const TiffRawState *s, uint64_t out[4]);
static inline bool tiff_la_valid(const TiffLookaheadProgress *p);
static inline TiffLookaheadResult tiff_la_capture(TiffLookaheadCapture *capture,
    TiffRawIO *io, TiffRawState *s, uint64_t budget);
static inline TiffLookaheadResult tiff_la_start(TiffLookaheadProgress *p,
    const TiffLookaheadBinding *binding, const TiffRawState *s);
static inline void tiff_la_close(TiffLookaheadSession *session);
static inline void tiff_la_preview_close(TiffLookaheadSession *session);
static inline TiffLookaheadResult tiff_la_preview_prepare(TiffLookaheadSession *session,
    const TiffLookaheadProgress *p, bool third, uint64_t budget);
static inline TiffLookaheadResult tiff_la_attach(TiffLookaheadSession *session,
    const TiffLookaheadProgress *p, TiffRawIO *io, TiffRawState *s,
    const TiffLookaheadBinding *observed);
static inline void tiff_la_shortlist(TiffLookaheadRoot *r, uint64_t actual, uint64_t cost);
static inline void tiff_la_insert(TiffRawChoice choices[8], uint64_t *count,
    uint64_t actual, uint64_t cost);
static inline void tiff_la_child_done(TiffLookaheadProgress *p, TiffLookaheadRoot *r);
static inline bool tiff_la_event(TiffLookaheadProgress *p, uint64_t a, uint64_t b,
    uint64_t cost, uint64_t eligible);
static inline bool tiff_la_read(void *context, uint64_t at, uint64_t size, void *out);
static inline unsigned tiff_la_status(void *context, uint64_t actual);
static inline int tiff_la_stop(void *context);
static inline TiffLookaheadResult tiff_la_step_inner(TiffLookaheadProgress *p,
    TiffLookaheadSession *session, uint64_t budget);
static inline TiffLookaheadResult tiff_la_step(TiffLookaheadProgress *p,
    TiffLookaheadSession *session, uint64_t budget);
static inline TiffLookaheadResult tiff_la_select(const TiffLookaheadProgress *p,
    const TiffLookaheadBinding *fresh, TiffRawState *s);
static inline size_t tiff_la_wire_size(void);
static inline bool tiff_la_store(const TiffLookaheadProgress *p, void *out, size_t size);
static inline bool tiff_la_load(TiffLookaheadProgress *p, const void *in, size_t size);
static inline bool tiff_la_clone(TiffLookaheadProgress *out, const TiffLookaheadProgress *in);

// Convert digests to numeric words so the entire carrier has an explicit LE wire.
static inline bool tiff_la_hash(const void *bytes, size_t n, uint64_t out[4]) {
  uint8_t digest[32];
  if (!tiff_raw_digest(bytes, n, digest)) {
    return false;
  }
  for (unsigned i = 0; i < 4; i++) {
    out[i] = 0;
    for (unsigned j = 0; j < 8; j++) {
      out[i] |= (uint64_t)digest[i * 8 + j] << (j * 8);
    }
  }
  return true;
}

// Bind semantic source inputs, not padding/transient scratch or unrelated cursors.
static inline bool tiff_la_semantics(const TiffRawState *s, uint64_t out[4]) {
  if (s->fixed_count > TIFF_RAW_FIXED || s->choice_count > 8) {
    return false;
  }
  uint64_t words[32 + TIFF_RAW_FIXED * 6 + 16] = {0};
  size_t n = 0;
#define TIFF_LA_SEM(v) words[n++] = (v)
  TIFF_LA_SEM(s->version); TIFF_LA_SEM(s->header); TIFF_LA_SEM(s->first_ifd);
  TIFF_LA_SEM(s->profile.extent); TIFF_LA_SEM(s->profile.start);
  TIFF_LA_SEM(s->profile.end); TIFF_LA_SEM(s->profile.stride);
  TIFF_LA_SEM(s->profile.samples); TIFF_LA_SEM(s->fixed_count);
  TIFF_LA_SEM(s->choice_count); TIFF_LA_SEM(s->best_actual);
  TIFF_LA_SEM(s->best_blocks); TIFF_LA_SEM(s->best_cost); TIFF_LA_SEM(s->ambiguous);
  for (uint32_t i = 0; i < s->fixed_count; i++) {
    TIFF_LA_SEM(s->fixed[i].logical); TIFF_LA_SEM(s->fixed[i].actual);
    for (unsigned j = 0; j < 4; j++) {
      uint64_t v = 0;
      for (unsigned k = 0; k < 8; k++) {
        v |= (uint64_t)s->fixed[i].digest[j * 8 + k] << (k * 8);
      }
      TIFF_LA_SEM(v);
    }
  }
  for (uint32_t i = 0; i < s->choice_count; i++) {
    TIFF_LA_SEM(s->choices[i].actual); TIFF_LA_SEM(s->choices[i].cost);
  }
#undef TIFF_LA_SEM
  uint8_t encoded[sizeof(words)];
  for (size_t i = 0; i < n; i++) {
    for (unsigned j = 0; j < 8; j++) {
      encoded[i * 8 + j] = (uint8_t)(words[i] >> (j * 8));
    }
  }
  return tiff_la_hash(encoded, n * 8, out);
}

// A non-atomic traversal, not a backend epoch. The backend input and primary
// mapping must remain immutable; monotonic live coverage is checked on resume,
// at READY, and by raw_pair during every read/adoption. Never rebase p.binding.
static inline TiffLookaheadResult tiff_la_capture(TiffLookaheadCapture *capture,
    TiffRawIO *io, TiffRawState *s, uint64_t budget) {
  if (!io || !s || !io->candidate || !io->candidate->data || !io->candidate->map
      || !io->read || !io->status || io->blocksize < 64 || io->blocksize > 65536
      || !io->image_size || io->image_size > INT64_MAX || !io->maximum
      || io->maximum > TIFF_RAW_MAX_BYTES || !io->candidate->length
      || io->candidate->length > io->maximum
      || io->candidate->count != tiff_raw_blocks(io->candidate->length, io->blocksize)
      || !tiff_raw_sane(s, io) || s->phase != TIFF_RAW_EVALUATE
      || s->eval_index != s->choice_count || !s->choice_count) {
    return TIFF_LA_INVALID;
  }
  if (budget > TIFF_LA_CALL) {
    return TIFF_LA_INVALID;
  }
  TiffRawContext c = {.io = io, .state = s, .remaining = budget,
      .used_slots = capture->owner_slots, .used_count = io->candidate->count};
  if (!tiff_raw_tick(&c)) {
    return TIFF_LA_YIELD;
  }
  if (!capture->begun) {
    TiffLookaheadBinding b = {.image_size = io->image_size, .maximum = io->maximum,
        .blocksize = io->blocksize, .length = io->candidate->length,
        .count = io->candidate->count};
    uint8_t bytes[32], map[32];
    if (!tiff_raw_binding(&c, io->candidate, bytes, map)
        || !tiff_raw_owner_check(&c) || !tiff_raw_fixed_check(&c, false)) {
      return c.paused ? TIFF_LA_YIELD : c.retry ? TIFF_LA_RESOURCE : TIFF_LA_STALE;
    }
    if (s->prefix_length != b.length || s->header != io->candidate->map[0]
        || memcmp(s->prefix_digest, bytes, 32) || memcmp(s->map_digest, map, 32)) {
      return TIFF_LA_STALE;
    }
    if (!tiff_la_hash(io->image_id, 32, b.image) || !tiff_la_hash(bytes, 32, b.bytes)
        || !tiff_la_hash(map, 32, b.map) || !tiff_la_semantics(s, b.semantics)) {
      return TIFF_LA_RESOURCE;
    }
    capture->binding = b;
    capture->begun = true;
  }
  const uint64_t blocks = tiff_raw_blocks(io->image_size, io->blocksize);
  while (capture->next_actual < blocks) {
    if (!tiff_raw_tick(&c)) {
      return TIFF_LA_YIELD;
    }
    uint8_t encoded[32 + 8 + 256] = {0};
    for (unsigned i = 0; i < 4; i++) {
      for (unsigned j = 0; j < 8; j++) {
        encoded[i * 8 + j] = (uint8_t)(capture->binding.eligibility[i] >> (8 * j));
      }
    }
    uint64_t at = capture->next_actual, take = blocks - at;
    if (take > 256) {
      take = 256;
    }
    for (unsigned j = 0; j < 8; j++) {
      encoded[32 + j] = (uint8_t)(at >> (8 * j));
    }
    for (uint64_t i = 0; i < take; i++) {
      encoded[40 + i] = (uint8_t)(io->status(io->context, at + i)
          & (TIFF_RAW_VISIBLE | TIFF_RAW_COVERED));
    }
    uint64_t hash[4];
    if (!tiff_la_hash(encoded, (size_t)take + 40, hash)) {
      return TIFF_LA_RESOURCE;
    }
    memcpy(capture->binding.eligibility, hash, sizeof(hash));
    capture->next_actual += take;
  }
  capture->done = true;
  return TIFF_LA_DONE;
}

// Validate all indices before indexing. Costs are integer scores, not floats.
static inline bool tiff_la_valid(const TiffLookaheadProgress *p) {
  const TiffLookaheadBinding *b = &p->binding;
  if (p->version != TIFF_LA_VERSION || p->phase > TIFF_LA_READY
      || !p->horizon || p->horizon > 32 || !p->root_count || p->root_count > 8
      || p->root_index > p->root_count || p->limited > 1 || p->tied > 1
      || p->baseline_ambiguous > 1 || p->work > TIFF_LA_WORK
      || (p->winner != UINT64_MAX && p->winner >= p->root_count)
      || b->blocksize < 64 || b->blocksize > 65536 || !b->image_size
      || b->image_size > INT64_MAX || !b->maximum || b->maximum > TIFF_RAW_MAX_BYTES
      || !b->length || b->length > b->maximum
      || b->count != tiff_raw_blocks(b->length, (uint32_t)b->blocksize)
      || !p->baseline_blocks || p->baseline_blocks > 32 || p->baseline_cost > TIFF_LA_COST
      || p->baseline_actual >= tiff_raw_blocks(b->image_size, (uint32_t)b->blocksize)
      || p->diagnostic > b->image_size / b->blocksize
      || ((p->phase >= TIFF_LA_ROOT && p->phase <= TIFF_LA_REDUCE)
          && p->root_index >= p->root_count)) {
    return false;
  }
  const uint64_t blocks = b->image_size / b->blocksize;
  if ((p->limited && (p->phase != TIFF_LA_READY || p->work != TIFF_LA_WORK))
      || (p->phase == TIFF_LA_DIAGNOSTIC && p->root_index)
      || (p->phase != TIFF_LA_DIAGNOSTIC && !p->limited && p->root_count > 1
          && p->diagnostic != blocks)) {
    return false;
  }
  // One diagnostic scan, eight child scans and up to64 third-run scans.
  if (p->serial > blocks * (1 + 8 + 64) + 8 * 73 * 34 + 100) {
    return false;
  }
  for (uint64_t i = 0; i < 8; i++) {
    const TiffLookaheadRoot *r = &p->roots[i];
    if (i >= p->root_count) {
      TiffLookaheadRoot zero = {0};
      if (memcmp(r, &zero, sizeof(zero))) {
        return false;
      }
      continue;
    }
    if (r->actual >= blocks || r->seed_cost > TIFF_LA_COST
        || r->run.blocks > p->horizon || r->run.cost > r->run.blocks * TIFF_LA_COST
        || r->run.blocks > blocks - r->actual
        || r->run.done > 1 || r->next_actual > blocks || r->child_count > 8
        || r->child_index > r->child_count || r->prepared > 1 || r->complete > 1
        || r->tied > 1 || r->done > 1 || r->cost > p->horizon * TIFF_LA_COST
        || r->second_blocks > p->horizon - r->run.blocks
        || r->third_blocks > p->horizon - r->run.blocks - r->second_blocks
        || (r->second != UINT64_MAX && r->second >= blocks)
        || (r->third != UINT64_MAX && r->third >= blocks)
        || (r->second_blocks && (r->second == UINT64_MAX
            || r->second_blocks > blocks - r->second))
        || (r->third_blocks && (!r->second_blocks || r->third == UINT64_MAX
            || r->third_blocks > blocks - r->third))
        || (!r->third_blocks && r->third != UINT64_MAX)
        || (r->complete && r->run.blocks + r->second_blocks + r->third_blocks != p->horizon)
        || (r->done && (!r->run.done || r->child_index != r->child_count))
        || (i < p->root_index && !r->done)
        || (i > p->root_index && (r->run.blocks || r->run.done || r->done))
        || (r->prepared && (!r->run.done || !r->run.blocks || r->run.blocks == p->horizon))
        || (!r->prepared && (r->next_actual || r->child_count || r->child_index))) {
      return false;
    }
    for (uint64_t j = 0; j < 8; j++) {
      const TiffLookaheadRun *run = &r->runs[j];
      if (run->blocks > p->horizon - r->run.blocks
          || run->cost > run->blocks * TIFF_LA_COST || run->done > 1
          || (j < r->child_index && !run->done)
          || (j < r->child_count && (r->children[j].actual >= blocks
              || r->children[j].cost > TIFF_LA_COST
              || run->blocks > blocks - r->children[j].actual))
          || (j >= r->child_count && (run->blocks || run->cost || run->done
              || r->children[j].actual || r->children[j].cost))) {
        return false;
      }
    }
  }
  const bool third_phase = p->phase >= TIFF_LA_THIRD_PREVIEW && p->phase <= TIFF_LA_THIRD;
  const TiffLookaheadThird *g = &p->third;
  const TiffLookaheadThird empty = {0};
  if (third_phase || (p->limited && memcmp(g, &empty, sizeof(empty)))) {
    if (p->root_index >= p->root_count) {
      return false;
    }
    const TiffLookaheadRoot *r = &p->roots[p->root_index];
    if (!r->run.done || !r->run.blocks || !r->prepared || r->done
        || r->child_index >= r->child_count || r->next_actual != blocks) {
      return false;
    }
    const TiffLookaheadRun *child = &r->runs[r->child_index];
    if (!child->done || !child->blocks || child->blocks >= p->horizon - r->run.blocks
        || g->next_actual > blocks || g->count > 8 || g->index > g->count || g->prepared > 1
        || (!g->prepared && memcmp(g, &empty, sizeof(empty)))
        || (p->phase == TIFF_LA_THIRD_PREVIEW && g->prepared)
        || (p->phase == TIFF_LA_THIRD_SCAN && (!g->prepared || g->index))) {
      return false;
    }
    const uint64_t left = p->horizon - r->run.blocks - child->blocks;
    for (uint64_t j = 0; j < 8; j++) {
      const TiffLookaheadRun *run = &g->runs[j];
      if (run->blocks > left || run->cost > run->blocks * TIFF_LA_COST || run->done > 1
          || (j < g->index && !run->done)
          || (j < g->count && (g->choices[j].actual >= blocks
              || g->choices[j].cost > TIFF_LA_COST
              || run->blocks > blocks - g->choices[j].actual))
          || (j >= g->count && (run->blocks || run->cost || run->done
              || g->choices[j].actual || g->choices[j].cost))) {
        return false;
      }
    }
    if (p->phase == TIFF_LA_THIRD && (!g->prepared || g->next_actual != blocks
        || g->index >= g->count || g->runs[g->index].done || g->runs[g->index].blocks == left)) {
      return false;
    }
  }
  else if (memcmp(g, &empty, sizeof(empty))) {
    return false;
  }
  if (p->phase == TIFF_LA_ROOT) {
    const TiffLookaheadRoot *r = &p->roots[p->root_index];
    if (r->run.done || r->run.blocks == p->horizon) {
      return false;
    }
  }
  if (p->phase == TIFF_LA_CHILD) {
    const TiffLookaheadRoot *r = &p->roots[p->root_index];
    if (!r->run.done || !r->run.blocks || !r->prepared
        || r->run.blocks >= p->horizon || r->child_index >= r->child_count
        || r->next_actual != blocks || r->runs[r->child_index].done
        || r->runs[r->child_index].blocks == p->horizon - r->run.blocks) {
      return false;
    }
  }
  if (p->phase == TIFF_LA_SCAN || p->phase == TIFF_LA_PREVIEW) {
    const TiffLookaheadRoot *r = &p->roots[p->root_index];
    if (!r->run.done || !r->run.blocks || r->run.blocks >= p->horizon
        || (p->phase == TIFF_LA_SCAN && (!r->prepared || r->child_index))
        || (p->phase == TIFF_LA_PREVIEW && r->prepared)) {
      return false;
    }
  }
  if (p->phase == TIFF_LA_REDUCE) {
    const TiffLookaheadRoot *r = &p->roots[p->root_index];
    if (!r->run.done || r->child_index != r->child_count
        || (r->run.blocks && r->run.blocks < p->horizon
            && (!r->prepared || r->next_actual != blocks))) {
      return false;
    }
  }
  if (p->phase == TIFF_LA_READY && !p->limited && p->root_count > 1
      && p->root_index != p->root_count) {
    return false;
  }
  return true;
}

// Native insertion is AFTER completed EVALUATE and its best_blocks check, before
// ambiguity/COMMIT. No viable baseline means SKIP (unchanged PARTIAL behavior),
// not INVALID/RESOURCE retry. Never manufacture a baseline or enqueue endlessly.
// First start only. Restarting an active carrier must be an explicit discard.
static inline TiffLookaheadResult tiff_la_start(TiffLookaheadProgress *p,
    const TiffLookaheadBinding *binding, const TiffRawState *s) {
  if (!p->version && s->phase == TIFF_RAW_EVALUATE
      && s->eval_index == s->choice_count && !s->best_blocks) {
    return TIFF_LA_SKIP;
  }
  uint64_t semantics[4];
  if (p->version || !binding->blocksize || s->choice_count > 8
      || !s->choice_count || s->phase != TIFF_RAW_EVALUATE
      || s->eval_index != s->choice_count || !tiff_la_semantics(s, semantics)
      || memcmp(semantics, binding->semantics, sizeof(semantics))
      || tiff_raw_blocks(s->profile.extent, (uint32_t)binding->blocksize) <= binding->count) {
    return TIFF_LA_INVALID;
  }
  TiffLookaheadProgress next = {.version = TIFF_LA_VERSION, .binding = *binding,
      .horizon = tiff_raw_blocks(s->profile.extent, (uint32_t)binding->blocksize) - binding->count,
      .root_count = s->choice_count, .winner = UINT64_MAX,
      .baseline_actual = s->best_actual, .baseline_blocks = s->best_blocks,
      .baseline_cost = s->best_cost, .baseline_ambiguous = s->ambiguous};
  if (next.horizon > 32) {
    next.horizon = 32;
  }
  for (uint64_t i = 0; i < next.root_count; i++) {
    next.roots[i].actual = s->choices[i].actual;
    next.roots[i].seed_cost = s->choices[i].cost;
    next.roots[i].second = UINT64_MAX;
    next.roots[i].third = UINT64_MAX;
  }
  if (next.root_count < 2) {
    next.phase = TIFF_LA_READY;
  }
  if (!tiff_la_valid(&next)) {
    return TIFF_LA_INVALID;
  }
  *p = next;
  return TIFF_LA_MORE;
}

static inline void tiff_la_close(TiffLookaheadSession *session) {
  tiff_la_preview_close(session);
  memset(session, 0, sizeof(*session));
}

// Borrowed real-owner index is never freed here. Preview owns only its expanded
// shadow index; pointers remain transient and do not enter the native codec.
static inline void tiff_la_preview_close(TiffLookaheadSession *session) {
  free(session->preview_slots);
  session->preview_slots = NULL;
  tiff_preview_close(&session->preview);
  session->preview_root = UINT64_MAX;
  session->preview_child = UINT64_MAX;
  session->preview_stage = 0;
}

// Rebuild one shadow from the real owner, then append one or two trial runs.
// Keep completed scratch stages across budget yields. After a checkpoint only
// this scratch is rebuilt, not any completed score/frontier. coverage_owner
// always remains the real owner, including while appending the second run.
static inline TiffLookaheadResult tiff_la_preview_prepare(TiffLookaheadSession *session,
    const TiffLookaheadProgress *p, bool third, uint64_t budget) {
  const TiffLookaheadRoot *r = &p->roots[p->root_index];
  if (session->preview_root != p->root_index
      || (session->preview_stage >= 4 && (!third || session->preview_child != r->child_index))) {
    tiff_la_preview_close(session);
  }
  TiffPreview *v = &session->preview;
  if (!session->preview_stage) {
    TiffRawResult got = tiff_preview_open(v, session->io, session->source, budget);
    if (got != TIFF_RAW_PARTIAL) {
      return got == TIFF_RAW_PAUSED ? TIFF_LA_YIELD
          : got == TIFF_RAW_RETRY ? TIFF_LA_RESOURCE : TIFF_LA_STALE;
    }
    budget = v->score.remaining;
    v->score.used_slots = session->owner_slots;
    v->score.used_count = session->io->candidate->count;
    session->preview_root = p->root_index;
    session->preview_stage = 1;
  }
  v->score.remaining = budget;
  v->score.paused = v->score.retry = false;
  for (;;) {
    const uint64_t stage = session->preview_stage;
    if (stage == 5 || (stage == 3 && !third)) {
      return TIFF_LA_DONE;
    }
    TiffRawResult got;
    if (stage == 1 || stage == 3) {
      const uint64_t blocks = stage == 1 ? r->run.blocks : r->runs[r->child_index].blocks;
      v->state.best_actual = stage == 1 ? r->actual : r->children[r->child_index].actual;
      v->state.best_blocks = blocks;
      const uint64_t count = v->shadow.count;
      got = tiff_raw_adopt(&v->score);
      if (got == TIFF_RAW_PARTIAL && v->shadow.count == count + blocks) {
        session->preview_stage++;
        if (stage == 3) {
          session->preview_child = r->child_index;
        }
        continue;
      }
    }
    else {
      if (!session->owner_slots) {
        session->preview_stage++;
        continue;
      }
      TiffRawContext indexed = v->score;
      indexed.used_slots = NULL;
      got = tiff_raw_make_index(&indexed);
      v->score.remaining = indexed.remaining;
      if (got == TIFF_RAW_PARTIAL) {
        free(session->preview_slots);
        session->preview_slots = indexed.used_slots;
        v->score.used_slots = indexed.used_slots;
        v->score.used_count = indexed.used_count;
        session->preview_stage++;
        continue;
      }
    }
    if (got == TIFF_RAW_PAUSED || got == TIFF_RAW_RETRY) {
      return got == TIFF_RAW_PAUSED ? TIFF_LA_YIELD : TIFF_LA_RESOURCE;
    }
    tiff_la_preview_close(session);
    return TIFF_LA_STALE;
  }
}

// observed must be a fresh completed capture, not a caller-rebased p.binding.
static inline TiffLookaheadResult tiff_la_attach(TiffLookaheadSession *session,
    const TiffLookaheadProgress *p, TiffRawIO *io, TiffRawState *s,
    const TiffLookaheadBinding *observed) {
  if (!tiff_la_valid(p) || session->attached || session->preview.shadow.data) {
    return TIFF_LA_INVALID;
  }
  if (memcmp(&p->binding, observed, sizeof(*observed))) {
    return TIFF_LA_STALE;
  }
  session->original_io = io;
  // Existing IO capabilities only. Count actual ticks, including failed scratch
  // rebuilds, without changing the frozen preview helper or any backend API.
  session->scoring_io = *io;
  session->scoring_io.context = session;
  session->scoring_io.read = tiff_la_read;
  session->scoring_io.status = tiff_la_status;
  session->scoring_io.stop = tiff_la_stop;
  session->scoring_io.adopt = NULL;
  session->io = &session->scoring_io;
  session->source = s;
  session->observed = *observed;
  session->preview_root = UINT64_MAX;
  session->preview_child = UINT64_MAX;
  session->attached = true;
  return TIFF_LA_MORE;
}

static inline void tiff_la_shortlist(TiffLookaheadRoot *r, uint64_t actual, uint64_t cost) {
  tiff_la_insert(r->children, &r->child_count, actual, cost);
}

static inline void tiff_la_insert(TiffRawChoice choices[8], uint64_t *count,
    uint64_t actual, uint64_t cost) {
  if (cost == UINT64_MAX) {
    return;
  }
  uint64_t i = 0;
  while (i < *count && choices[i].cost <= cost) {
    i++;
  }
  if (i < 8) {
    if (*count < 8) {
      (*count)++;
    }
    for (uint64_t j = *count - 1; j > i; j--) {
      choices[j] = choices[j - 1];
    }
    choices[i] = (TiffRawChoice){actual, cost};
  }
}

static inline void tiff_la_child_done(TiffLookaheadProgress *p, TiffLookaheadRoot *r) {
  memset(&p->third, 0, sizeof(p->third));
  r->child_index++;
  p->phase = r->child_index == r->child_count ? TIFF_LA_REDUCE : TIFF_LA_CHILD;
}

static inline bool tiff_la_read(void *context, uint64_t at, uint64_t size, void *out) {
  TiffLookaheadSession *s = context;
  return s->original_io->read(s->original_io->context, at, size, out);
}
static inline unsigned tiff_la_status(void *context, uint64_t actual) {
  TiffLookaheadSession *s = context;
  return s->original_io->status(s->original_io->context, actual);
}
static inline int tiff_la_stop(void *context) {
  TiffLookaheadSession *s = context;
  if (s->original_io->stop && s->original_io->stop(s->original_io->context)) {
    return 1;
  }
  s->ticks++;
  return 0;
}

// Completed-trial evidence includes rejected/zero-block scores and the phase
// coordinates. A scan cursor plus transcript binds all non-shortlisted trials.
static inline bool tiff_la_event(TiffLookaheadProgress *p, uint64_t a, uint64_t b,
    uint64_t cost, uint64_t eligible) {
  uint64_t words[13] = {p->transcript[0], p->transcript[1], p->transcript[2],
      p->transcript[3], p->serial, p->phase, p->root_index, a, b, cost, eligible,
      p->roots[p->root_index].child_index, p->third.index};
  uint8_t encoded[sizeof(words)];
  for (unsigned i = 0; i < 13; i++) {
    for (unsigned j = 0; j < 8; j++) {
      encoded[i * 8 + j] = (uint8_t)(words[i] >> (8 * j));
    }
  }
  if (!tiff_la_hash(encoded, sizeof(encoded), p->transcript)) {
    return false;
  }
  p->serial++;
  return true;
}

// One transaction per call. The caller may checkpoint AFTER publication even
// if a stop flag arrives late. If the real score pauses, only that unfinished
// bounded score is replayed. No completed score, cursor or rank is rolled back.
static inline TiffLookaheadResult tiff_la_step_inner(TiffLookaheadProgress *p,
    TiffLookaheadSession *session, uint64_t budget) {
  if (!tiff_la_valid(p) || !session->attached || budget > TIFF_LA_CALL) {
    return TIFF_LA_INVALID;
  }
  if (memcmp(&p->binding, &session->observed, sizeof(p->binding))) {
    return TIFF_LA_STALE;
  }
  TiffRawContext c = {.io = session->io, .state = session->source, .remaining = budget,
      .used_slots = session->owner_slots, .used_count = session->io->candidate->count};
  if (!tiff_raw_tick(&c)) {
    return TIFF_LA_YIELD;
  }
  if (p->phase == TIFF_LA_READY) {
    return TIFF_LA_DONE;
  }
  TiffLookaheadProgress next = *p;
  TiffLookaheadRoot *r = &next.roots[next.root_index];
  TiffLookaheadThird *g = &next.third;
  const uint64_t disk_blocks = p->binding.image_size / p->binding.blocksize;
  const bool third = p->phase >= TIFF_LA_THIRD_PREVIEW && p->phase <= TIFF_LA_THIRD;
  if (p->phase == TIFF_LA_PREVIEW || p->phase == TIFF_LA_SCAN || p->phase == TIFF_LA_CHILD || third) {
    TiffLookaheadResult result = tiff_la_preview_prepare(session, p, third, c.remaining);
    if (result != TIFF_LA_DONE) {
      return result;
    }
    c.remaining = session->preview.score.remaining;
    if ((!third && !r->prepared) || (third && !g->prepared)) {
      // The outer step charges all preparation, including interrupted stages.
      if (third) {
        g->prepared = 1;
        next.phase = TIFF_LA_THIRD_SCAN;
      }
      else {
        r->prepared = 1;
        next.phase = TIFF_LA_SCAN;
      }
      *p = next;
      return TIFF_LA_MORE;
    }
  }
  if (p->phase == TIFF_LA_REDUCE) {
    if (r->complete && (next.winner == UINT64_MAX || r->cost < next.roots[next.winner].cost)) {
      next.winner = next.root_index;
      next.tied = r->tied;
    }
    else if (r->complete && r->cost == next.roots[next.winner].cost) {
      next.tied = 1;
    }
    r->done = 1;
    next.root_index++;
    next.phase = next.root_index == next.root_count ? TIFF_LA_READY : TIFF_LA_ROOT;
    tiff_la_preview_close(session);
    *p = next;
    return TIFF_LA_MORE;
  }
  uint64_t actual = 0, block = 0;
  TiffLookaheadRun *run = NULL;
  if (p->phase == TIFF_LA_DIAGNOSTIC) {
    if (p->diagnostic == disk_blocks) {
      p->phase = TIFF_LA_ROOT;
      return TIFF_LA_MORE;
    }
    actual = p->diagnostic;
  }
  else if (p->phase == TIFF_LA_ROOT) {
    actual = r->actual;
    run = &r->run;
    block = run->blocks;
  }
  else if (p->phase == TIFF_LA_SCAN) {
    if (r->next_actual == disk_blocks) {
      p->phase = r->child_count ? TIFF_LA_CHILD : TIFF_LA_REDUCE;
      return TIFF_LA_MORE;
    }
    actual = r->next_actual;
  }
  else if (p->phase == TIFF_LA_CHILD) {
    actual = r->children[r->child_index].actual;
    run = &r->runs[r->child_index];
    block = run->blocks;
  }
  else if (p->phase == TIFF_LA_THIRD_SCAN) {
    if (g->next_actual == disk_blocks) {
      if (g->count) {
        next.phase = TIFF_LA_THIRD;
      }
      else {
        tiff_la_child_done(&next, r);
        tiff_la_preview_close(session);
      }
      *p = next;
      return TIFF_LA_MORE;
    }
    actual = g->next_actual;
  }
  else if (p->phase == TIFF_LA_THIRD) {
    actual = g->choices[g->index].actual;
    run = &g->runs[g->index];
    block = run->blocks;
  }
  else {
    return TIFF_LA_INVALID;
  }
  TiffRawContext *score_context = &c;
  if (p->phase == TIFF_LA_SCAN || p->phase == TIFF_LA_CHILD || third) {
    score_context = &session->preview.score;
    score_context->remaining = c.remaining;
    score_context->paused = score_context->retry = false;
  }
  score_context->trial_actual = actual;
  score_context->trial_blocks = block + 1;
  const uint64_t logical = score_context->io->candidate->count + block;
  const uint64_t before = score_context->remaining;
  bool eligible = tiff_raw_pair(score_context, logical, actual + block);
  uint64_t value = eligible ? tiff_raw_score(score_context, logical) : UINT64_MAX;
  if (score_context->paused || score_context->retry) {
    return score_context->paused ? TIFF_LA_YIELD : TIFF_LA_RESOURCE;
  }
  const uint64_t charge = before - score_context->remaining;
  if (charge >= TIFF_LA_WORK - next.work) {
    next.work = TIFF_LA_WORK;
    next.limited = 1;
    next.phase = TIFF_LA_READY;
    *p = next;
    return TIFF_LA_MORE;
  }
  next.work += charge;
  if (!tiff_la_event(&next, actual, block, value, eligible)) {
    return TIFF_LA_RESOURCE;
  }
  if (p->phase == TIFF_LA_DIAGNOSTIC) {
    next.diagnostic++;
  }
  else if (p->phase == TIFF_LA_SCAN) {
    tiff_la_shortlist(r, actual, value);
    r->next_actual++;
  }
  else if (p->phase == TIFF_LA_THIRD_SCAN) {
    tiff_la_insert(g->choices, &g->count, actual, value);
    g->next_actual++;
  }
  else {
    if (value != UINT64_MAX) {
      run->blocks++;
      run->cost += value;
    }
    const uint64_t horizon = next.horizon
        - (p->phase == TIFF_LA_CHILD || third ? r->run.blocks : 0)
        - (third ? r->runs[r->child_index].blocks : 0);
    if (value == UINT64_MAX || run->blocks == horizon) {
      run->done = 1;
      if (p->phase == TIFF_LA_ROOT) {
        r->cost = run->cost;
        r->complete = run->blocks == horizon;
        next.phase = run->blocks && !r->complete ? TIFF_LA_PREVIEW : TIFF_LA_REDUCE;
      }
      else {
        const bool full = run->blocks == horizon;
        const uint64_t cost = r->run.cost + run->cost
            + (third ? r->runs[r->child_index].cost : 0);
        if (full && (!r->complete || cost < r->cost)) {
          r->second = third ? r->children[r->child_index].actual : actual;
          r->second_blocks = third ? r->runs[r->child_index].blocks : run->blocks;
          r->third = third ? actual : UINT64_MAX;
          r->third_blocks = third ? run->blocks : 0;
          r->cost = cost;
          r->complete = 1;
          r->tied = 0;
        }
        else if (full && cost == r->cost) {
          r->tied = 1;
        }
        if (third) {
          g->index++;
          if (g->index == g->count) {
            tiff_la_child_done(&next, r);
            tiff_la_preview_close(session);
          }
        }
        else if (!full && run->blocks) {
          next.phase = TIFF_LA_THIRD_PREVIEW;
        }
        else {
          tiff_la_child_done(&next, r);
        }
      }
    }
  }
  if (!tiff_la_valid(&next)) {
    return TIFF_LA_INVALID;
  }
  *p = next;
  return TIFF_LA_MORE;
}

// Charge ALL actual successful raw ticks, not just completed trial work. This
// includes speculative copy/adoption and interrupted attempts. Resource spend
// may differ across interruption schedules; completed records never do unless
// the finite decision cap is actually exhausted (baseline fallback).
static inline TiffLookaheadResult tiff_la_step(TiffLookaheadProgress *p,
    TiffLookaheadSession *session, uint64_t budget) {
  const uint64_t before = session->ticks, work = p->work, phase = p->phase;
  if (budget <= TIFF_LA_CALL && work <= TIFF_LA_WORK && phase != TIFF_LA_READY
      && budget > TIFF_LA_WORK - work) {
    budget = TIFF_LA_WORK - work;
  }
  TiffLookaheadResult result = tiff_la_step_inner(p, session, budget);
  if (result == TIFF_LA_INVALID || result == TIFF_LA_STALE || phase == TIFF_LA_READY) {
    return result;
  }
  const uint64_t used = session->ticks - before;
  if (used >= TIFF_LA_WORK - work) {
    p->work = TIFF_LA_WORK;
    p->limited = 1;
    p->phase = TIFF_LA_READY;
    return TIFF_LA_MORE;
  }
  p->work = work + used;
  return result;
}

// Apply only to a prospective raw-state copy. Keep READY until real adoption
// succeeds, including allocation/callback refusal. No owner or callback here.
static inline TiffLookaheadResult tiff_la_select(const TiffLookaheadProgress *p,
    const TiffLookaheadBinding *fresh, TiffRawState *s) {
  if (!tiff_la_valid(p) || p->phase != TIFF_LA_READY) {
    return TIFF_LA_INVALID;
  }
  uint64_t semantics[4];
  if (memcmp(&p->binding, fresh, sizeof(*fresh)) || !tiff_la_semantics(s, semantics)
      || memcmp(semantics, p->binding.semantics, sizeof(semantics))) {
    return TIFF_LA_STALE;
  }
  if (!p->limited && p->winner != UINT64_MAX && !p->tied) {
    const TiffLookaheadRoot *r = &p->roots[p->winner];
    if (!r->complete || !r->run.blocks || !r->done) {
      return TIFF_LA_INVALID;
    }
    s->best_actual = r->actual;
    s->best_blocks = r->run.blocks;
    s->best_cost = r->run.cost / r->run.blocks;
    s->ambiguous = 0;
  }
  return TIFF_LA_DONE;
}

// Versioned exact-length LE transport + SHA256 corruption check (not a MAC).
// Loading is transactional: invalid/truncated input leaves destination intact.
static inline size_t tiff_la_wire_size(void) {
  return 16 + sizeof(TiffLookaheadProgress) + 32;
}
static inline bool tiff_la_store(const TiffLookaheadProgress *p, void *out, size_t size) {
  if (!out || size != tiff_la_wire_size() || !tiff_la_valid(p)) {
    return false;
  }
  uint8_t *bytes = out;
  uint64_t head[2] = {TIFF_LA_VERSION, sizeof(*p)};
  for (size_t i = 0; i < 2 + sizeof(*p) / 8; i++) {
    uint64_t word;
    if (i < 2) {
      word = head[i];
    }
    else {
      memcpy(&word, (const uint8_t *)p + (i - 2) * 8, 8);
    }
    for (unsigned j = 0; j < 8; j++) {
      bytes[i * 8 + j] = (uint8_t)(word >> (8 * j));
    }
  }
  return tiff_raw_digest(bytes, size - 32, bytes + size - 32);
}
static inline bool tiff_la_load(TiffLookaheadProgress *p, const void *in, size_t size) {
  if (!in || size != tiff_la_wire_size()) {
    return false;
  }
  const uint8_t *bytes = in;
  uint8_t digest[32];
  if (!tiff_raw_digest(bytes, size - 32, digest) || memcmp(digest, bytes + size - 32, 32)) {
    return false;
  }
  uint64_t head[2];
  TiffLookaheadProgress next;
  for (size_t i = 0; i < 2 + sizeof(next) / 8; i++) {
    uint64_t word = 0;
    for (unsigned j = 0; j < 8; j++) {
      word |= (uint64_t)bytes[i * 8 + j] << (8 * j);
    }
    if (i < 2) {
      head[i] = word;
    }
    else {
      memcpy((uint8_t *)&next + (i - 2) * 8, &word, 8);
    }
  }
  if (head[0] != TIFF_LA_VERSION || head[1] != sizeof(next) || !tiff_la_valid(&next)) {
    return false;
  }
  *p = next;
  return true;
}
static inline bool tiff_la_clone(TiffLookaheadProgress *out, const TiffLookaheadProgress *in) {
  if (!tiff_la_valid(in)) {
    return false;
  }
  *out = *in;
  return true;
}

#endif
