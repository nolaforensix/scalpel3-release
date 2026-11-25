//
// SPDX-License-Identifier: GPL-3.0-only
//
// The Scalpel Project is Copyright (C) 2005-2026 by Golden G. Richard III
// and contributors.
//
// Scalpel3 is Copyright (C) 2021-2026 by Golden G. Richard III and the
// contributors listed in AUTHORS.
//
// This file is part of Scalpel3.
//
// Scalpel3 is free software: you can redistribute it and/or modify it under
// the terms of the GNU General Public License as published by the Free
// Software Foundation, version 3 only.
//
// Scalpel3 is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
// FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
// more details.
//
// You should have received a copy of the GNU General Public License along
// with Scalpel3. If not, see <https://www.gnu.org/licenses/>.
//
// For proprietary or commercial use cases that require integration or
// support, contact Golden G. Richard III (golden@cct.lsu.edu) to discuss
// commercial licensing.
//
// Please see LICENSE.md, README.md, and THIRD_PARTY_NOTICES for details.
//

#if !defined(SCALPEL_ACCESS_H)
#define SCALPEL_ACCESS_H

#include "scalpel.h"
#include "validator_search.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define ACCESS_HEADER_SIZE              UINT64_C(154)
#define ACCESS_ENGINE_OFFSET            UINT64_C(4)
#define ACCESS_ENGINE_SIZE              UINT64_C(15)
#define ACCESS_VERSION_OFFSET           UINT64_C(20)
#define ACCESS_ENCODING_KEY_OFFSET      UINT64_C(62)
#define ACCESS_ENCODING_KEY_MASK        UINT32_C(0x4ebc8afb)
#define ACCESS_JET3_PAGE_SIZE            UINT32_C(2048)
#define ACCESS_JET4_PAGE_SIZE            UINT32_C(4096)
#define ACCESS_MAXIMUM_DATABASE_SIZE     UINT64_C(4294967296)
#define ACCESS_MAXIMUM_ROWS_PER_PAGE     UINT32_C(255)
#define ACCESS_ROW_OFFSET_MASK           UINT16_C(0x1fff)
#define ACCESS_PAGE_INVALID              UINT8_C(0)
#define ACCESS_PAGE_DATA                 UINT8_C(1)
#define ACCESS_PAGE_TABLE_DEFINITION     UINT8_C(2)
#define ACCESS_PAGE_INDEX_NODE           UINT8_C(3)
#define ACCESS_PAGE_INDEX_LEAF           UINT8_C(4)
#define ACCESS_PAGE_USAGE_MAP            UINT8_C(5)
#define ACCESS_LONG_VALUE_PAGE_MARKER     UINT32_C(0x4c41564c)
#define ACCESS_MAP_INLINE                UINT8_C(0)
#define ACCESS_MAP_REFERENCE             UINT8_C(1)
#define ACCESS_BLOCK_CONFIDENCE          85
#define ACCESS_REASSEMBLY_POLL_INTERVAL  UINT64_C(64)
#define ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT 16
#define ACCESS_REASSEMBLY_SEAM_TRIAL_LIMIT 16
#define ACCESS_REASSEMBLY_STRUCTURE_LEVELS 5

typedef enum AccessProfile {
  ACCESS_PROFILE_UNKNOWN = 0,
  ACCESS_PROFILE_MDB,
  ACCESS_PROFILE_ACCDB,
  ACCESS_PROFILE_MPD
} AccessProfile;

typedef enum AccessRecoveryResult {
  ACCESS_RECOVERY_NO_MATCH = 0,
  ACCESS_RECOVERY_MATCH,
  ACCESS_RECOVERY_AMBIGUOUS,
  ACCESS_RECOVERY_INTERRUPTED
} AccessRecoveryResult;

typedef struct AccessLayout {
  uint32_t page_size;
  uint32_t version;
  uint32_t encoding_key;
  uint32_t available_pages;
  uint32_t required_pages;
  uint32_t highest_used_page;
  uint64_t inferred_size;
  uint64_t failure_offset;
  uint64_t repair_offset;
  bool ace;
  bool encoded;
  bool unsupported_encoding;
  AccessProfile profile;
  uint8_t *used_pages;
} AccessLayout;

typedef struct AccessRunRank {
  uint32_t structure_score;
  BlockValidationDecision confidence;
  int64_t reservations;
  uint32_t boundary_score;
} AccessRunRank;

// The four solver records distinguish supported-boundary searches from their
// exhaustive fallbacks. Completed records prevent replay of earlier searches.
#define ACCESS_SEARCH_MAGIC UINT32_C(0x41434331)
typedef struct {
  uint64_t next_skip;
  BlockValidationDecision partial_confidence;
  uint64_t partial_skip;
  bool partial_extends_prefix;
  bool partial_supported;
  bool partial_preferred;
  bool have_complete;
  BlockValidationDecision complete_confidence;
  uint32_t complete_boundary_score;
  uint64_t complete_skip;
  bool complete_preferred;
  AccessProfile complete_profile;
} AccessGapProgress;

typedef struct {
  uint64_t next_run;
  uint64_t next_source;
  bool layout_ready;
  bool have_best;
  bool ambiguous;
  bool best_matches_preferred;
  uint32_t best_structure_score;
  BlockValidationDecision best_confidence;
  int64_t best_reservations;
  uint32_t best_boundary_score;
  uint64_t best_run_length;
  uint64_t best_sources[ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT];
  uint32_t best_source_count;
  bool have_hypothesis_rank[ACCESS_REASSEMBLY_STRUCTURE_LEVELS];
  bool hypothesis_matches_preferred[ACCESS_REASSEMBLY_STRUCTURE_LEVELS];
  BlockValidationDecision hypothesis_confidence[ACCESS_REASSEMBLY_STRUCTURE_LEVELS];
  int64_t hypothesis_reservations[ACCESS_REASSEMBLY_STRUCTURE_LEVELS];
  uint32_t hypothesis_boundary_score[ACCESS_REASSEMBLY_STRUCTURE_LEVELS];
  uint64_t hypothesis_run_length[ACCESS_REASSEMBLY_STRUCTURE_LEVELS];
  uint64_t hypothesis_sources[ACCESS_REASSEMBLY_STRUCTURE_LEVELS][ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT];
  uint64_t hypothesis_run_lengths[ACCESS_REASSEMBLY_STRUCTURE_LEVELS][ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT];
  AccessProfile hypothesis_profiles[ACCESS_REASSEMBLY_STRUCTURE_LEVELS][ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT];
  uint32_t hypothesis_count[ACCESS_REASSEMBLY_STRUCTURE_LEVELS];
  bool have_partial;
  bool partial_ambiguous;
  bool partial_matches_preferred;
  uint64_t best_partial_progress;
  uint64_t best_partial_repair_offset;
  uint64_t best_partial_blocks;
  uint64_t best_partial_run_length;
  uint64_t best_partial_source;
  AccessRunRank best_partial_rank;
  AccessProfile best_partial_profile;
} AccessDisplacedProgress;

typedef struct {
  uint64_t prefix_blocks;
  uint64_t total_blocks;
  uint64_t target_length;
  uint64_t preferred;
  uint64_t partial_progress;
  uint64_t partial_repair_offset;
  uint64_t partial_mapping_blocks;
  uint32_t hypotheses_written;
  AccessProfile profile;
  AccessRecoveryResult result;
  bool finished;
  bool mapping_committed;
  bool strong_hypothesis;
  bool file_local_support;
  AccessGapProgress gap;
  AccessDisplacedProgress displaced;
} AccessSolverProgress;

typedef struct {
  AccessSolverProgress progress;
  AccessLayout layout;
  int64_t *partial_mapping;
  int64_t *solution_mapping;
} AccessSolverState;

typedef struct {
  uint32_t magic;
  XXH128_hash_t view;
  XXH128_hash_t prefix_view;
  uint64_t retained_blocks;
  uint64_t retained_target_length;
  unsigned char last_reviewed_mapping[SHA256_DIGEST_LENGTH];
  uint64_t last_reviewed_target_length;
  uint64_t last_reviewed_repair_blocks;
  uint64_t last_reviewed_run_width;
  bool have_last_reviewed_mapping;
  bool iteration_active;
  uint64_t internal_repair_blocks;
  uint64_t internal_run_width;
  bool internal_repair_from_confidence;
  uint64_t current_progress;
  uint64_t current_repair_offset;
  uint64_t preparation_cursor;
  bool fallback_started;
  uint64_t next_apparent;
  int64_t best_apparent;
  uint64_t best_progress;
  BlockValidationDecision best_confidence;
  int64_t best_distance;
  int64_t best_reserved;
  bool best_valid;
  bool tail_started;
  uint64_t tail_initial_length;
  uint64_t tail_accepted_length;
  bool tail_extended;
} AccessSearchProgress;

// Optional search state. Every field is explicitly serialized.

#define ACCESS_PENDING_MAGIC UINT32_C(0x41434332)
#define ACCESS_PENDING_PAIR_LIMIT UINT64_C(100000)
#define ACCESS_PENDING_COPY_LIMIT UINT64_C(8000000)
#define ACCESS_PENDING_PAGE_LIMIT UINT64_C(8000000)
#define ACCESS_PENDING_REFERENCE_LIMIT UINT64_C(16000000)
#define ACCESS_PENDING_STARTED UINT64_C(1)
#define ACCESS_PENDING_FINISHED UINT64_C(2)
#define ACCESS_PENDING_CAPPED UINT64_C(4)
#define ACCESS_PENDING_AMBIGUOUS UINT64_C(8)
#define ACCESS_PENDING_BEST UINT64_C(16)
#define ACCESS_PENDING_INELIGIBLE UINT64_C(32)

typedef struct {
  uint64_t pairs;
  uint64_t copies;
  uint64_t pages;
  uint64_t references;
  uint64_t image_blocks;
  uint64_t prefix_blocks;
  uint64_t total_blocks;
  uint64_t target_length;
  uint64_t next_run;
  uint64_t next_source;
  uint64_t best_source;
  uint64_t best_run;
  uint64_t flags;
} AccessPendingProgress;

// Private helper declarations; definition order is unchanged.
static inline void access_pending_reset(AccessPendingProgress *p);
static inline bool access_pending_state_valid(const AccessPendingProgress *p,
                                              uint64_t blocksize);
static inline bool access_pending_state_io(AccessPendingProgress *p, FILE *fp,
                                           StateSerialization mode);

static inline void access_pending_reset(AccessPendingProgress *p) {
  const uint64_t pairs = p->pairs;
  const uint64_t copies = p->copies;
  const uint64_t pages = p->pages;
  const uint64_t references = p->references;
  memset(p, 0, sizeof(*p));
  p->pairs = pairs;
  p->copies = copies;
  p->pages = pages;
  p->references = references;
}

static inline bool access_pending_state_valid(const AccessPendingProgress *p,
                                              uint64_t blocksize) {
  if (!p || p->pairs > ACCESS_PENDING_PAIR_LIMIT
      || p->copies > ACCESS_PENDING_COPY_LIMIT
      || p->pages > ACCESS_PENDING_PAGE_LIMIT
      || p->references > ACCESS_PENDING_REFERENCE_LIMIT
      || (p->flags & ~UINT64_C(63)) != 0) {
    return false;
  }
  if ((p->flags & ACCESS_PENDING_STARTED) == 0) {
    return p->flags == 0 && p->image_blocks == 0 && p->prefix_blocks == 0
        && p->total_blocks == 0 && p->target_length == 0 && p->next_run == 0
        && p->next_source == 0 && p->best_source == 0 && p->best_run == 0;
  }
  if (blocksize == 0 || p->image_blocks > INT64_MAX
      || blocksize < ACCESS_JET3_PAGE_SIZE
      || blocksize % ACCESS_JET3_PAGE_SIZE != 0
      || p->prefix_blocks < 2 || p->total_blocks <= p->prefix_blocks
      || p->total_blocks > p->image_blocks
      || p->target_length > ACCESS_MAXIMUM_DATABASE_SIZE
      || p->target_length / blocksize != p->total_blocks
      || p->target_length % blocksize != 0
      || p->target_length / ACCESS_JET3_PAGE_SIZE > 4096
      || p->target_length % ACCESS_JET3_PAGE_SIZE != 0
      || (p->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED))
             == (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED)) {
    return false;
  }
  const uint64_t remaining = p->total_blocks - p->prefix_blocks;
  if (p->flags & ACCESS_PENDING_INELIGIBLE) {
    return p->flags == (ACCESS_PENDING_STARTED | ACCESS_PENDING_INELIGIBLE)
        && p->next_run == 1 && p->next_source == 0 && p->best_source == 0
        && p->best_run == 0;
  }
  if ((p->flags & ACCESS_PENDING_FINISHED)
      || ((p->flags & ACCESS_PENDING_CAPPED) && p->next_run == remaining + 1)) {
    if (p->next_run != remaining + 1 || p->next_source != 0) {
      return false;
    }
  }
  else if (p->next_run == 0 || p->next_run > remaining
           || p->next_source > p->image_blocks - p->next_run) {
    return false;
  }
  // This scope cannot have completed more pairs than the lifetime charge.
  uint64_t unaccounted = p->pairs;
  for (uint64_t run = 1; run < p->next_run; run++) {
    const uint64_t count = p->image_blocks - run + 1;
    if (count > unaccounted) {
      return false;
    }
    unaccounted -= count;
  }
  if (p->next_source > unaccounted) {
    return false;
  }
  if (p->flags & ACCESS_PENDING_BEST) {
    return p->pairs != 0 && p->best_run > 0 && p->best_run <= remaining
        && p->best_run <= p->next_run
        && (p->best_run < p->next_run || p->best_source < p->next_source)
        && p->best_source <= p->image_blocks - p->best_run;
  }
  return p->best_source == 0 && p->best_run == 0
      && (p->flags & ACCESS_PENDING_AMBIGUOUS) == 0;
}

static inline bool access_pending_state_io(AccessPendingProgress *p, FILE *fp,
                                           StateSerialization mode) {
  uint64_t fields[13] = {
    p->pairs, p->copies, p->pages, p->references, p->image_blocks,
    p->prefix_blocks, p->total_blocks, p->target_length, p->next_run,
    p->next_source, p->best_source, p->best_run, p->flags
  };
  if (mode == SERIALIZE) {
    return access_pending_state_valid(p, scalpel_state.blocksize)
        && fwrite(fields, sizeof(fields), 1, fp) == 1;
  }
  if (mode != DESERIALIZE || fread(fields, sizeof(fields), 1, fp) != 1) {
    return false;
  }
  const AccessPendingProgress restored = {
    fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6],
    fields[7], fields[8], fields[9], fields[10], fields[11], fields[12]
  };
  if (!access_pending_state_valid(&restored, scalpel_state.blocksize)) {
    return false;
  }
  *p = restored;
  return true;
}

// Access-only sparse directed state. The legacy dense cursor is unchanged.
#define ACCESS_DIRECTED_MAGIC UINT32_C(0x41434333)
#define ACCESS_DIRECTED_MAX_PAGES UINT64_C(4096)
#define ACCESS_DIRECTED_RUN_WORDS 64u
#define ACCESS_DIRECTED_STARTED UINT64_C(1)
#define ACCESS_DIRECTED_FINISHED UINT64_C(2)
#define ACCESS_DIRECTED_CAPPED UINT64_C(4)
#define ACCESS_DIRECTED_AMBIGUOUS UINT64_C(8)
#define ACCESS_DIRECTED_BEST UINT64_C(16)
#define ACCESS_DIRECTED_INELIGIBLE UINT64_C(32)

typedef struct {
  uint64_t image_blocks;
  uint64_t prefix_blocks;
  uint64_t total_blocks;
  uint64_t target_length;
  uint64_t next_run;
  uint64_t next_source;
  uint64_t scope_trials;
  uint64_t best_source;
  uint64_t best_trial_run;
  uint64_t best_run;
  uint64_t flags;
  XXH128_hash_t view;
  uint64_t eligible[ACCESS_DIRECTED_RUN_WORDS];
} AccessDirectedProgress;

static inline void access_directed_reset(AccessDirectedProgress *p);
static inline bool access_directed_has_run(const AccessDirectedProgress *p,
                                           uint64_t run);
static inline bool access_directed_set_run(AccessDirectedProgress *p,
                                           uint64_t run);
static inline uint64_t access_directed_next_run(const AccessDirectedProgress *p,
                                               uint64_t after);
static inline bool access_directed_state_valid(const AccessDirectedProgress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize);
static inline bool access_directed_state_io(AccessDirectedProgress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize);

// Scope resets never modify the separately retained lifetime counters.
static inline void access_directed_reset(AccessDirectedProgress *p) {
  memset(p, 0, sizeof(*p));
}

static inline bool access_directed_has_run(const AccessDirectedProgress *p,
                                           uint64_t run) {
  if (!p || run == 0 || run > ACCESS_DIRECTED_MAX_PAGES) {
    return false;
  }
  const uint64_t bit = run - 1;
  return (p->eligible[bit / 64] & (UINT64_C(1) << (bit % 64))) != 0;
}

static inline bool access_directed_set_run(AccessDirectedProgress *p,
                                           uint64_t run) {
  if (!p || p->total_blocks > ACCESS_DIRECTED_MAX_PAGES
      || p->prefix_blocks >= p->total_blocks || run == 0
      || run > p->total_blocks - p->prefix_blocks) {
    return false;
  }
  const uint64_t bit = run - 1;
  p->eligible[bit / 64] |= UINT64_C(1) << (bit % 64);
  return true;
}

// Return the first eligible width after this one, or remaining + 1 at EOF.
static inline uint64_t access_directed_next_run(const AccessDirectedProgress *p,
                                               uint64_t after) {
  if (!p || p->prefix_blocks >= p->total_blocks
      || p->total_blocks > ACCESS_DIRECTED_MAX_PAGES) {
    return 0;
  }
  const uint64_t remaining = p->total_blocks - p->prefix_blocks;
  if (after >= remaining) {
    return remaining + 1;
  }
  for (uint64_t run = after + 1; run <= remaining; run++) {
    if (access_directed_has_run(p, run)) {
      return run;
    }
  }
  return remaining + 1;
}

// Validate framing and the exact sparse cursor before accepting restored state.
// A source trial includes unavailable ranges; separate full/clip evaluations
// can consume more lifetime pairs than the number of source trials.
static inline bool access_directed_state_valid(const AccessDirectedProgress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize) {
  if (!p || !lifetime || !access_pending_state_valid(lifetime, blocksize)
      || (p->flags & ~UINT64_C(63)) != 0
      || p->scope_trials > lifetime->pairs) {
    return false;
  }
  bool any = false;
  for (size_t i = 0; i < ACCESS_DIRECTED_RUN_WORDS; i++) {
    any |= p->eligible[i] != 0;
  }
  if ((p->flags & ACCESS_DIRECTED_STARTED) == 0) {
    return p->flags == 0 && !any && p->image_blocks == 0
        && p->prefix_blocks == 0 && p->total_blocks == 0
        && p->target_length == 0 && p->next_run == 0 && p->next_source == 0
        && p->scope_trials == 0 && p->best_source == 0
        && p->best_trial_run == 0 && p->best_run == 0
        && p->view.low64 == 0 && p->view.high64 == 0;
  }
  if (lifetime->flags != 0 || blocksize != ACCESS_JET4_PAGE_SIZE
      || p->image_blocks > INT64_MAX || p->prefix_blocks < 2
      || p->prefix_blocks >= p->total_blocks
      || p->total_blocks > ACCESS_DIRECTED_MAX_PAGES
      || p->total_blocks > p->image_blocks
      || p->target_length > ACCESS_MAXIMUM_DATABASE_SIZE
      || p->target_length / blocksize != p->total_blocks
      || p->target_length % blocksize != 0
      || (p->flags & (ACCESS_DIRECTED_FINISHED | ACCESS_DIRECTED_CAPPED))
           == (ACCESS_DIRECTED_FINISHED | ACCESS_DIRECTED_CAPPED)) {
    return false;
  }
  const uint64_t remaining = p->total_blocks - p->prefix_blocks;
  for (uint64_t run = remaining + 1; run <= ACCESS_DIRECTED_MAX_PAGES; run++) {
    if (access_directed_has_run(p, run)) {
      return false;
    }
  }
  // Discovery is committed atomically; a capped discovery has no partial list.
  if (!any) {
    return (p->flags == (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_INELIGIBLE)
            || p->flags == (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_CAPPED))
        && p->next_run == 0 && p->next_source == 0 && p->scope_trials == 0
        && p->best_source == 0 && p->best_trial_run == 0 && p->best_run == 0;
  }
  if (p->flags & ACCESS_DIRECTED_INELIGIBLE) {
    return false;
  }
  if (p->next_run == remaining + 1) {
    if (p->next_source != 0
        || (p->flags & (ACCESS_DIRECTED_FINISHED | ACCESS_DIRECTED_CAPPED)) == 0) {
      return false;
    }
  }
  else if (!access_directed_has_run(p, p->next_run)
           || p->next_source > p->image_blocks - p->next_run
           || (p->flags & ACCESS_DIRECTED_FINISHED)) {
    return false;
  }
  uint64_t accounted = 0;
  for (uint64_t run = 1; run < p->next_run; run++) {
    if (!access_directed_has_run(p, run)) {
      continue;
    }
    const uint64_t count = p->image_blocks - run + 1;
    if (count > p->scope_trials - accounted) {
      return false;
    }
    accounted += count;
  }
  if (p->next_source != p->scope_trials - accounted) {
    return false;
  }
  if (p->flags & ACCESS_DIRECTED_BEST) {
    return p->scope_trials != 0 && p->best_run != 0
        && p->best_run <= p->best_trial_run
        && access_directed_has_run(p, p->best_trial_run)
        && p->best_source <= p->image_blocks - p->best_trial_run
        && (p->best_trial_run < p->next_run
            || (p->best_trial_run == p->next_run
                && p->best_source < p->next_source));
  }
  return p->best_source == 0 && p->best_trial_run == 0 && p->best_run == 0
      && (p->flags & ACCESS_DIRECTED_AMBIGUOUS) == 0;
}

// ACC3 appends this fixed, pointer-free state after the unchanged ACC2 payload.
// Older versions are read by the enclosing serializer, without these bytes.
static inline bool access_directed_state_io(AccessDirectedProgress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  if (mode == SERIALIZE) {
    const uint64_t fields[13] = {p->image_blocks, p->prefix_blocks, p->total_blocks,
      p->target_length, p->next_run, p->next_source, p->scope_trials,
      p->best_source, p->best_trial_run, p->best_run, p->flags,
      p->view.low64, p->view.high64};
    return access_directed_state_valid(p, lifetime, blocksize)
        && fwrite(fields, sizeof(fields), 1, fp) == 1
        && fwrite(p->eligible, sizeof(p->eligible), 1, fp) == 1;
  }
  uint64_t fields[13];
  AccessDirectedProgress restored = {0};
  if (fread(fields, sizeof(fields), 1, fp) != 1
      || fread(restored.eligible, sizeof(restored.eligible), 1, fp) != 1) {
    return false;
  }
  restored.image_blocks = fields[0];
  restored.prefix_blocks = fields[1];
  restored.total_blocks = fields[2];
  restored.target_length = fields[3];
  restored.next_run = fields[4];
  restored.next_source = fields[5];
  restored.scope_trials = fields[6];
  restored.best_source = fields[7];
  restored.best_trial_run = fields[8];
  restored.best_run = fields[9];
  restored.flags = fields[10];
  restored.view.low64 = fields[11];
  restored.view.high64 = fields[12];
  if (!access_directed_state_valid(&restored, lifetime, blocksize)) {
    return false;
  }
  *p = restored;
  return true;
}

// ACC4 adds only this pointer-free progress record after the ACC3 payload.
// The directed parent owns the immutable view, geometry and eligible bitmap.
#define ACCESS_LOOKAHEAD_MAGIC UINT32_C(0x41434334)
#define ACCESS_LOOKAHEAD_STARTED UINT64_C(1)
#define ACCESS_LOOKAHEAD_FINISHED UINT64_C(2)
#define ACCESS_LOOKAHEAD_CAPPED UINT64_C(4)
#define ACCESS_LOOKAHEAD_AMBIGUOUS UINT64_C(8)
#define ACCESS_LOOKAHEAD_BEST UINT64_C(16)
#define ACCESS_LOOKAHEAD_ACTIVE UINT64_C(32)

typedef struct {
  uint64_t next_run;
  uint64_t next_source;
  uint64_t split_run;
  uint64_t second_source;
  uint64_t scope_trials;
  uint64_t best_source;
  uint64_t best_split_run;
  uint64_t best_second_source;
  uint64_t best_trial_run;
  uint64_t best_run;
  uint64_t flags;
} AccessLookaheadProgress;

static inline void access_lookahead_reset(AccessLookaheadProgress *p);
static inline bool access_lookahead_state_valid(const AccessLookaheadProgress *p,
    const AccessDirectedProgress *directed, const AccessPendingProgress *lifetime,
    uint64_t blocksize);
static inline bool access_lookahead_state_io(AccessLookaheadProgress *p,
    const AccessDirectedProgress *directed, const AccessPendingProgress *lifetime,
    FILE *fp, StateSerialization mode, uint64_t blocksize);

// Always reset this record together with its directed parent; keep lifetime work.
static inline void access_lookahead_reset(AccessLookaheadProgress *p) {
  memset(p, 0, sizeof(*p));
}

// Framing checks cannot recreate proof evidence. ACTIVE is published only after
// the complete first-span transaction, and BEST only after a full/clip query.
static inline bool access_lookahead_state_valid(const AccessLookaheadProgress *p,
    const AccessDirectedProgress *directed, const AccessPendingProgress *lifetime,
    uint64_t blocksize) {
  if (!p || !access_directed_state_valid(directed, lifetime, blocksize)
      || (p->flags & ~UINT64_C(63)) != 0) {
    return false;
  }
  if (!(p->flags & ACCESS_LOOKAHEAD_STARTED)) {
    return p->flags == 0 && p->next_run == 0 && p->next_source == 0
        && p->split_run == 0 && p->second_source == 0 && p->scope_trials == 0
        && p->best_source == 0 && p->best_split_run == 0
        && p->best_second_source == 0 && p->best_trial_run == 0 && p->best_run == 0;
  }
  if (directed->flags != (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_FINISHED)
      || p->scope_trials > lifetime->pairs - directed->scope_trials
      || (p->flags & (ACCESS_LOOKAHEAD_FINISHED | ACCESS_LOOKAHEAD_CAPPED))
           == (ACCESS_LOOKAHEAD_FINISHED | ACCESS_LOOKAHEAD_CAPPED)) {
    return false;
  }
  const uint64_t remaining = directed->total_blocks - directed->prefix_blocks;
  const uint64_t image = directed->image_blocks;
  const bool active = (p->flags & ACCESS_LOOKAHEAD_ACTIVE) != 0;
  if (p->next_run == remaining + 1) {
    if (p->next_source != 0 || active
        || !(p->flags & (ACCESS_LOOKAHEAD_FINISHED | ACCESS_LOOKAHEAD_CAPPED))) {
      return false;
    }
  }
  else if (!access_directed_has_run(directed, p->next_run)
      || p->next_source > image - p->next_run
      || (p->flags & ACCESS_LOOKAHEAD_FINISHED)) {
    return false;
  }
  if (active) {
    if (p->split_run == 0 || p->split_run >= p->next_run
        || p->second_source > image - (p->next_run - p->split_run)) {
      return false;
    }
  }
  else if (p->split_run != 0 || p->second_source != 0) {
    return false;
  }

  // Each earlier outer source costs one attempt, plus zero or one complete
  // inner sweep. The seed's derived split is not retained for past sources,
  // so exact historical inner counts require the external transaction ledger.
  uint64_t minimum = 0;
  uint64_t maximum = 0;
  for (uint64_t run = 1; run <= remaining; run++) {
    if (run > p->next_run || !access_directed_has_run(directed, run)) {
      continue;
    }
    const uint64_t count = run < p->next_run ? image - run + 1 : p->next_source;
    if (count > p->scope_trials - minimum) {
      return false;
    }
    minimum += count;
    // Saturate at the lifetime pair limit, avoiding products on image geometry.
    const uint64_t per_outer = run == 1 ? 1 : image + 1;
    const uint64_t room = ACCESS_PENDING_PAIR_LIMIT - maximum;
    if (count > room / per_outer) {
      maximum = ACCESS_PENDING_PAIR_LIMIT;
    }
    else {
      maximum += count * per_outer;
    }
  }
  const uint64_t current = active ? 1 + p->second_source : 0;
  if (current > p->scope_trials - minimum) {
    return false;
  }
  if (current > ACCESS_PENDING_PAIR_LIMIT - maximum) {
    maximum = ACCESS_PENDING_PAIR_LIMIT;
  }
  else {
    maximum += current;
  }
  if (p->scope_trials > maximum) {
    return false;
  }
  if (p->flags & ACCESS_LOOKAHEAD_BEST) {
    if (p->scope_trials < 2 || p->best_split_run == 0
        || p->best_split_run >= p->best_run || p->best_run > p->best_trial_run
        || !access_directed_has_run(directed, p->best_trial_run)
        || p->best_source > image - p->best_trial_run
        || p->best_second_source > image - (p->best_trial_run - p->best_split_run)) {
      return false;
    }
    return p->best_trial_run < p->next_run
        || (p->best_trial_run == p->next_run && p->best_source < p->next_source)
        || (p->best_trial_run == p->next_run && p->best_source == p->next_source
            && active && p->best_split_run == p->split_run
            && p->best_second_source < p->second_source);
  }
  return p->best_source == 0 && p->best_split_run == 0
      && p->best_second_source == 0 && p->best_trial_run == 0 && p->best_run == 0
      && !(p->flags & ACCESS_LOOKAHEAD_AMBIGUOUS);
}

// Fixed 11-u64 suffix; deserialize into a temporary and publish only if valid.
static inline bool access_lookahead_state_io(AccessLookaheadProgress *p,
    const AccessDirectedProgress *directed, const AccessPendingProgress *lifetime,
    FILE *fp, StateSerialization mode, uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  if (mode == SERIALIZE) {
    const uint64_t fields[11] = {p->next_run, p->next_source, p->split_run,
      p->second_source, p->scope_trials, p->best_source, p->best_split_run,
      p->best_second_source, p->best_trial_run, p->best_run, p->flags};
    return access_lookahead_state_valid(p, directed, lifetime, blocksize)
        && fwrite(fields, sizeof(fields), 1, fp) == 1;
  }
  uint64_t fields[11];
  if (fread(fields, sizeof(fields), 1, fp) != 1) {
    return false;
  }
  const AccessLookaheadProgress restored = {
    fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
    fields[6], fields[7], fields[8], fields[9], fields[10]
  };
  if (!access_lookahead_state_valid(&restored, directed, lifetime, blocksize)) {
    return false;
  }
  *p = restored;
  return true;
}

// ACC5 appends pointer-free reverse progress after the unchanged ACC4 payload.
// The directed parent owns the original validator_search_view and geometry.
#define ACCESS_REVERSE_MAGIC UINT32_C(0x41434335)
#define ACCESS_REVERSE_STARTED UINT64_C(1)
#define ACCESS_REVERSE_FINISHED UINT64_C(2)
#define ACCESS_REVERSE_CAPPED UINT64_C(4)
#define ACCESS_REVERSE_AMBIGUOUS UINT64_C(8)
#define ACCESS_REVERSE_BEST UINT64_C(16)
#define ACCESS_REVERSE_LEAF_READY UINT64_C(32)
#define ACCESS_REVERSE_ACTIVE UINT64_C(64)

typedef struct {
  uint64_t next_leaf;
  uint64_t anchor_source;
  uint64_t anchor_target;
  uint64_t extent;
  uint64_t minimum_cut;
  uint64_t next_cut;
  uint64_t bridge_source;
  uint64_t scope_trials;
  uint64_t unknown_sources;
  uint64_t best_source;
  uint64_t best_split_run;
  uint64_t best_second_source;
  uint64_t best_trial_run;
  uint64_t best_run;
  uint64_t best_leaf;
  uint64_t best_anchor_source;
  uint64_t flags;
} AccessReverseProgress;

static inline void access_reverse_reset(AccessReverseProgress *p);
static inline bool access_reverse_state_valid(const AccessReverseProgress *p,
    const AccessDirectedProgress *directed, const AccessLookaheadProgress *lookahead,
    const AccessPendingProgress *lifetime, uint64_t blocksize);
static inline bool access_reverse_state_io(AccessReverseProgress *p,
    const AccessDirectedProgress *directed, const AccessLookaheadProgress *lookahead,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize);

// Couple to every directed/lookahead scope reset; lifetime charges are retained.
static inline void access_reverse_reset(AccessReverseProgress *p) {
  memset(p, 0, sizeof(*p));
}

// These are framing/cursor checks, not replacement evidence. LEAF_READY and
// ACTIVE publish only at atomic setup/endpoint boundaries. BEST publishes only
// after a complete original-prefix full/clip query. Physical availability and
// overlap require the live filemirror; apparent scalar ranges cannot prove them.
static inline bool access_reverse_state_valid(const AccessReverseProgress *p,
    const AccessDirectedProgress *directed, const AccessLookaheadProgress *lookahead,
    const AccessPendingProgress *lifetime, uint64_t blocksize) {
  if (!p || !access_lookahead_state_valid(lookahead, directed, lifetime, blocksize)
      || (p->flags & ~UINT64_C(127)) != 0) {
    return false;
  }
  if (!(p->flags & ACCESS_REVERSE_STARTED)) {
    return p->flags == 0 && p->next_leaf == 0 && p->anchor_source == 0
        && p->anchor_target == 0 && p->extent == 0 && p->minimum_cut == 0
        && p->next_cut == 0 && p->bridge_source == 0 && p->scope_trials == 0
        && p->unknown_sources == 0 && p->best_source == 0 && p->best_split_run == 0
        && p->best_second_source == 0 && p->best_trial_run == 0 && p->best_run == 0
        && p->best_leaf == 0 && p->best_anchor_source == 0;
  }
  if (directed->flags != (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_FINISHED)
      || lookahead->flags != (ACCESS_LOOKAHEAD_STARTED | ACCESS_LOOKAHEAD_FINISHED)
      || directed->scope_trials > lifetime->pairs
      || lookahead->scope_trials > lifetime->pairs - directed->scope_trials
      || p->scope_trials > lifetime->pairs - directed->scope_trials - lookahead->scope_trials
      || p->unknown_sources > p->scope_trials
      || (p->flags & (ACCESS_REVERSE_FINISHED | ACCESS_REVERSE_CAPPED))
           == (ACCESS_REVERSE_FINISHED | ACCESS_REVERSE_CAPPED)) {
    return false;
  }
  const uint64_t prefix = directed->prefix_blocks;
  const uint64_t total = directed->total_blocks;
  const uint64_t image = directed->image_blocks;
  const bool ready = (p->flags & ACCESS_REVERSE_LEAF_READY) != 0;
  const bool active = (p->flags & ACCESS_REVERSE_ACTIVE) != 0;
  if (p->next_leaf < 2 || p->next_leaf > prefix
      || ((p->flags & ACCESS_REVERSE_FINISHED) != 0) != (p->next_leaf == prefix)) {
    return false;
  }
  if (p->next_leaf == prefix && (ready || active)) {
    return false;
  }
  if (ready) {
    if (p->anchor_source >= image || p->anchor_target < prefix
        || p->anchor_target >= p->extent || p->extent > total
        || !access_directed_has_run(directed, p->extent - prefix)) {
      return false;
    }
  }
  else if (p->anchor_source != 0 || p->anchor_target != 0 || p->extent != 0 || active) {
    return false;
  }
  if (active) {
    if (p->minimum_cut <= prefix || p->minimum_cut > p->next_cut
        || p->next_cut > p->anchor_target
        || p->bridge_source > image - (p->next_cut - prefix)) {
      return false;
    }
  }
  else if (p->minimum_cut != 0 || p->next_cut != 0 || p->bridge_source != 0) {
    return false;
  }

  // Earlier leaves/endpoints may have differing inner sweep sizes. Their exact
  // history belongs to the transaction ledger; current committed cursors still
  // impose this lower bound without unchecked multiplication or subtraction.
  uint64_t minimum = ready ? p->anchor_source : 0;
  if (minimum > p->scope_trials) {
    return false;
  }
  if (active) {
    if (minimum == p->scope_trials) {
      return false;
    }
    minimum++;
    for (uint64_t cut = p->minimum_cut; cut < p->next_cut; cut++) {
      const uint64_t count = image - (cut - prefix) + 1;
      if (count > p->scope_trials - minimum) {
        return false;
      }
      minimum += count;
    }
    if (p->bridge_source > p->scope_trials - minimum) {
      return false;
    }
  }
  if (p->flags & ACCESS_REVERSE_BEST) {
    if (p->scope_trials < 2 || p->best_split_run == 0
        || p->best_split_run >= p->best_run || p->best_run > p->best_trial_run
        || !access_directed_has_run(directed, p->best_trial_run)
        || p->best_source > image - p->best_split_run
        || p->best_second_source > image - (p->best_trial_run - p->best_split_run)
        || p->best_leaf < 2 || p->best_leaf >= prefix
        || p->best_leaf > p->next_leaf || p->best_anchor_source >= image) {
      return false;
    }
    // BEST is committed only after its full/clip pair and cursor advance.
    // Earlier leaves need the external ledger; the current leaf also retains
    // its immutable extent, and the current endpoint retains its cut range.
    if (p->best_leaf < p->next_leaf) {
      return true;
    }
    if (!ready || p->best_trial_run != p->extent - prefix
        || p->best_anchor_source > p->anchor_source) {
      return false;
    }
    if (p->best_anchor_source < p->anchor_source) {
      return true;
    }
    const uint64_t best_cut = prefix + p->best_split_run;
    return active && best_cut >= p->minimum_cut && best_cut <= p->anchor_target
        && (best_cut < p->next_cut
            || (best_cut == p->next_cut && p->best_source < p->bridge_source));
  }
  return p->best_source == 0 && p->best_split_run == 0 && p->best_second_source == 0
      && p->best_trial_run == 0 && p->best_run == 0
      && p->best_leaf == 0 && p->best_anchor_source == 0
      && !(p->flags & ACCESS_REVERSE_AMBIGUOUS);
}

// Fixed seventeen-u64 suffix; failed reads/validation do not publish partial state.
static inline bool access_reverse_state_io(AccessReverseProgress *p,
    const AccessDirectedProgress *directed, const AccessLookaheadProgress *lookahead,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  if (mode == SERIALIZE) {
    const uint64_t fields[17] = {p->next_leaf, p->anchor_source, p->anchor_target,
      p->extent, p->minimum_cut, p->next_cut, p->bridge_source, p->scope_trials,
      p->unknown_sources, p->best_source, p->best_split_run, p->best_second_source,
      p->best_trial_run, p->best_run, p->best_leaf, p->best_anchor_source, p->flags};
    return access_reverse_state_valid(p, directed, lookahead, lifetime, blocksize)
        && fwrite(fields, sizeof(fields), 1, fp) == 1;
  }
  uint64_t fields[17];
  if (fread(fields, sizeof(fields), 1, fp) != 1) {
    return false;
  }
  const AccessReverseProgress restored = {
    fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6],
    fields[7], fields[8], fields[9], fields[10], fields[11], fields[12], fields[13], fields[14],
    fields[15], fields[16]
  };
  if (!access_reverse_state_valid(&restored, directed, lookahead, lifetime, blocksize)) {
    return false;
  }
  *p = restored;
  return true;
}

// ACC8 adds policy2 Jet3 progress after the unchanged canonical ACC5 payload.
// Unmerged experimental ACC6 and ACC7 are deliberately rejected.
#define ACCESS_JET3_MAGIC UINT32_C(0x41434338)
#define ACCESS_JET3_TAIL_MAGIC UINT32_C(0x41434339)
#define ACCESS_JET3_POLICY UINT64_C(2)
#define ACCESS_JET3_CERT_WORDS 64u
#define ACCESS_JET3_STATE_FIELDS 33u
#define ACCESS_JET3_STARTED UINT64_C(1)
#define ACCESS_JET3_FINISHED UINT64_C(2)
#define ACCESS_JET3_CAPPED UINT64_C(4)
#define ACCESS_JET3_AMBIGUOUS UINT64_C(8)
#define ACCESS_JET3_BEST UINT64_C(16)
#define ACCESS_JET3_LEAF_READY UINT64_C(32)
#define ACCESS_JET3_ACTIVE UINT64_C(64)
#define ACCESS_JET3_INCOMPLETE UINT64_C(128)

enum {
  ACCESS_JET3_TAIL_UNTESTED = 0,
  ACCESS_JET3_TAIL_NO_TAIL,
  ACCESS_JET3_TAIL_UNAVAILABLE,
  ACCESS_JET3_TAIL_INCOMPLETE,
  ACCESS_JET3_TAIL_REJECTED,
  ACCESS_JET3_TAIL_CAPPED,
  ACCESS_JET3_TAIL_PUBLICATION_ATTEMPTED
};

typedef struct {
  uint64_t policy;
  XXH128_hash_t view;
  XXH128_hash_t prefix_view;
  uint64_t image_pages;
  uint64_t prefix_blocks;
  uint64_t total_blocks;
  uint64_t target_length;
  uint64_t next_leaf;
  uint64_t anchor_source;
  uint64_t anchor_target;
  uint64_t extent;
  uint64_t minimum_cut;
  uint64_t next_cut;
  uint64_t bridge_source;
  uint64_t scope_pairs;
  uint64_t scope_copies;
  uint64_t scope_pages;
  uint64_t scope_references;
  uint64_t skipped_raw;
  uint64_t unknown_sources;
  uint64_t best_leaf;
  uint64_t best_anchor_target;
  uint64_t best_anchor_source;
  uint64_t best_cut;
  uint64_t best_bridge;
  uint64_t best_trial_extent;
  uint64_t best_extent;
  uint64_t flags;
  uint64_t filtered_raw;
  uint64_t anchor_filtered_raw;
  uint64_t anchor_pair_base;
  uint64_t cert_bits[ACCESS_JET3_CERT_WORDS];
  // ACC9 suffix; not part of the unchanged ACC8 proof/search record.
  uint64_t tail_outcome;
} AccessJet3Progress;

static inline void access_jet3_reset(AccessJet3Progress *p);
static inline bool access_jet3_state_valid(const AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize);
static inline bool access_jet3_state_io(AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize);
static inline void access_jet3_state_fields(const AccessJet3Progress *p,
    uint64_t fields[ACCESS_JET3_STATE_FIELDS]);
static inline bool access_jet3_tail_state_valid(const AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize);
static inline bool access_jet3_tail_state_io(AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize);

// Lifetime work belongs to pending and is never modified by this scope reset.
static inline void access_jet3_reset(AccessJet3Progress *p) {
  memset(p, 0, sizeof(*p));
}

static inline void access_jet3_state_fields(const AccessJet3Progress *p,
    uint64_t fields[ACCESS_JET3_STATE_FIELDS]) {
  const uint64_t values[ACCESS_JET3_STATE_FIELDS] = {
    p->policy, p->view.low64, p->view.high64,
    p->prefix_view.low64, p->prefix_view.high64,
    p->image_pages, p->prefix_blocks, p->total_blocks, p->target_length,
    p->next_leaf, p->anchor_source, p->anchor_target, p->extent,
    p->minimum_cut, p->next_cut, p->bridge_source,
    p->scope_pairs, p->scope_copies, p->scope_pages, p->scope_references,
    p->skipped_raw, p->unknown_sources,
    p->best_leaf, p->best_anchor_target, p->best_anchor_source, p->best_cut,
    p->best_bridge, p->best_trial_extent, p->best_extent, p->flags,
    p->filtered_raw, p->anchor_filtered_raw, p->anchor_pair_base
  };
  memcpy(fields, values, sizeof(values));
}

// This validates framing, geometry and committed cursor provenance, not proof
// truth. The caller must recheck both scope identities and live availability.
static inline bool access_jet3_state_valid(const AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize) {
  if (!p || !lifetime || !access_pending_state_valid(lifetime, blocksize)
      || (p->flags & ~UINT64_C(255)) != 0
      || p->scope_pairs > lifetime->pairs || p->scope_copies > lifetime->copies
      || p->scope_pages > lifetime->pages
      || p->scope_references > lifetime->references) {
    return false;
  }
  bool any_certificate = false;
  for (size_t i = 0; i < ACCESS_JET3_CERT_WORDS; i++) {
    any_certificate |= p->cert_bits[i] != 0;
  }
  if (!(p->flags & ACCESS_JET3_STARTED)) {
    uint64_t fields[ACCESS_JET3_STATE_FIELDS];
    access_jet3_state_fields(p, fields);
    for (size_t i = 0; i < ACCESS_JET3_STATE_FIELDS; i++) {
      if (fields[i] != 0) {
        return false;
      }
    }
    return !any_certificate;
  }
  if (p->policy != ACCESS_JET3_POLICY || blocksize != ACCESS_JET3_PAGE_SIZE
      || p->image_pages > INT64_MAX / ACCESS_JET3_PAGE_SIZE
      || p->prefix_blocks < 2 || p->prefix_blocks >= p->total_blocks
      || p->prefix_blocks > p->image_pages || p->total_blocks > 4096
      || p->target_length != p->total_blocks * ACCESS_JET3_PAGE_SIZE
      || (lifetime->flags & ACCESS_PENDING_AMBIGUOUS)
      || p->unknown_sources > p->scope_pairs
      || p->filtered_raw > p->scope_pages
      || p->anchor_filtered_raw > p->filtered_raw
      || (p->flags & (ACCESS_JET3_FINISHED | ACCESS_JET3_CAPPED))
           == (ACCESS_JET3_FINISHED | ACCESS_JET3_CAPPED)) {
    return false;
  }
  if ((lifetime->flags & ACCESS_PENDING_STARTED)
      && (lifetime->prefix_blocks != p->prefix_blocks
          || lifetime->total_blocks != p->total_blocks
          || lifetime->target_length != p->target_length
          || !(lifetime->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED
                                 | ACCESS_PENDING_INELIGIBLE)))) {
    return false;
  }
  const uint64_t prefix = p->prefix_blocks;
  const uint64_t image = p->image_pages;
  const bool ready = (p->flags & ACCESS_JET3_LEAF_READY) != 0;
  const bool active = (p->flags & ACCESS_JET3_ACTIVE) != 0;
  if (p->next_leaf < 2 || p->next_leaf > prefix) {
    return false;
  }
  if (p->next_leaf == prefix) {
    if (ready || active
        || !(p->flags & (ACCESS_JET3_FINISHED | ACCESS_JET3_CAPPED))) {
      return false;
    }
  }
  else if (p->flags & ACCESS_JET3_FINISHED) {
    return false;
  }
  if (ready) {
    if (p->anchor_source >= image || p->anchor_target < prefix
        || p->anchor_target >= p->extent || p->extent > p->total_blocks) {
      return false;
    }
  }
  else if (p->anchor_source != 0 || p->anchor_target != 0 || p->extent != 0 || active) {
    return false;
  }
  if (active) {
    if (p->minimum_cut < prefix || p->minimum_cut > p->next_cut
        || p->next_cut > p->anchor_target
        || (p->next_cut == prefix ? p->bridge_source != 0 : p->bridge_source >= image)) {
      return false;
    }
  }
  else if (p->minimum_cut != 0 || p->next_cut != 0 || p->bridge_source != 0
      || p->anchor_filtered_raw != 0 || p->anchor_pair_base != 0) {
    return false;
  }

  // Policy2 keeps endpoint charges but separately records decisive pre-pair
  // bridge rejections. Only this anchor's debits can justify its paid NEXT.
  if (ready && p->anchor_source > p->scope_pairs) {
    return false;
  }
  uint64_t completed_raw = 0;
  if (active) {
    if (p->anchor_pair_base <= p->anchor_source
        || p->anchor_pair_base > p->scope_pairs) {
      return false;
    }
    for (uint64_t cut = p->minimum_cut; cut < p->next_cut; cut++) {
      const uint64_t count = cut == prefix ? 1 : image;
      if (count > UINT64_MAX - completed_raw) {
        return false;
      }
      completed_raw += count;
    }
    if (p->bridge_source > UINT64_MAX - completed_raw) {
      return false;
    }
    completed_raw += p->bridge_source;
    const uint64_t paid_zero_bridge = p->minimum_cut == prefix && p->next_cut > prefix;
    if (p->anchor_filtered_raw > completed_raw - paid_zero_bridge
        || completed_raw - p->anchor_filtered_raw
             > p->scope_pairs - p->anchor_pair_base) {
      return false;
    }
  }
  if (!(p->flags & ACCESS_JET3_BEST)) {
    return !any_certificate && p->best_leaf == 0 && p->best_anchor_target == 0
        && p->best_anchor_source == 0 && p->best_cut == 0 && p->best_bridge == 0
        && p->best_trial_extent == 0 && p->best_extent == 0
        && !(p->flags & ACCESS_JET3_AMBIGUOUS);
  }
  if (p->scope_pairs < 2 || !any_certificate
      || p->best_leaf < 2 || p->best_leaf >= prefix || p->best_leaf > p->next_leaf
      || p->best_anchor_target < prefix || p->best_cut < prefix
      || p->best_cut > p->best_anchor_target || p->best_anchor_source >= image
      || p->best_extent <= p->best_anchor_target
      || p->best_extent > p->best_trial_extent || p->best_trial_extent > p->total_blocks
      || (p->cert_bits[0] & UINT64_C(3)) != 0
      || !(p->cert_bits[p->best_leaf / 64] & (UINT64_C(1) << (p->best_leaf % 64)))) {
    return false;
  }
  for (uint64_t leaf = p->best_extent; leaf < 4096; leaf++) {
    if (p->cert_bits[leaf / 64] & (UINT64_C(1) << (leaf % 64))) {
      return false;
    }
  }
  const uint64_t first_width = p->best_cut - prefix;
  const uint64_t anchor_back = p->best_anchor_target - p->best_cut;
  const uint64_t second_width = p->best_trial_extent - p->best_cut;
  if (p->best_anchor_source < anchor_back || second_width > image
      || first_width > image
      || (first_width ? p->best_bridge > image - first_width : p->best_bridge != 0)) {
    return false;
  }
  const uint64_t second = p->best_anchor_source - anchor_back;
  if (second > image - second_width
      || (first_width && p->best_bridge < second + second_width
          && second < p->best_bridge + first_width)) {
    return false;
  }
  // Current-leaf provenance must precede the saved NEXT transaction cursor.
  if (p->best_leaf < p->next_leaf) {
    return true;
  }
  if (!ready || p->best_anchor_target != p->anchor_target
      || p->best_trial_extent != p->extent || p->best_anchor_source > p->anchor_source) {
    return false;
  }
  if (p->best_anchor_source < p->anchor_source) {
    return true;
  }
  return active && p->best_cut >= p->minimum_cut
      && p->scope_pairs > p->anchor_pair_base
      && completed_raw > p->anchor_filtered_raw
      && (p->best_cut < p->next_cut
          || (p->best_cut == p->next_cut && p->best_bridge < p->bridge_source));
}

// Fixed33-u64 plus64-word bitmap suffix, with no native struct padding on wire.
// Decode publishes only after the entire record and validity checks succeed.
static inline bool access_jet3_state_io(AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  uint64_t fields[ACCESS_JET3_STATE_FIELDS];
  if (mode == SERIALIZE) {
    access_jet3_state_fields(p, fields);
    return access_jet3_state_valid(p, lifetime, blocksize)
        && fwrite(fields, sizeof(fields), 1, fp) == 1
        && fwrite(p->cert_bits, sizeof(p->cert_bits), 1, fp) == 1;
  }
  AccessJet3Progress restored = {0};
  if (fread(fields, sizeof(fields), 1, fp) != 1
      || fread(restored.cert_bits, sizeof(restored.cert_bits), 1, fp) != 1) {
    return false;
  }
  restored.policy = fields[0];
  restored.view = (XXH128_hash_t){fields[1], fields[2]};
  restored.prefix_view = (XXH128_hash_t){fields[3], fields[4]};
  restored.image_pages = fields[5];
  restored.prefix_blocks = fields[6];
  restored.total_blocks = fields[7];
  restored.target_length = fields[8];
  restored.next_leaf = fields[9];
  restored.anchor_source = fields[10];
  restored.anchor_target = fields[11];
  restored.extent = fields[12];
  restored.minimum_cut = fields[13];
  restored.next_cut = fields[14];
  restored.bridge_source = fields[15];
  restored.scope_pairs = fields[16];
  restored.scope_copies = fields[17];
  restored.scope_pages = fields[18];
  restored.scope_references = fields[19];
  restored.skipped_raw = fields[20];
  restored.unknown_sources = fields[21];
  restored.best_leaf = fields[22];
  restored.best_anchor_target = fields[23];
  restored.best_anchor_source = fields[24];
  restored.best_cut = fields[25];
  restored.best_bridge = fields[26];
  restored.best_trial_extent = fields[27];
  restored.best_extent = fields[28];
  restored.flags = fields[29];
  restored.filtered_raw = fields[30];
  restored.anchor_filtered_raw = fields[31];
  restored.anchor_pair_base = fields[32];
  if (!access_jet3_state_valid(&restored, lifetime, blocksize)) {
    return false;
  }
  *p = restored;
  return true;
}

// Terminal continuation outcomes do not change the completed proof or its
// cursors. Scope reset clears this suffix; lifetime work is never refunded.
static inline bool access_jet3_tail_state_valid(const AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize) {
  if (!access_jet3_state_valid(p, lifetime, blocksize)
      || p->tail_outcome > ACCESS_JET3_TAIL_PUBLICATION_ATTEMPTED) {
    return false;
  }
  if (p->tail_outcome == ACCESS_JET3_TAIL_UNTESTED) {
    return true;
  }
  if (p->flags != (ACCESS_JET3_STARTED | ACCESS_JET3_FINISHED | ACCESS_JET3_BEST)) {
    return false;
  }
  return p->tail_outcome == ACCESS_JET3_TAIL_NO_TAIL
      ? p->best_extent == p->total_blocks : p->best_extent < p->total_blocks;
}

// Append one explicit u64 only for ACC9. ACC8 reads leave it UNTESTED; they
// retain all previous work and do not pretend that a continuation already ran.
static inline bool access_jet3_tail_state_io(AccessJet3Progress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  if (mode == SERIALIZE) {
    return access_jet3_tail_state_valid(p, lifetime, blocksize)
        && fwrite(&p->tail_outcome, sizeof(p->tail_outcome), 1, fp) == 1;
  }
  AccessJet3Progress restored = *p;
  if (fread(&restored.tail_outcome, sizeof(restored.tail_outcome), 1, fp) != 1
      || !access_jet3_tail_state_valid(&restored, lifetime, blocksize)) {
    return false;
  }
  p->tail_outcome = restored.tail_outcome;
  return true;
}


// SPDX-License-Identifier: GPL-3.0-only
// Pointer-free paired-Jet3 progress for checkpoint serialization.
#define ACCESS_JET3_PAIRED_MAGIC UINT32_C(0x41434341) // ACC10, encoded as ACCA.
#define ACCESS_JET3_PAIRED_POLICY UINT64_C(2)
#define ACCESS_JET3_PAIRED_FIELDS 37u
#define ACCESS_JET3_PAIRED_CERT_WORDS 64u
#define ACCESS_JET3_PAIRED_STARTED UINT64_C(1)
#define ACCESS_JET3_PAIRED_FINISHED UINT64_C(2)
#define ACCESS_JET3_PAIRED_CAPPED UINT64_C(4)
#define ACCESS_JET3_PAIRED_AMBIGUOUS UINT64_C(8)
#define ACCESS_JET3_PAIRED_BEST UINT64_C(16)
#define ACCESS_JET3_PAIRED_LEAF_READY UINT64_C(32)
#define ACCESS_JET3_PAIRED_ACTIVE UINT64_C(64)
#define ACCESS_JET3_PAIRED_INCOMPLETE UINT64_C(128)

enum {
  ACCESS_JET3_PAIRED_PUBLICATION_UNTESTED = 0,
  ACCESS_JET3_PAIRED_PUBLICATION_UNAVAILABLE,
  ACCESS_JET3_PAIRED_PUBLICATION_ATTEMPTED
};

typedef struct {
  uint64_t policy;
  XXH128_hash_t view;
  XXH128_hash_t prefix_view;
  uint64_t block_bytes;
  uint64_t page_bytes;
  uint64_t image_blocks;
  uint64_t prefix_blocks;
  uint64_t target_pages;
  uint64_t target_bytes;
  uint64_t next_leaf_page;
  uint64_t anchor_source_block;
  uint64_t anchor_target_page;
  uint64_t extent_pages;
  uint64_t minimum_cut_page;
  uint64_t next_cut_page;
  uint64_t bridge_source_block;
  uint64_t scope_pairs;
  uint64_t scope_copies;
  uint64_t scope_pages;
  uint64_t scope_references;
  uint64_t skipped_raw;
  uint64_t unknown_sources;
  uint64_t best_leaf_page;
  uint64_t best_anchor_target_page;
  uint64_t best_anchor_source_block;
  uint64_t best_cut_page;
  uint64_t best_bridge_block;
  uint64_t best_trial_pages;
  uint64_t best_pages;
  uint64_t flags;
  uint64_t filtered_raw;
  uint64_t anchor_filtered_raw;
  uint64_t anchor_pair_base;
  uint64_t publication_outcome;
  uint64_t tail_outcome;
  uint64_t cert_bits[ACCESS_JET3_PAIRED_CERT_WORDS];
} AccessJet3PairedProgress;

static inline void access_jet3_paired_reset(AccessJet3PairedProgress *p);
static inline void access_jet3_paired_fields(const AccessJet3PairedProgress *p,
    uint64_t fields[ACCESS_JET3_PAIRED_FIELDS]);
static inline bool access_jet3_paired_cold(const AccessJet3PairedProgress *p);
static inline bool access_jet3_paired_state_valid(const AccessJet3PairedProgress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize);
static inline bool access_jet3_paired_state_io(AccessJet3PairedProgress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize);

// The separately owned pending lifetime counters are deliberately inaccessible.
static inline void access_jet3_paired_reset(AccessJet3PairedProgress *p) {
  memset(p, 0, sizeof(*p));
}

static inline void access_jet3_paired_fields(const AccessJet3PairedProgress *p,
    uint64_t fields[ACCESS_JET3_PAIRED_FIELDS]) {
  const uint64_t values[ACCESS_JET3_PAIRED_FIELDS] = {
    p->policy, p->view.low64, p->view.high64,
    p->prefix_view.low64, p->prefix_view.high64,
    p->block_bytes, p->page_bytes, p->image_blocks, p->prefix_blocks,
    p->target_pages, p->target_bytes, p->next_leaf_page,
    p->anchor_source_block, p->anchor_target_page, p->extent_pages,
    p->minimum_cut_page, p->next_cut_page, p->bridge_source_block,
    p->scope_pairs, p->scope_copies, p->scope_pages, p->scope_references,
    p->skipped_raw, p->unknown_sources, p->best_leaf_page,
    p->best_anchor_target_page, p->best_anchor_source_block, p->best_cut_page,
    p->best_bridge_block, p->best_trial_pages, p->best_pages, p->flags,
    p->filtered_raw, p->anchor_filtered_raw, p->anchor_pair_base,
    p->publication_outcome, p->tail_outcome
  };
  memcpy(fields, values, sizeof(values));
}

static inline bool access_jet3_paired_cold(const AccessJet3PairedProgress *p) {
  if (!p) {
    return false;
  }
  uint64_t fields[ACCESS_JET3_PAIRED_FIELDS];
  access_jet3_paired_fields(p, fields);
  for (size_t i = 0; i < ACCESS_JET3_PAIRED_FIELDS; i++) {
    if (fields[i] != 0) {
      return false;
    }
  }
  for (size_t i = 0; i < ACCESS_JET3_PAIRED_CERT_WORDS; i++) {
    if (p->cert_bits[i] != 0) {
      return false;
    }
  }
  return true;
}

// Structural checkpoint validity only. Prefix collisions, live bytes, complete
// certificate obligations and availability still require runtime revalidation.
static inline bool access_jet3_paired_state_valid(const AccessJet3PairedProgress *p,
    const AccessPendingProgress *lifetime, uint64_t blocksize) {
  if (!p || !lifetime || !access_pending_state_valid(lifetime, blocksize)
      || (p->flags & ~UINT64_C(255)) != 0
      || p->scope_pairs > lifetime->pairs || p->scope_copies > lifetime->copies
      || p->scope_pages > lifetime->pages
      || p->scope_references > lifetime->references) {
    return false;
  }
  if (!(p->flags & ACCESS_JET3_PAIRED_STARTED)) {
    return access_jet3_paired_cold(p);
  }
  if (p->policy != ACCESS_JET3_PAIRED_POLICY || blocksize != 4096
      || p->block_bytes != 4096 || p->page_bytes != 2048
      || p->image_blocks > INT64_MAX / 4096
      || p->prefix_blocks < 2 || p->prefix_blocks >= 2048
      || p->prefix_blocks > p->image_blocks
      || p->target_pages <= 2 * p->prefix_blocks || p->target_pages > 4096
      || (p->target_pages + 1) / 2 > p->image_blocks
      || p->target_bytes != p->target_pages * 2048
      || (lifetime->flags & ACCESS_PENDING_AMBIGUOUS)
      || p->unknown_sources > p->scope_pairs
      || (p->unknown_sources && !(p->flags & ACCESS_JET3_PAIRED_INCOMPLETE))
      || p->filtered_raw > p->scope_pages
      || p->anchor_filtered_raw > p->filtered_raw
      || (p->flags & (ACCESS_JET3_PAIRED_FINISHED | ACCESS_JET3_PAIRED_CAPPED))
          == (ACCESS_JET3_PAIRED_FINISHED | ACCESS_JET3_PAIRED_CAPPED)) {
    return false;
  }
  // Legacy image_blocks is APPARENT; this child counts full PHYSICAL blocks.
  // Their separate range checks must not equate these different domains.
  // Odd targets cannot be coerced into the legacy block-aligned pending state.
  // A cold pending proof can still retain charges from all earlier scopes.
  if ((lifetime->flags & ACCESS_PENDING_STARTED)
      && (lifetime->prefix_blocks != p->prefix_blocks
          || p->target_pages % 2 != 0
          || lifetime->total_blocks != p->target_pages / 2
          || lifetime->target_length != p->target_bytes
          || !(lifetime->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED
                                 | ACCESS_PENDING_INELIGIBLE)))) {
    return false;
  }
  const uint64_t prefix = 2 * p->prefix_blocks;
  const uint64_t image = p->image_blocks;
  const bool ready = (p->flags & ACCESS_JET3_PAIRED_LEAF_READY) != 0;
  const bool active = (p->flags & ACCESS_JET3_PAIRED_ACTIVE) != 0;
  if (p->next_leaf_page < 2 || p->next_leaf_page > prefix) {
    return false;
  }
  if (p->next_leaf_page == prefix) {
    if (ready || active
        || !(p->flags & (ACCESS_JET3_PAIRED_FINISHED | ACCESS_JET3_PAIRED_CAPPED))) {
      return false;
    }
  }
  else if (p->flags & ACCESS_JET3_PAIRED_FINISHED) {
    return false;
  }
  if (ready) {
    if (p->anchor_source_block >= image || p->anchor_target_page < prefix
        || p->anchor_target_page >= p->extent_pages || p->extent_pages > p->target_pages) {
      return false;
    }
  }
  else if (p->anchor_source_block != 0 || p->anchor_target_page != 0
      || p->extent_pages != 0 || active) {
    return false;
  }
  if (active) {
    if (p->minimum_cut_page < prefix || (p->minimum_cut_page & 1)
        || p->minimum_cut_page > p->next_cut_page || (p->next_cut_page & 1)
        || p->next_cut_page > p->anchor_target_page
        || (p->next_cut_page == prefix
            ? p->bridge_source_block != 0 : p->bridge_source_block >= image)) {
      return false;
    }
  }
  else if (p->minimum_cut_page != 0 || p->next_cut_page != 0
      || p->bridge_source_block != 0 || p->anchor_filtered_raw != 0
      || p->anchor_pair_base != 0) {
    return false;
  }
  if (ready && p->anchor_source_block > p->scope_pairs) {
    return false;
  }
  uint64_t completed_raw = 0;
  if (active) {
    if (p->anchor_pair_base <= p->anchor_source_block
        || p->anchor_pair_base > p->scope_pairs) {
      return false;
    }
    // Each even cut after P has N BLOCK sources, not 2N page sources.
    for (uint64_t cut = p->minimum_cut_page; cut < p->next_cut_page; cut += 2) {
      const uint64_t count = cut == prefix ? 1 : image;
      if (count > UINT64_MAX - completed_raw) {
        return false;
      }
      completed_raw += count;
    }
    if (p->bridge_source_block > UINT64_MAX - completed_raw) {
      return false;
    }
    completed_raw += p->bridge_source_block;
    const uint64_t paid_zero = p->minimum_cut_page == prefix && p->next_cut_page > prefix;
    if (p->anchor_filtered_raw > completed_raw - paid_zero
        || completed_raw - p->anchor_filtered_raw > p->scope_pairs - p->anchor_pair_base) {
      return false;
    }
  }
  bool any_certificate = false;
  for (size_t i = 0; i < ACCESS_JET3_PAIRED_CERT_WORDS; i++) {
    any_certificate |= p->cert_bits[i] != 0;
  }
  if (!(p->flags & ACCESS_JET3_PAIRED_BEST)) {
    return !any_certificate && p->best_leaf_page == 0 && p->best_anchor_target_page == 0
        && p->best_anchor_source_block == 0 && p->best_cut_page == 0
        && p->best_bridge_block == 0 && p->best_trial_pages == 0 && p->best_pages == 0
        && !(p->flags & ACCESS_JET3_PAIRED_AMBIGUOUS)
        && p->publication_outcome == 0 && p->tail_outcome == 0;
  }
  if (p->scope_pairs < 2 || !any_certificate
      || p->best_leaf_page < 2 || p->best_leaf_page >= prefix
      || p->best_leaf_page > p->next_leaf_page
      || p->best_anchor_target_page < prefix || p->best_cut_page < prefix
      || (p->best_cut_page & 1) || p->best_cut_page > p->best_anchor_target_page
      || p->best_anchor_source_block >= image
      || p->best_pages <= p->best_anchor_target_page
      || p->best_pages > p->best_trial_pages || p->best_trial_pages > p->target_pages
      || (p->cert_bits[0] & UINT64_C(3)) != 0
      || !(p->cert_bits[p->best_leaf_page / 64] & (UINT64_C(1) << (p->best_leaf_page % 64)))) {
    return false;
  }
  for (uint64_t leaf = p->best_pages; leaf < 4096; leaf++) {
    if (p->cert_bits[leaf / 64] & (UINT64_C(1) << (leaf % 64))) {
      return false;
    }
  }
  const uint64_t bridge_blocks = (p->best_cut_page - prefix) / 2;
  const uint64_t anchor_back_blocks = (p->best_anchor_target_page - p->best_cut_page) / 2;
  const uint64_t suffix_blocks = (p->best_trial_pages - p->best_cut_page + 1) / 2;
  if (p->best_anchor_source_block < anchor_back_blocks || suffix_blocks > image
      || bridge_blocks > image
      || (bridge_blocks ? p->best_bridge_block > image - bridge_blocks
                        : p->best_bridge_block != 0)) {
    return false;
  }
  const uint64_t suffix = p->best_anchor_source_block - anchor_back_blocks;
  if (suffix > image - suffix_blocks
      || (bridge_blocks && p->best_bridge_block < suffix + suffix_blocks
          && suffix < p->best_bridge_block + bridge_blocks)) {
    return false;
  }
  // A BEST from this leaf/anchor must be strictly before committed NEXT.
  if (p->best_leaf_page == p->next_leaf_page) {
    if (!ready || p->best_anchor_target_page != p->anchor_target_page
        || p->best_trial_pages != p->extent_pages
        || p->best_anchor_source_block > p->anchor_source_block) {
      return false;
    }
    if (p->best_anchor_source_block == p->anchor_source_block
        && !(active && p->best_cut_page >= p->minimum_cut_page
             && p->scope_pairs > p->anchor_pair_base
             && completed_raw > p->anchor_filtered_raw
             && (p->best_cut_page < p->next_cut_page
                 || (p->best_cut_page == p->next_cut_page
                     && p->best_bridge_block < p->bridge_source_block)))) {
      return false;
    }
  }
  if (p->publication_outcome > ACCESS_JET3_PAIRED_PUBLICATION_ATTEMPTED
      || p->tail_outcome > ACCESS_JET3_TAIL_PUBLICATION_ATTEMPTED) {
    return false;
  }
  if (p->publication_outcome || p->tail_outcome) {
    if (p->flags != (ACCESS_JET3_PAIRED_STARTED | ACCESS_JET3_PAIRED_FINISHED
                    | ACCESS_JET3_PAIRED_BEST)) {
      return false;
    }
  }
  if (p->tail_outcome) {
    if (p->publication_outcome != ACCESS_JET3_PAIRED_PUBLICATION_ATTEMPTED
        || (p->tail_outcome == ACCESS_JET3_TAIL_NO_TAIL
            ? p->best_pages != p->target_pages : p->best_pages >= p->target_pages)) {
      return false;
    }
  }
  return true;
}

// Fixed 37-u64 plus 64-word bitmap suffix. No padding or pointers on wire.
// Failed decode leaves the destination byte-for-byte unchanged.
static inline bool access_jet3_paired_state_io(AccessJet3PairedProgress *p,
    const AccessPendingProgress *lifetime, FILE *fp, StateSerialization mode,
    uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  uint64_t f[ACCESS_JET3_PAIRED_FIELDS];
  if (mode == SERIALIZE) {
    access_jet3_paired_fields(p, f);
    return access_jet3_paired_state_valid(p, lifetime, blocksize)
        && fwrite(f, sizeof(f), 1, fp) == 1
        && fwrite(p->cert_bits, sizeof(p->cert_bits), 1, fp) == 1;
  }
  AccessJet3PairedProgress r = {0};
  if (fread(f, sizeof(f), 1, fp) != 1
      || fread(r.cert_bits, sizeof(r.cert_bits), 1, fp) != 1) {
    return false;
  }
  r.policy = f[0];
  r.view = (XXH128_hash_t){f[1], f[2]};
  r.prefix_view = (XXH128_hash_t){f[3], f[4]};
  r.block_bytes = f[5]; r.page_bytes = f[6]; r.image_blocks = f[7];
  r.prefix_blocks = f[8]; r.target_pages = f[9]; r.target_bytes = f[10];
  r.next_leaf_page = f[11]; r.anchor_source_block = f[12];
  r.anchor_target_page = f[13]; r.extent_pages = f[14];
  r.minimum_cut_page = f[15]; r.next_cut_page = f[16]; r.bridge_source_block = f[17];
  r.scope_pairs = f[18]; r.scope_copies = f[19]; r.scope_pages = f[20];
  r.scope_references = f[21]; r.skipped_raw = f[22]; r.unknown_sources = f[23];
  r.best_leaf_page = f[24]; r.best_anchor_target_page = f[25];
  r.best_anchor_source_block = f[26]; r.best_cut_page = f[27];
  r.best_bridge_block = f[28]; r.best_trial_pages = f[29]; r.best_pages = f[30];
  r.flags = f[31]; r.filtered_raw = f[32]; r.anchor_filtered_raw = f[33];
  r.anchor_pair_base = f[34]; r.publication_outcome = f[35]; r.tail_outcome = f[36];
  if (!access_jet3_paired_state_valid(&r, lifetime, blocksize)) {
    return false;
  }
  *p = r;
  return true;
}


// SPDX-License-Identifier: GPL-3.0-only
// ACCC separates split lifetime work from the qualified optional-search ledger.
#define ACCESS_JET3_SPLIT_MAGIC UINT32_C(0x41434343)

static inline bool access_jet3_paired_context_valid(const AccessJet3PairedProgress *p,
    const AccessPendingProgress *context);
static inline bool access_jet3_split_budget_valid(const AccessPendingProgress *budget,
    uint64_t blocksize);
static inline bool access_jet3_split_budget_cold(const AccessPendingProgress *budget);
static inline bool access_jet3_split_budget_io(AccessPendingProgress *budget, FILE *fp,
    StateSerialization mode, uint64_t blocksize);
static inline bool access_jet3_split_state_valid(const AccessJet3PairedProgress *split,
    const AccessJet3PairedProgress *paired, const AccessPendingProgress *context,
    const AccessPendingProgress *budget, uint64_t blocksize);

// Eligibility is separate from debits. A cold child adds no legacy restriction.
static inline bool access_jet3_paired_context_valid(const AccessJet3PairedProgress *p,
    const AccessPendingProgress *context) {
  if (!p || !context) {
    return false;
  }
  if (!(p->flags & ACCESS_JET3_PAIRED_STARTED)) {
    return access_jet3_paired_cold(p);
  }
  if (context->flags & ACCESS_PENDING_AMBIGUOUS) {
    return false;
  }
  return !(context->flags & ACCESS_PENDING_STARTED)
      || (context->prefix_blocks == p->prefix_blocks && p->target_pages % 2 == 0
          && context->total_blocks == p->target_pages / 2
          && context->target_length == p->target_bytes
          && (context->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED
                               | ACCESS_PENDING_INELIGIBLE)));
}

// Only the four lifetime counters are meaningful in this embedded budget.
static inline bool access_jet3_split_budget_valid(const AccessPendingProgress *budget,
    uint64_t blocksize) {
  return budget && budget->flags == 0 && access_pending_state_valid(budget, blocksize);
}

static inline bool access_jet3_split_budget_cold(const AccessPendingProgress *budget) {
  return budget && budget->pairs == 0 && budget->copies == 0
      && budget->pages == 0 && budget->references == 0;
}

// Four explicit u64 values; unsuccessful decoding leaves the destination intact.
static inline bool access_jet3_split_budget_io(AccessPendingProgress *budget, FILE *fp,
    StateSerialization mode, uint64_t blocksize) {
  if (!budget || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  uint64_t fields[4];
  if (mode == SERIALIZE) {
    if (!access_jet3_split_budget_valid(budget, blocksize)) {
      return false;
    }
    fields[0] = budget->pairs; fields[1] = budget->copies;
    fields[2] = budget->pages; fields[3] = budget->references;
    return fwrite(fields, sizeof(fields), 1, fp) == 1;
  }
  if (fread(fields, sizeof(fields), 1, fp) != 1) {
    return false;
  }
  AccessPendingProgress restored = {0};
  restored.pairs = fields[0]; restored.copies = fields[1];
  restored.pages = fields[2]; restored.references = fields[3];
  if (!access_jet3_split_budget_valid(&restored, blocksize)) {
    return false;
  }
  *budget = restored;
  return true;
}

// Each scope is bounded by its own lifetime; neither ledger refunds the other.
static inline bool access_jet3_split_state_valid(const AccessJet3PairedProgress *split,
    const AccessJet3PairedProgress *paired, const AccessPendingProgress *context,
    const AccessPendingProgress *budget, uint64_t blocksize) {
  if (!access_jet3_paired_state_valid(paired, context, blocksize)
      || !access_jet3_split_budget_valid(budget, blocksize)
      || !access_jet3_paired_state_valid(split, budget, blocksize)
      || !access_jet3_paired_context_valid(split, context)) {
    return false;
  }
  if (access_jet3_paired_cold(split)) {
    return true;
  }
  if (!access_jet3_paired_cold(paired)
      && (!XXH128_isEqual(split->view, paired->view)
          || !XXH128_isEqual(split->prefix_view, paired->prefix_view)
          || split->block_bytes != paired->block_bytes
          || split->page_bytes != paired->page_bytes
          || split->image_blocks != paired->image_blocks
          || split->prefix_blocks != paired->prefix_blocks
          || split->target_pages != paired->target_pages
          || split->target_bytes != paired->target_bytes)) {
    return false;
  }
  return true;
}


// SPDX-License-Identifier: GPL-3.0-only
// Independent modern scope; publication outcomes record attempts, not durability.
#define ACCESS_MODERN_MAGIC UINT32_C(0x41434344)
#define ACCESS_MODERN_POLICY UINT64_C(1)
#define ACCESS_MODERN_STARTED UINT64_C(1)
#define ACCESS_MODERN_ACTIVE UINT64_C(2)
#define ACCESS_MODERN_FINISHED UINT64_C(4)
#define ACCESS_MODERN_CAPPED UINT64_C(8)
#define ACCESS_MODERN_INCOMPLETE UINT64_C(16)
#define ACCESS_MODERN_PUBLICATION_NONE UINT64_C(0)
#define ACCESS_MODERN_PUBLICATION_ATTEMPTED UINT64_C(1)
#define ACCESS_MODERN_PUBLICATION_SUBMITTED UINT64_C(2)
#define ACCESS_MODERN_PUBLICATION_FAILED UINT64_C(3)
#define ACCESS_MODERN_FIELDS 30
#define ACCESS_MODERN_CERT_WORDS 64

typedef struct {
  uint64_t policy;
  XXH128_hash_t view;
  XXH128_hash_t prefix_view;
  uint64_t version;
  uint64_t image_blocks;
  uint64_t prefix_blocks;
  uint64_t total_blocks;
  uint64_t target_length;
  uint64_t next_first_source;
  uint64_t first_source;
  uint64_t q_blocks;
  uint64_t q_bytes;
  XXH128_hash_t q_view;
  XXH128_hash_t q_map_view;
  uint64_t next_second_source;
  uint64_t scope_first_trials;
  uint64_t scope_second_trials;
  uint64_t second_base;
  uint64_t scope_pairs;
  uint64_t scope_copies;
  uint64_t scope_pages;
  uint64_t scope_references;
  uint64_t publication_attempts;
  uint64_t publication_outcome;
  uint64_t flags;
  uint64_t q_certificate_count;
  uint64_t q_certificate_bits[ACCESS_MODERN_CERT_WORDS];
  unsigned char q_certificate_sha256[SHA256_DIGEST_LENGTH];
} AccessModernProgress;

static inline void access_modern_reset(AccessModernProgress *p);
static inline void access_modern_fields(const AccessModernProgress *p,
    uint64_t fields[ACCESS_MODERN_FIELDS]);
static inline bool access_modern_cold(const AccessModernProgress *p);
static inline bool access_modern_budget_valid(const AccessPendingProgress *budget,
    uint64_t blocksize);
static inline bool access_modern_state_valid(const AccessModernProgress *p,
    const AccessPendingProgress *budget, uint64_t blocksize);
static inline bool access_modern_state_io(AccessModernProgress *p,
    const AccessPendingProgress *budget, FILE *fp, StateSerialization mode,
    uint64_t blocksize);

static inline void access_modern_reset(AccessModernProgress *p) {
  memset(p, 0, sizeof(*p));
}

static inline void access_modern_fields(const AccessModernProgress *p,
    uint64_t fields[ACCESS_MODERN_FIELDS]) {
  const uint64_t values[ACCESS_MODERN_FIELDS] = {
    p->policy, p->view.low64, p->view.high64,
    p->prefix_view.low64, p->prefix_view.high64, p->version,
    p->image_blocks, p->prefix_blocks, p->total_blocks, p->target_length,
    p->next_first_source, p->first_source, p->q_blocks, p->q_bytes,
    p->q_view.low64, p->q_view.high64, p->q_map_view.low64, p->q_map_view.high64,
    p->next_second_source,
    p->scope_first_trials, p->scope_second_trials, p->second_base,
    p->scope_pairs, p->scope_copies, p->scope_pages, p->scope_references,
    p->publication_attempts, p->publication_outcome, p->flags, p->q_certificate_count
  };
  memcpy(fields, values, sizeof(values));
}

static inline bool access_modern_cold(const AccessModernProgress *p) {
  if (!p) {
    return false;
  }
  uint64_t fields[ACCESS_MODERN_FIELDS];
  access_modern_fields(p, fields);
  for (size_t i = 0; i < ACCESS_MODERN_FIELDS; i++) {
    if (fields[i]) {
      return false;
    }
  }
  for (size_t i = 0; i < ACCESS_MODERN_CERT_WORDS; i++) {
    if (p->q_certificate_bits[i]) {
      return false;
    }
  }
  for (size_t i = 0; i < SHA256_DIGEST_LENGTH; i++) {
    if (p->q_certificate_sha256[i]) {
      return false;
    }
  }
  return true;
}

static inline bool access_modern_budget_valid(const AccessPendingProgress *budget,
    uint64_t blocksize) {
  return access_jet3_split_budget_valid(budget, blocksize);
}

static inline bool access_modern_state_valid(const AccessModernProgress *p,
    const AccessPendingProgress *budget, uint64_t blocksize) {
  if (!p || !access_modern_budget_valid(budget, blocksize)) {
    return false;
  }
  if (!(p->flags & ACCESS_MODERN_STARTED)) {
    return access_modern_cold(p);
  }
  if (blocksize != 4096 || p->policy != ACCESS_MODERN_POLICY
      || (p->flags & ~UINT64_C(31))
      || (p->version != 1 && p->version != 2 && p->version != 3
          && p->version != 5 && p->version != 6)
      || p->image_blocks > INT64_MAX || p->prefix_blocks < 2
      || p->total_blocks <= p->prefix_blocks || p->total_blocks > p->image_blocks
      || p->total_blocks > 4096
      || p->target_length > ACCESS_MAXIMUM_DATABASE_SIZE
      || p->target_length % 4096 || p->target_length / 4096 != p->total_blocks
      || p->next_first_source > p->image_blocks
      || p->scope_first_trials > p->image_blocks
      || p->scope_pairs > budget->pairs || p->scope_copies > budget->copies
      || p->scope_pages > budget->pages || p->scope_references > budget->references) {
    return false;
  }
  const uint64_t terminal = p->flags & (ACCESS_MODERN_FINISHED
      | ACCESS_MODERN_CAPPED | ACCESS_MODERN_INCOMPLETE);
  if (terminal && (terminal & (terminal - 1))) {
    return false;
  }
  if (p->scope_second_trials && (!p->scope_first_trials
      || (p->scope_second_trials - 1) / p->scope_first_trials >= p->image_blocks)) {
    return false;
  }
  if (p->scope_second_trials > UINT64_MAX - p->scope_first_trials
      || p->publication_attempts > p->scope_first_trials + p->scope_second_trials
      || p->publication_outcome > ACCESS_MODERN_PUBLICATION_FAILED
      || ((p->publication_attempts == 0) != (p->publication_outcome == 0))) {
    return false;
  }
  uint64_t certificate_count = 0;
  bool have_certificate_digest = false;
  for (size_t word = 0; word < ACCESS_MODERN_CERT_WORDS; word++) {
    for (size_t bit = 0; bit < 64; bit++) {
      if (p->q_certificate_bits[word] & (UINT64_C(1) << bit)) {
        const uint64_t leaf = (uint64_t)word * 64 + bit;
        if (leaf < 2 || leaf >= p->q_blocks) {
          return false;
        }
        certificate_count++;
      }
    }
  }
  for (size_t i = 0; i < SHA256_DIGEST_LENGTH; i++) {
    have_certificate_digest |= p->q_certificate_sha256[i] != 0;
  }
  if (certificate_count != p->q_certificate_count) {
    return false;
  }
  if (p->flags & ACCESS_MODERN_ACTIVE) {
    if ((p->flags & ACCESS_MODERN_FINISHED)
        || p->next_first_source >= p->image_blocks
        || p->first_source != p->next_first_source
        || p->scope_first_trials != p->next_first_source + 1
        || p->q_blocks <= p->prefix_blocks || p->q_blocks >= p->total_blocks
        || !certificate_count
        || p->q_bytes / 4096 != p->q_blocks || p->q_bytes % 4096
        || p->q_blocks - p->prefix_blocks > p->image_blocks - p->first_source
        || p->next_second_source > p->image_blocks
        || p->second_base > p->scope_second_trials
        || (p->second_base && (!p->next_first_source
            || (p->second_base - 1) / p->next_first_source >= p->image_blocks))
        || p->scope_second_trials - p->second_base != p->next_second_source) {
      return false;
    }
  }
  else if (p->first_source || p->q_blocks || p->q_bytes
      || p->q_view.low64 || p->q_view.high64 || p->q_map_view.low64 || p->q_map_view.high64
      || certificate_count || have_certificate_digest
      || p->next_second_source || p->second_base
      || p->scope_first_trials != p->next_first_source) {
    return false;
  }
  return !(p->flags & ACCESS_MODERN_FINISHED)
      || p->next_first_source == p->image_blocks;
}

static inline bool access_modern_state_io(AccessModernProgress *p,
    const AccessPendingProgress *budget, FILE *fp, StateSerialization mode,
    uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  uint64_t fields[ACCESS_MODERN_FIELDS];
  if (mode == SERIALIZE) {
    if (!access_modern_state_valid(p, budget, blocksize)) {
      return false;
    }
    access_modern_fields(p, fields);
    return fwrite(fields, sizeof(fields), 1, fp) == 1
        && fwrite(p->q_certificate_bits, sizeof(p->q_certificate_bits), 1, fp) == 1
        && fwrite(p->q_certificate_sha256, sizeof(p->q_certificate_sha256), 1, fp) == 1;
  }
  if (fread(fields, sizeof(fields), 1, fp) != 1) {
    return false;
  }
  AccessModernProgress restored = {0};
  restored.policy = fields[0];
  restored.view = (XXH128_hash_t){fields[1], fields[2]};
  restored.prefix_view = (XXH128_hash_t){fields[3], fields[4]};
  restored.version = fields[5]; restored.image_blocks = fields[6];
  restored.prefix_blocks = fields[7]; restored.total_blocks = fields[8];
  restored.target_length = fields[9]; restored.next_first_source = fields[10];
  restored.first_source = fields[11]; restored.q_blocks = fields[12];
  restored.q_bytes = fields[13];
  restored.q_view = (XXH128_hash_t){fields[14], fields[15]};
  restored.q_map_view = (XXH128_hash_t){fields[16], fields[17]};
  restored.next_second_source = fields[18]; restored.scope_first_trials = fields[19];
  restored.scope_second_trials = fields[20]; restored.second_base = fields[21];
  restored.scope_pairs = fields[22]; restored.scope_copies = fields[23];
  restored.scope_pages = fields[24]; restored.scope_references = fields[25];
  restored.publication_attempts = fields[26]; restored.publication_outcome = fields[27];
  restored.flags = fields[28];
  restored.q_certificate_count = fields[29];
  if (fread(restored.q_certificate_bits, sizeof(restored.q_certificate_bits), 1, fp) != 1
      || fread(restored.q_certificate_sha256, sizeof(restored.q_certificate_sha256), 1, fp) != 1) {
    return false;
  }
  if (!access_modern_state_valid(&restored, budget, blocksize)) {
    return false;
  }
  *p = restored;
  return true;
}


/* Optional catalog-guided Jet3 search. No backend state or wire pointers. */
#ifndef ACCESS_JET3_CATALOG_STATE_H
#define ACCESS_JET3_CATALOG_STATE_H
#define ACCESS_CATALOG_MAGIC UINT32_C(0x41434345)
#define ACCESS_CATALOG_POLICY UINT64_C(1)
#define ACCESS_CATALOG_STARTED UINT64_C(1)
#define ACCESS_CATALOG_ACTIVE UINT64_C(2)
#define ACCESS_CATALOG_FINISHED UINT64_C(4)
#define ACCESS_CATALOG_CAPPED UINT64_C(8)
#define ACCESS_CATALOG_INCOMPLETE UINT64_C(16)
#define ACCESS_CATALOG_FIELDS 26

typedef struct {
  uint64_t policy;
  XXH128_hash_t view, prefix_view;
  uint64_t image_blocks, prefix_blocks, target_pages, anchor;
  uint64_t first_source, cut_blocks, next_second;
  XXH128_hash_t q_view, q_map_view;
  uint64_t first_trials, second_trials, second_base, publications;
  uint64_t scope_pairs, scope_copies, scope_pages, scope_references;
  uint64_t flags, minimum_cut;
} AccessCatalogProgress;

static inline void access_catalog_reset(AccessCatalogProgress *p);
static inline void access_catalog_fields(const AccessCatalogProgress *p,
    uint64_t fields[ACCESS_CATALOG_FIELDS]);
static inline bool access_catalog_cold(const AccessCatalogProgress *p);
static inline bool access_catalog_state_valid(const AccessCatalogProgress *p,
    const AccessPendingProgress *budget, uint64_t blocksize);
static inline bool access_catalog_state_io(AccessCatalogProgress *p,
    const AccessPendingProgress *budget, FILE *fp, StateSerialization mode,
    uint64_t blocksize);

static inline void access_catalog_reset(AccessCatalogProgress *p) {
  memset(p, 0, sizeof(*p));
}

static inline void access_catalog_fields(const AccessCatalogProgress *p,
    uint64_t fields[ACCESS_CATALOG_FIELDS]) {
  const uint64_t values[ACCESS_CATALOG_FIELDS] = {
    p->policy, p->view.low64, p->view.high64, p->prefix_view.low64,
    p->prefix_view.high64, p->image_blocks, p->prefix_blocks, p->target_pages,
    p->anchor, p->first_source, p->cut_blocks, p->next_second,
    p->q_view.low64, p->q_view.high64, p->q_map_view.low64, p->q_map_view.high64,
    p->first_trials, p->second_trials, p->second_base, p->publications,
    p->scope_pairs, p->scope_copies, p->scope_pages, p->scope_references,
    p->flags, p->minimum_cut
  };
  memcpy(fields, values, sizeof(values));
}

static inline bool access_catalog_cold(const AccessCatalogProgress *p) {
  if (!p) {
    return false;
  }
  uint64_t fields[ACCESS_CATALOG_FIELDS];
  access_catalog_fields(p, fields);
  for (size_t i = 0; i < ACCESS_CATALOG_FIELDS; i++) {
    if (fields[i]) {
      return false;
    }
  }
  return true;
}

static inline bool access_catalog_state_valid(const AccessCatalogProgress *p,
    const AccessPendingProgress *budget, uint64_t blocksize) {
  if (!p || !access_jet3_split_budget_valid(budget, blocksize)) {
    return false;
  }
  if (!(p->flags & ACCESS_CATALOG_STARTED)) {
    return access_catalog_cold(p);
  }
  const uint64_t blocks = (p->target_pages + 1) / 2;
  const uint64_t terminal = p->flags & (ACCESS_CATALOG_FINISHED
      | ACCESS_CATALOG_CAPPED | ACCESS_CATALOG_INCOMPLETE);
  if (blocksize != 4096 || p->policy != ACCESS_CATALOG_POLICY
      || (p->flags & ~UINT64_C(31)) || (terminal && (terminal & (terminal - 1)))
      || p->image_blocks > INT64_MAX / 4096 || p->prefix_blocks < 2
      || p->prefix_blocks >= 2048
      || p->target_pages > 4096 || p->target_pages <= 2 * p->prefix_blocks
      || blocks > p->image_blocks || p->first_source > p->image_blocks
      || p->cut_blocks > blocks || p->next_second > p->image_blocks
      || p->scope_pairs > budget->pairs || p->scope_copies > budget->copies
      || p->scope_pages > budget->pages || p->scope_references > budget->references
      || p->first_trials > p->scope_pairs || p->second_trials > p->scope_pairs
      || p->first_trials > p->scope_pairs - p->second_trials
      || p->publications > p->first_trials + p->second_trials) {
    return false;
  }
  // A paid eligibility attempt can finish without a supported catalog pointer.
  // Preserve that terminal decision instead of replaying it after every restore.
  if (!p->anchor) {
    return (p->flags == (ACCESS_CATALOG_STARTED | ACCESS_CATALOG_INCOMPLETE)
            || p->flags == (ACCESS_CATALOG_STARTED | ACCESS_CATALOG_CAPPED))
        && !p->first_source && !p->cut_blocks && !p->minimum_cut && !p->next_second
        && !p->second_base && !p->first_trials && !p->second_trials && !p->publications
        && !p->q_view.low64 && !p->q_view.high64 && !p->q_map_view.low64 && !p->q_map_view.high64;
  }
  if (p->anchor < 2 * p->prefix_blocks || p->anchor >= p->target_pages
      || p->minimum_cut != p->anchor / 2 + 1 || p->cut_blocks < p->minimum_cut
      || (p->first_source == p->image_blocks && !(p->flags & ACCESS_CATALOG_FINISHED))) {
    return false;
  }
  if (p->flags & ACCESS_CATALOG_ACTIVE) {
    if ((p->flags & ACCESS_CATALOG_FINISHED) || p->first_source == p->image_blocks
        || p->cut_blocks == blocks || !p->first_trials
        || p->cut_blocks - p->prefix_blocks > p->image_blocks - p->first_source
        || p->second_base > p->second_trials
        || p->second_trials - p->second_base != p->next_second) {
      return false;
    }
  }
  else if (p->next_second || p->second_base || p->q_view.low64 || p->q_view.high64
      || p->q_map_view.low64 || p->q_map_view.high64) {
    return false;
  }
  return !(p->flags & ACCESS_CATALOG_FINISHED)
      || (p->first_source == p->image_blocks && p->cut_blocks == p->minimum_cut);
}

// An unsuccessful decode leaves the caller's state unchanged.
static inline bool access_catalog_state_io(AccessCatalogProgress *p,
    const AccessPendingProgress *budget, FILE *fp, StateSerialization mode,
    uint64_t blocksize) {
  if (!p || !fp || (mode != SERIALIZE && mode != DESERIALIZE)) {
    return false;
  }
  uint64_t fields[ACCESS_CATALOG_FIELDS];
  if (mode == SERIALIZE) {
    access_catalog_fields(p, fields);
    return access_catalog_state_valid(p, budget, blocksize)
        && fwrite(fields, sizeof(fields), 1, fp) == 1;
  }
  if (fread(fields, sizeof(fields), 1, fp) != 1) {
    return false;
  }
  AccessCatalogProgress r = {0};
  r.policy = fields[0]; r.view = (XXH128_hash_t){fields[1], fields[2]};
  r.prefix_view = (XXH128_hash_t){fields[3], fields[4]};
  r.image_blocks = fields[5]; r.prefix_blocks = fields[6]; r.target_pages = fields[7];
  r.anchor = fields[8]; r.first_source = fields[9]; r.cut_blocks = fields[10];
  r.next_second = fields[11]; r.q_view = (XXH128_hash_t){fields[12], fields[13]};
  r.q_map_view = (XXH128_hash_t){fields[14], fields[15]};
  r.first_trials = fields[16]; r.second_trials = fields[17]; r.second_base = fields[18];
  r.publications = fields[19]; r.scope_pairs = fields[20]; r.scope_copies = fields[21];
  r.scope_pages = fields[22]; r.scope_references = fields[23];
  r.flags = fields[24]; r.minimum_cut = fields[25];
  if (!access_catalog_state_valid(&r, budget, blocksize)) {
    return false;
  }
  *p = r;
  return true;
}
#endif


typedef struct {
  AccessSearchProgress progress;
  AccessSolverState *solvers[4];
  // Optional-search work survives proof/scope resets and partial adoption.
  AccessPendingProgress pending;
  AccessPendingProgress split_budget;
  AccessDirectedProgress directed;
  AccessLookaheadProgress lookahead;
  AccessReverseProgress reverse;
  AccessJet3Progress jet3;
  AccessJet3PairedProgress jet3_paired;
  AccessJet3PairedProgress jet3_split;
  AccessPendingProgress modern_budget;
  AccessModernProgress modern;
  AccessPendingProgress catalog_budget;
  AccessCatalogProgress catalog;
} AccessCarveState;

static inline bool access_serialize_carve_state(void **state, FILE *fp, StateSerialization mode);
static inline void *access_clone_carve_state(const void *state);
static inline void access_free_carve_state(void **state);
static inline size_t access_sizeof_carve_state(const void *state);
static inline void access_print_carve_state(const void *state);
static inline XXH128_hash_t access_prefix_view(CarveInfo *candidate);
static inline void access_search_reset(AccessCarveState *state);
static inline void access_search_scope(CarveInfo *candidate, AccessCarveState *state);
static inline void access_search_save(CarveInfo *candidate, AccessCarveState *state);
static inline AccessSolverState *access_solver_state(
    AccessCarveState *state, unsigned index, CarveInfo *candidate,
    uint64_t prefix_blocks, uint64_t total_blocks, uint64_t target_length,
    uint64_t preferred, uint64_t partial_progress, uint64_t partial_repair_offset,
    uint64_t partial_mapping_blocks, AccessProfile profile, uint32_t hypotheses_written,
    const int64_t *partial_mapping);
static inline bool access_preparation_poll(ThreadWork *work, CarveInfo **candidate,
    uuid_string_t uuidp, uuid_string_t uuidc, uint64_t *iterations, AccessCarveState *state);
static inline void access_reassembly_continue(ThreadWork *work, CarveInfo **candidate,
    uuid_string_t uuidp, uuid_string_t uuidc, AccessCarveState *state);
static inline uint64_t access_reassembly_terminal_boundary(
    const uint8_t *data, uint64_t length, const int64_t *mapping,
    uint64_t first_block);
static inline AccessRecoveryResult access_reassembly_endpoint_boundary(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t first_block, uint64_t retained_blocks,
    uint64_t target_length, uint8_t *trial_data, const int64_t *trial_mapping,
    const AccessLayout *support_layout, uint64_t *run_width,
    uint64_t *iterations, AccessCarveState *state);
static inline AccessRecoveryResult access_reassembly_gap_search(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t current_progress,
    uint64_t preferred_skip, uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    int64_t *solution_mapping, uint64_t *partial_progress,
    uint64_t *partial_repair_offset, uint64_t *partial_mapping_blocks,
    AccessProfile *profile,
    uint64_t *iterations,
    uint32_t *hypotheses_written, bool *mapping_committed, AccessCarveState *state, AccessSolverState *record);
static inline AccessRecoveryResult access_reassembly_displaced_search(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t preferred_run_length,
    uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    uint64_t *partial_progress, uint64_t *partial_repair_offset,
    uint64_t *partial_mapping_blocks,
    AccessProfile *profile, uint64_t *iterations,
    uint32_t *hypotheses_written, bool *strong_hypothesis,
    bool *partial_has_file_local_support, bool *mapping_committed,
    AccessCarveState *state, AccessSolverState *record);



static const uint8_t access_file_prefix[4] = {
  0x00, 0x01, 0x00, 0x00
};

static const uint8_t access_jet_engine[ACCESS_ENGINE_SIZE] = {
  'S', 't', 'a', 'n', 'd', 'a', 'r', 'd', ' ', 'J', 'e', 't', ' ', 'D', 'B'
};

static const uint8_t access_ace_engine[ACCESS_ENGINE_SIZE] = {
  'S', 't', 'a', 'n', 'd', 'a', 'r', 'd', ' ', 'A', 'C', 'E', ' ', 'D', 'B'
};

static inline uint16_t access_read_le16(const uint8_t *data);
static inline uint32_t access_read_le32(const uint8_t *data);
static inline uint32_t access_read_be24(const uint8_t *data);
static inline bool access_range_available(uint64_t length, uint64_t offset,
                                          uint64_t size);
static inline void access_layout_clear(AccessLayout *layout);
static inline bool access_header_parse(const uint8_t *data, uint64_t length,
                                       AccessLayout *layout);
static inline void access_rc4(uint8_t *data, uint64_t length,
                              uint32_t key);
static inline bool access_copy_page(const uint8_t *data, uint64_t length,
                                    const AccessLayout *layout,
                                    uint32_t page_number, uint8_t *page);
static inline bool access_page_pointer_valid(
    uint32_t page_number, const AccessLayout *layout, bool allow_zero);
static inline bool access_data_page_valid(const uint8_t *page,
                                          const AccessLayout *layout);
static inline bool access_page_all_zero(const uint8_t *page,
                                        uint32_t page_size);
static inline bool access_page_valid(const uint8_t *page,
                                     const AccessLayout *layout);
static inline bool access_index_leaf_references_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint32_t owner, const uint8_t *leaf, uint8_t *target);
// Verify the outbound relationships for one allocated page. Keeping the
// single-page check separate allows reassembly to reject a proposed mapping
// before invoking the complete database parser.
//
static inline bool access_page_relationship_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint32_t page_number, const uint8_t *page, uint8_t *target);
static inline bool access_page_relationships_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint8_t *page);
static inline bool access_page_plausible(const uint8_t *page,
                                         const AccessLayout *layout);
static inline void access_extend_contiguous_extent(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint8_t *scratch);
static inline bool access_contains_utf16le(const uint8_t *data,
                                           uint64_t length,
                                           const char *text);
static inline void access_note_semantics(const uint8_t *page,
                                         const AccessLayout *layout,
                                         uint32_t *project_evidence);
static inline bool access_inline_global_map(const uint8_t *row,
                                            uint64_t row_length,
                                            AccessLayout *layout);
static inline bool access_reference_global_map(
    const uint8_t *data, uint64_t length, const uint8_t *row,
    uint64_t row_length, AccessLayout *layout, uint8_t *scratch);
static inline bool access_parse_global_map(const uint8_t *data,
                                           uint64_t length,
                                           AccessLayout *layout,
                                           uint8_t *scratch);
static inline bool access_parse(const uint8_t *data, uint64_t length,
                                AccessLayout *layout);
static inline char *access_header_discovery(
    char *base, uint64_t offset, uint64_t remaining, char **matchpos,
    uint32_t *matchlen, uint32_t blocksize);
static inline char *access_no_header_discovery(
    char *base, uint64_t offset, uint64_t remaining, char **matchpos,
    uint32_t *matchlen, uint32_t blocksize);
static inline uint32_t access_block_validate(
    char *data, uint64_t length, BlockValidationDecision *decision,
    uint64_t *validates_to, uint32_t needleidx, uint32_t blocksize,
    void *blockhashkey);
static inline void access_file_validate(char *data, uint64_t length,
                                        bool *validates,
                                        uint64_t *validates_to,
                                        bool *promising,
                                        uint32_t needleidx,
                                        uint32_t blocksize,
                                        void *carvehashkey);
static inline const char *access_profile_filetype(AccessProfile profile);
static inline void access_assign_candidate_profile(CarveInfo *candidate,
                                                   AccessProfile profile);
static inline void access_candidate_classify(CarveInfo *candidate,
                                             bool *validates,
                                             uint64_t *validates_to,
                                             bool *promising);
static inline bool access_candidate_is_contiguous(
    const CarveInfo *candidate);
static inline bool access_reassembly_poll(ThreadWork *work,
                                          CarveInfo **candidate,
                                          uuid_string_t uuidp,
                                          uuid_string_t uuidc,
                                          uint64_t *iterations, AccessCarveState *state);
static inline bool access_reassembly_range_available(
    const CarveInfo *candidate, int64_t first, uint64_t count,
    uint64_t protected_prefix_blocks,
    int64_t excluded_first, uint64_t excluded_count);
static inline bool access_reassembly_boundary_separated(
    const CarveInfo *candidate, int64_t apparent);
static inline BlockValidationDecision access_reassembly_run_confidence(
    const CarveInfo *candidate, int64_t first, uint64_t count);
static inline int64_t access_reassembly_run_reservations(
    int64_t first, uint64_t count);
static inline int access_reassembly_compare_run_rank(
    const AccessRunRank *first, const AccessRunRank *second);
static inline bool access_reassembly_span_covers_complete_pages(
    uint64_t first_block, uint64_t count, uint32_t page_size);
static inline bool access_reassembly_build_usage_layout(
    const uint8_t *data, uint64_t length, AccessLayout *layout);
static inline bool access_reassembly_span_contains_allocated_page(
    uint64_t first_block, uint64_t count, const AccessLayout *layout);
static inline bool access_reassembly_copy_run(
    uint8_t *data, uint64_t data_length, uint64_t destination_slot,
    int64_t source_first, uint64_t count);
static inline uint32_t access_reassembly_run_structure_score(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint64_t first_byte, uint64_t range_length, uint8_t *scratch);
static inline bool access_reassembly_pages_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint64_t first_byte, uint64_t range_length, uint8_t *scratch,
    uint8_t *target, bool relationships);
static inline bool access_reassembly_mappings_equal(
    const int64_t *first, const int64_t *second, uint64_t count,
    uint64_t data_length);
static inline bool access_reassembly_parse_trial(
    uint8_t *data, uint64_t length, bool *valid,
    uint64_t *progress, uint64_t *repair_offset,
    AccessProfile *profile);
static inline void access_reassembly_fill_prefix_mapping(
    const CarveInfo *candidate, int64_t *mapping, uint64_t count);
static inline bool access_reassembly_commit_mapping(
    CarveInfo *candidate, const int64_t *mapping, uint64_t total_blocks,
    uint64_t length, AccessProfile *profile);
static inline AccessRecoveryResult access_reassembly_extend_contiguous_tail(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, AccessProfile *profile, AccessCarveState *state);
static inline bool access_reassembly_write_mapping_hypothesis(
    CarveInfo *candidate, const int64_t *mapping, uint64_t total_blocks,
    uint64_t length, AccessProfile profile);
static inline bool access_reassembly_page_seam(
    const int64_t *mapping, uint64_t total_blocks, uint64_t cut,
    uint64_t shift, uint64_t blocks_per_page, int64_t *first);
static inline uint32_t access_reassembly_first_weak_free_page(
    const uint8_t *data, uint64_t length, const AccessLayout *layout,
    uint32_t original_pages);
static inline bool access_reassembly_free_page_seam(
    const CarveInfo *candidate, const int64_t *mapping, uint64_t total_blocks,
    uint64_t cut, uint64_t start, uint64_t blocks_per_page,
    const AccessLayout *layout, uint32_t original_pages, int64_t *first);
static inline bool access_reassembly_changed_free_pages_valid(
    const uint8_t *data, uint64_t length, const AccessLayout *layout,
    uint32_t original_pages, uint64_t first_page, uint64_t last_page);
static inline void access_reassembly_write_gap_seams(
    CarveInfo *candidate, int64_t *mapping, uint64_t total_blocks,
    uint64_t length, uint64_t cut, uint64_t skip, uint32_t page_size,
    uint64_t progress, uint64_t repair_offset);
static inline int access_reassembly_actual_block_compare(
    const void *left, const void *right);
static inline bool access_reassembly_free_gap_layout_matches(
    const AccessLayout *original, const AccessLayout *trial);
static inline void access_reassembly_write_free_gap(
    CarveInfo *candidate, const uint8_t *data, const int64_t *mapping,
    uint64_t total_blocks, uint64_t length, uint64_t prefix_blocks,
    uint64_t skip, uint64_t preferred_skip, uint32_t page_size);
static inline AccessRecoveryResult access_reassembly_try_gap(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t current_progress,
    uint64_t preferred_skip, uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    int64_t *solution_mapping, uint64_t *partial_progress,
    uint64_t *partial_repair_offset, uint64_t *partial_mapping_blocks,
    AccessProfile *profile,
    uint64_t *iterations,
    uint32_t *hypotheses_written, bool *mapping_committed, AccessCarveState *state);
static inline AccessRecoveryResult access_reassembly_try_displaced_run(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t preferred_run_length,
    uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    uint64_t *partial_progress, uint64_t *partial_repair_offset,
    uint64_t *partial_mapping_blocks,
    AccessProfile *profile, uint64_t *iterations,
    uint32_t *hypotheses_written, bool *strong_hypothesis,
    bool *partial_has_file_local_support, bool *mapping_committed, AccessCarveState *state);
static inline void access_reassembly(ThreadWork *work,
                                     CarveInfo **candidate,
                                     uuid_string_t uuidp,
                                     uuid_string_t uuidc);

static inline uint16_t access_read_le16(const uint8_t *data) {
  return (uint16_t)((uint16_t)data[0] | ((uint16_t)data[1] << 8));
}

static inline uint32_t access_read_le32(const uint8_t *data) {
  return (uint32_t)data[0] | ((uint32_t)data[1] << 8)
         | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

static inline uint32_t access_read_be24(const uint8_t *data) {
  return ((uint32_t)data[0] << 16) | ((uint32_t)data[1] << 8)
         | (uint32_t)data[2];
}

static inline bool access_range_available(uint64_t length, uint64_t offset,
                                          uint64_t size) {
  return offset <= length && size <= length - offset;
}

static inline void access_layout_clear(AccessLayout *layout) {
  if (!layout) {
    return;
  }
  free(layout->used_pages);
  layout->used_pages = NULL;
}

// Parse the unencoded database header. Jet and ACE obscure selected header
// fields with a fixed mask; the per-database page encoding key is one of them.
//
static inline bool access_header_parse(const uint8_t *data, uint64_t length,
                                       AccessLayout *layout) {
  if (!data || !layout || length < ACCESS_HEADER_SIZE
      || memcmp(data, access_file_prefix, sizeof(access_file_prefix)) != 0) {
    return false;
  }

  const bool jet = memcmp(data + ACCESS_ENGINE_OFFSET, access_jet_engine,
                          ACCESS_ENGINE_SIZE) == 0;
  const bool ace = memcmp(data + ACCESS_ENGINE_OFFSET, access_ace_engine,
                          ACCESS_ENGINE_SIZE) == 0;

  if (!jet && !ace) {
    return false;
  }

  const uint32_t version = data[ACCESS_VERSION_OFFSET];

  if (!((jet && (version == 0 || version == 1))
        || (ace && (version == 2 || version == 3
                    || version == 5 || version == 6)))) {
    return false;
  }

  memset(layout, 0, sizeof(*layout));
  layout->version = version;
  layout->ace = ace;
  layout->page_size = version == 0 ? ACCESS_JET3_PAGE_SIZE
                                   : ACCESS_JET4_PAGE_SIZE;
  layout->encoding_key = access_read_le32(
      data + ACCESS_ENCODING_KEY_OFFSET) ^ ACCESS_ENCODING_KEY_MASK;
  layout->encoded = layout->encoding_key != 0;
  layout->unsupported_encoding = layout->encoded && version > 1;
  layout->profile = ace ? ACCESS_PROFILE_ACCDB : ACCESS_PROFILE_MDB;
  layout->failure_offset = ACCESS_HEADER_SIZE;
  layout->repair_offset = ACCESS_HEADER_SIZE;
  return true;
}

// Jet page encryption uses RC4 with the database key XORed with the logical
// page number. The key bytes are consumed in little-endian order.
//
static inline void access_rc4(uint8_t *data, uint64_t length,
                              uint32_t key) {
  uint8_t state[256];
  uint8_t key_bytes[4] = {
    (uint8_t)key,
    (uint8_t)(key >> 8),
    (uint8_t)(key >> 16),
    (uint8_t)(key >> 24)
  };

  for (uint32_t index = 0; index < 256; index++) {
    state[index] = (uint8_t)index;
  }

  uint32_t swap_index = 0;

  for (uint32_t index = 0; index < 256; index++) {
    swap_index = (swap_index + state[index] + key_bytes[index & 3]) & 0xff;
    const uint8_t saved = state[index];
    state[index] = state[swap_index];
    state[swap_index] = saved;
  }

  uint32_t left = 0;
  uint32_t right = 0;

  for (uint64_t offset = 0; offset < length; offset++) {
    left = (left + 1) & 0xff;
    right = (right + state[left]) & 0xff;
    const uint8_t saved = state[left];
    state[left] = state[right];
    state[right] = saved;
    data[offset] ^= state[(state[left] + state[right]) & 0xff];
  }
}

static inline bool access_copy_page(const uint8_t *data, uint64_t length,
                                    const AccessLayout *layout,
                                    uint32_t page_number, uint8_t *page) {
  if (!data || !layout || !page
      || page_number >= layout->available_pages) {
    return false;
  }
  const uint64_t offset = (uint64_t)page_number * layout->page_size;

  if (!access_range_available(length, offset, layout->page_size)) {
    return false;
  }
  memcpy(page, data + offset, layout->page_size);
  if (page_number != 0 && layout->encoded) {
    if (layout->unsupported_encoding) {
      return false;
    }
    access_rc4(page, layout->page_size,
               layout->encoding_key ^ page_number);
  }
  return true;
}

static inline bool access_page_pointer_valid(
    uint32_t page_number, const AccessLayout *layout, bool allow_zero) {
  if (allow_zero && page_number == 0) {
    return true;
  }
  return layout && layout->used_pages
         && page_number < layout->available_pages
         && layout->used_pages[page_number] != 0;
}

static inline bool access_data_page_valid(const uint8_t *page,
                                          const AccessLayout *layout) {
  const uint32_t row_count_offset = layout->version == 0 ? 8 : 12;
  const uint32_t row_offset = layout->version == 0 ? 10 : 14;
  const uint32_t row_count = access_read_le16(page + row_count_offset);
  const uint64_t directory_end = (uint64_t)row_offset
                                 + (uint64_t)row_count * 2;
  const uint32_t free_space = access_read_le16(page + 2);

  if (row_count > ACCESS_MAXIMUM_ROWS_PER_PAGE
      || directory_end > layout->page_size
      || free_space > layout->page_size) {
    return false;
  }

  const uint32_t owner = access_read_le32(page + 4);

  if (owner != ACCESS_LONG_VALUE_PAGE_MARKER
      && !access_page_pointer_valid(owner, layout, true)) {
    return false;
  }

  uint32_t previous_start = layout->page_size;

  for (uint32_t row = 0; row < row_count; row++) {
    const uint32_t row_start = access_read_le16(
        page + row_offset + (uint64_t)row * 2) & ACCESS_ROW_OFFSET_MASK;

    if (row_start < directory_end || row_start > previous_start) {
      return false;
    }
    previous_start = row_start;
  }
  return true;
}

static inline bool access_page_all_zero(const uint8_t *page,
                                        uint32_t page_size) {
  if (!page) {
    return false;
  }
  for (uint32_t offset = 0; offset < page_size; offset++) {
    if (page[offset] != 0) {
      return false;
    }
  }
  return true;
}

static inline bool access_page_valid(const uint8_t *page,
                                     const AccessLayout *layout) {
  if (!page || !layout || layout->page_size < 32) {
    return false;
  }

  if (page[0] == ACCESS_PAGE_INVALID) {
    return access_page_all_zero(page, layout->page_size);
  }

  const uint8_t page_type = page[0] & UINT8_C(0x07);

  if ((page[0] & UINT8_C(0xf8)) != 0
      && (page[0] & UINT8_C(0xf8)) != UINT8_C(0x08)) {
    return false;
  }
  if (page[1] != 1) {
    return false;
  }
  if (page_type == ACCESS_PAGE_DATA) {
    return access_data_page_valid(page, layout);
  }
  if (page_type == ACCESS_PAGE_TABLE_DEFINITION) {
    return access_page_pointer_valid(access_read_le32(page + 4), layout,
                                     true);
  }
  if (page_type == ACCESS_PAGE_USAGE_MAP) {
    return true;
  }
  if (page_type == ACCESS_PAGE_INDEX_NODE
      || page_type == ACCESS_PAGE_INDEX_LEAF) {
    const uint32_t prev_offset = layout->version == 0 ? 8 : 12;
    const uint32_t next_offset = layout->version == 0 ? 12 : 16;
    const uint32_t child_offset = layout->version == 0 ? 16 : 20;
    const uint32_t prefix_offset = layout->version == 0 ? 20 : 24;

    return access_read_le16(page + 2) <= layout->page_size
           && access_page_pointer_valid(access_read_le32(page + 4), layout,
                                     false)
           && access_page_pointer_valid(access_read_le32(page + prev_offset),
                                        layout, true)
           && access_page_pointer_valid(access_read_le32(page + next_offset),
                                        layout, true)
           && access_page_pointer_valid(access_read_le32(page + child_offset),
                                        layout, true)
           && access_read_le16(page + prefix_offset) <= layout->page_size;
  }
  return false;
}

// Every leaf-index entry ends with a three-byte data page number and a
// one-byte row number. Resolve those references against the candidate so an
// index page cannot authenticate unrelated data borrowed from another file.
//
static inline bool access_index_leaf_references_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint32_t owner, const uint8_t *leaf, uint8_t *target) {
  if (!data || !layout || !leaf || !target) {
    return false;
  }
  const uint32_t mask_start = layout->version == 0 ? 0x16 : 0x1b;
  const uint32_t entry_base = layout->version == 0 ? 0xf8 : 0x1e0;
  uint32_t entry_start = entry_base;

  for (uint32_t relative = 1;
       relative <= layout->page_size - entry_base; relative++) {
    const uint32_t mask_byte = mask_start + relative / 8;
    const uint32_t mask_bit = relative & 7;

    if (mask_byte >= entry_base
        || (leaf[mask_byte] & (UINT8_C(1) << mask_bit)) == 0) {
      continue;
    }
    const uint32_t entry_end = entry_base + relative;

    if (entry_end < entry_start + 4 || entry_end > layout->page_size) {
      return false;
    }
    const uint32_t data_page = access_read_be24(leaf + entry_end - 4);
    const uint32_t row_number = leaf[entry_end - 1];

    if (!access_copy_page(data, length, layout, data_page, target)
        || (target[0] & UINT8_C(0x07)) != ACCESS_PAGE_DATA
        || access_read_le32(target + 4) != owner) {
      layout->repair_offset = (uint64_t)data_page * layout->page_size;
      return false;
    }
    const uint32_t row_count_offset = layout->version == 0 ? 8 : 12;

    if (row_number >= access_read_le16(target + row_count_offset)) {
      layout->repair_offset = (uint64_t)data_page * layout->page_size;
      return false;
    }
    entry_start = entry_end;
  }
  return true;
}

static inline bool access_page_relationship_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint32_t page_number, const uint8_t *page, uint8_t *target) {
  if (!data || !layout || !page || !target) {
    return false;
  }

  const uint8_t page_type = page[0] & UINT8_C(0x07);
  const uint32_t owner = access_read_le32(page + 4);

  if (page_type == ACCESS_PAGE_DATA
      && owner != 0 && owner != ACCESS_LONG_VALUE_PAGE_MARKER) {
    if (!access_copy_page(data, length, layout, owner, target)
        || (target[0] & UINT8_C(0x07))
               != ACCESS_PAGE_TABLE_DEFINITION) {
      layout->failure_offset =
          (uint64_t)page_number * layout->page_size;
      layout->repair_offset = (uint64_t)owner * layout->page_size;
      return false;
    }
  }
  else if (page_type == ACCESS_PAGE_TABLE_DEFINITION && owner != 0) {
    if (!access_copy_page(data, length, layout, owner, target)
        || (target[0] & UINT8_C(0x07))
               != ACCESS_PAGE_TABLE_DEFINITION) {
      layout->failure_offset =
          (uint64_t)page_number * layout->page_size;
      layout->repair_offset = (uint64_t)owner * layout->page_size;
      return false;
    }
  }
  else if (page_type == ACCESS_PAGE_INDEX_NODE
           || page_type == ACCESS_PAGE_INDEX_LEAF) {
    if (!access_copy_page(data, length, layout, owner, target)
        || (target[0] & UINT8_C(0x07))
               != ACCESS_PAGE_TABLE_DEFINITION) {
      layout->failure_offset =
          (uint64_t)page_number * layout->page_size;
      layout->repair_offset = (uint64_t)owner * layout->page_size;
      return false;
    }

    const uint32_t prev_offset = layout->version == 0 ? 8 : 12;
    const uint32_t next_offset = layout->version == 0 ? 12 : 16;
    const uint32_t child_offset = layout->version == 0 ? 16 : 20;
    const uint32_t previous = access_read_le32(page + prev_offset);
    const uint32_t next = access_read_le32(page + next_offset);
    const uint32_t child = access_read_le32(page + child_offset);

    if (previous != 0
        && (!access_copy_page(data, length, layout, previous, target)
            || ((target[0] & UINT8_C(0x07)) != ACCESS_PAGE_INDEX_NODE
                && (target[0] & UINT8_C(0x07))
                       != ACCESS_PAGE_INDEX_LEAF)
            || access_read_le32(target + next_offset) != page_number)) {
      layout->failure_offset =
          (uint64_t)page_number * layout->page_size;
      layout->repair_offset = (uint64_t)previous * layout->page_size;
      return false;
    }
    if (next != 0
        && (!access_copy_page(data, length, layout, next, target)
            || ((target[0] & UINT8_C(0x07)) != ACCESS_PAGE_INDEX_NODE
                && (target[0] & UINT8_C(0x07))
                       != ACCESS_PAGE_INDEX_LEAF)
            || access_read_le32(target + prev_offset) != page_number)) {
      layout->failure_offset =
          (uint64_t)page_number * layout->page_size;
      layout->repair_offset = (uint64_t)next * layout->page_size;
      return false;
    }
    if (child != 0
        && (!access_copy_page(data, length, layout, child, target)
            || ((target[0] & UINT8_C(0x07)) != ACCESS_PAGE_INDEX_NODE
                && (target[0] & UINT8_C(0x07))
                       != ACCESS_PAGE_INDEX_LEAF))) {
      layout->failure_offset =
          (uint64_t)page_number * layout->page_size;
      layout->repair_offset = (uint64_t)child * layout->page_size;
      return false;
    }
    if (page_type == ACCESS_PAGE_INDEX_LEAF) {
      layout->repair_offset =
          (uint64_t)page_number * layout->page_size;
    }
    if (page_type == ACCESS_PAGE_INDEX_LEAF
        && !access_index_leaf_references_valid(
               data, length, layout, owner, page, target)) {
      layout->failure_offset =
          (uint64_t)page_number * layout->page_size;
      return false;
    }
  }
  return true;
}

// Cross-check page relationships after individual page validation. These
// links distinguish pages belonging to one database from structurally valid
// pages borrowed from another Jet or ACE file.
//
static inline bool access_page_relationships_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint8_t *page) {
  if (!data || !layout || !page || !layout->used_pages) {
    return false;
  }
  uint8_t *target = (uint8_t *)malloc(layout->page_size);

  check_memory_allocation(target, __LINE__, __FILE__,
                          "Access relationship target page");

  for (uint32_t page_number = 2;
       page_number <= layout->highest_used_page; page_number++) {
    if (!layout->used_pages[page_number]) {
      continue;
    }
    if (!access_copy_page(data, length, layout, page_number, page)) {
      layout->failure_offset = (uint64_t)page_number * layout->page_size;
      layout->repair_offset = layout->failure_offset;
      free(target);
      return false;
    }
    if (!access_page_relationship_valid(
            data, length, layout, page_number, page, target)) {
      free(target);
      return false;
    }
  }
  free(target);
  return true;
}

// Free database pages can retain stale rows and page links, so they cannot be
// held to the allocated-page checks above. Their page headers still provide a
// conservative way to retain contiguous allocation slack at the physical tail.
//
static inline bool access_page_plausible(const uint8_t *page,
                                         const AccessLayout *layout) {
  if (!page || !layout || layout->page_size < 32) {
    return false;
  }
  if (page[0] == ACCESS_PAGE_INVALID) {
    return access_page_all_zero(page, layout->page_size);
  }

  const uint8_t page_type = page[0] & UINT8_C(0x07);
  const uint8_t page_flags = page[0] & UINT8_C(0xf8);

  return (page_type >= ACCESS_PAGE_DATA
          && page_type <= ACCESS_PAGE_USAGE_MAP
          && (page_flags == 0 || page_flags == UINT8_C(0x08))
          && page[1] == 1
          && access_read_le16(page + 2) <= layout->page_size)
         || (page[0] == UINT8_C(0x08) && page[1] == 1
             && access_read_le16(page + 2) <= layout->page_size);
}

static inline void access_extend_contiguous_extent(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint8_t *scratch) {
  if (!data || !layout || !scratch || !layout->used_pages) {
    return;
  }

  uint32_t last_nonzero_page = layout->highest_used_page;

  for (uint32_t page_number = layout->highest_used_page + 1;
       page_number < layout->available_pages; page_number++) {
    if (!access_copy_page(data, length, layout, page_number, scratch)
        || !access_page_plausible(scratch, layout)) {
      break;
    }
    if (!access_page_all_zero(scratch, layout->page_size)) {
      last_nonzero_page = page_number;
    }
  }

  const uint64_t contiguous_extent =
      ((uint64_t)last_nonzero_page + 1) * layout->page_size;

  if (contiguous_extent > layout->inferred_size) {
    layout->inferred_size = contiguous_extent;
  }
}

static inline bool access_contains_utf16le(const uint8_t *data,
                                           uint64_t length,
                                           const char *text) {
  if (!data || !text) {
    return false;
  }
  const uint64_t text_length = strlen(text);

  if (text_length == 0 || text_length > length / 2) {
    return false;
  }
  for (uint64_t offset = 0; offset + text_length * 2 <= length; offset++) {
    bool matches = true;

    for (uint64_t index = 0; index < text_length; index++) {
      if (data[offset + index * 2] != (uint8_t)text[index]
          || data[offset + index * 2 + 1] != 0) {
        matches = false;
        break;
      }
    }
    if (matches) {
      return true;
    }
  }
  return false;
}

static inline void access_note_semantics(const uint8_t *page,
                                         const AccessLayout *layout,
                                         uint32_t *project_evidence) {
  if (!page || !layout || !project_evidence) {
    return;
  }
  if (access_contains_utf16le(page, layout->page_size, "MSP_PROJECTS")) {
    *project_evidence |= UINT32_C(1) << 0;
  }
  if (access_contains_utf16le(page, layout->page_size, "MSP_TASKS")) {
    *project_evidence |= UINT32_C(1) << 1;
  }
  if (access_contains_utf16le(page, layout->page_size, "MSP_RESOURCES")) {
    *project_evidence |= UINT32_C(1) << 2;
  }
  if (access_contains_utf16le(page, layout->page_size,
                              "Project_Information")) {
    *project_evidence |= UINT32_C(1) << 3;
  }
  if (access_contains_utf16le(page, layout->page_size,
                              "Task_Information")) {
    *project_evidence |= UINT32_C(1) << 4;
  }
  if (access_contains_utf16le(page, layout->page_size,
                              "Resource_Information")) {
    *project_evidence |= UINT32_C(1) << 5;
  }
}

static inline bool access_inline_global_map(const uint8_t *row,
                                            uint64_t row_length,
                                            AccessLayout *layout) {
  if (!row || !layout || row_length < 6
      || row[0] != ACCESS_MAP_INLINE) {
    return false;
  }
  const uint32_t start_page = access_read_le32(row + 1);
  const uint64_t map_bits = (row_length - 5) * 8;

  for (uint64_t bit = 0; bit < map_bits; bit++) {
    const uint64_t page_number = (uint64_t)start_page + bit;

    if ((row[5 + bit / 8] & (UINT8_C(1) << (bit & 7))) != 0) {
      continue;
    }
    if (page_number >= UINT32_MAX) {
      layout->required_pages = UINT32_MAX;
      continue;
    }
    if (page_number + 1 > layout->required_pages) {
      layout->required_pages = (uint32_t)(page_number + 1);
    }
    if (page_number >= layout->available_pages) {
      continue;
    }
    layout->used_pages[page_number] = 1;
    if (page_number > layout->highest_used_page) {
      layout->highest_used_page = (uint32_t)page_number;
    }
  }
  return true;
}

static inline bool access_reference_global_map(
    const uint8_t *data, uint64_t length, const uint8_t *row,
    uint64_t row_length, AccessLayout *layout, uint8_t *scratch) {
  if (!data || !row || !layout || !scratch || row_length < 5
      || row[0] != ACCESS_MAP_REFERENCE) {
    return false;
  }
  const uint64_t pointer_count = (row_length - 1) / 4;
  const uint64_t bits_per_page = (layout->page_size - 4) * 8;

  for (uint64_t pointer_index = 0; pointer_index < pointer_count;
       pointer_index++) {
    const uint32_t map_page = access_read_le32(
        row + 1 + pointer_index * 4);

    if ((int32_t)map_page <= 0) {
      continue;
    }
    if (map_page + 1 > layout->required_pages) {
      layout->required_pages = map_page + 1;
    }
    if (map_page >= layout->available_pages) {
      continue;
    }
    if (!access_copy_page(data, length, layout, map_page, scratch)
        || scratch[0] != ACCESS_PAGE_USAGE_MAP || scratch[1] != 1) {
      layout->failure_offset = (uint64_t)map_page * layout->page_size;
      layout->repair_offset = layout->failure_offset;
      return false;
    }
    layout->used_pages[map_page] = 1;
    if (map_page > layout->highest_used_page) {
      layout->highest_used_page = map_page;
    }

    for (uint64_t bit = 0; bit < bits_per_page; bit++) {
      const uint64_t page_number = pointer_index * bits_per_page + bit;

      if ((scratch[4 + bit / 8]
           & (UINT8_C(1) << (bit & 7))) != 0) {
        continue;
      }
      if (page_number + 1 > layout->required_pages) {
        layout->required_pages = (uint32_t)(page_number + 1);
      }
      if (page_number >= layout->available_pages) {
        continue;
      }
      layout->used_pages[page_number] = 1;
      if (page_number > layout->highest_used_page) {
        layout->highest_used_page = (uint32_t)page_number;
      }
    }
  }
  return true;
}

static inline bool access_parse_global_map(const uint8_t *data,
                                           uint64_t length,
                                           AccessLayout *layout,
                                           uint8_t *scratch) {
  if (!access_copy_page(data, length, layout, 1, scratch)
      || scratch[0] != ACCESS_PAGE_DATA || scratch[1] != 1) {
    layout->failure_offset = layout->page_size;
    layout->repair_offset = layout->failure_offset;
    return false;
  }

  const uint32_t row_count_offset = layout->version == 0 ? 8 : 12;
  const uint32_t row_offset = layout->version == 0 ? 10 : 14;
  const uint32_t row_count = access_read_le16(scratch + row_count_offset);

  if (row_count == 0 || row_count > ACCESS_MAXIMUM_ROWS_PER_PAGE
      || (uint64_t)row_offset + (uint64_t)row_count * 2
             > layout->page_size) {
    layout->failure_offset = layout->page_size + row_count_offset;
    layout->repair_offset = layout->page_size;
    return false;
  }

  const uint32_t row_start = access_read_le16(
      scratch + row_offset) & ACCESS_ROW_OFFSET_MASK;

  if (row_start < row_offset + row_count * 2
      || row_start >= layout->page_size) {
    layout->failure_offset = layout->page_size + row_offset;
    layout->repair_offset = layout->page_size;
    return false;
  }
  const uint8_t *row = scratch + row_start;
  const uint64_t row_length = layout->page_size - row_start;

  if (row[0] == ACCESS_MAP_INLINE) {
    return access_inline_global_map(row, row_length, layout);
  }
  if (row[0] == ACCESS_MAP_REFERENCE) {
    uint8_t *map_page = (uint8_t *)malloc(layout->page_size);

    check_memory_allocation(map_page, __LINE__, __FILE__,
                            "Access usage map page");
    const bool valid = access_reference_global_map(
        data, length, row, row_length, layout, map_page);
    free(map_page);
    return valid;
  }
  layout->failure_offset = layout->page_size + row_start;
  layout->repair_offset = layout->page_size;
  return false;
}

// The global usage map identifies every allocated page needed to open the
// database. Free pages after the highest allocated page are allocation slack,
// not recoverable file content once filesystem metadata is unavailable.
//
static inline bool access_parse(const uint8_t *data, uint64_t length,
                                AccessLayout *layout) {
  if (!layout) {
    return false;
  }
  memset(layout, 0, sizeof(*layout));
  if (!access_header_parse(data, length, layout)) {
    return false;
  }
  if (layout->unsupported_encoding) {
    layout->failure_offset = layout->page_size;
    layout->repair_offset = layout->failure_offset;
    return false;
  }
  if (length < (uint64_t)layout->page_size * 2
      || length > ACCESS_MAXIMUM_DATABASE_SIZE) {
    layout->failure_offset = length;
    layout->repair_offset = layout->failure_offset;
    return false;
  }

  const uint64_t available_pages = length / layout->page_size;

  if (available_pages < 2 || available_pages > UINT32_MAX) {
    layout->failure_offset = length;
    layout->repair_offset = layout->failure_offset;
    return false;
  }
  layout->available_pages = (uint32_t)available_pages;
  layout->used_pages = (uint8_t *)calloc(layout->available_pages, 1);
  check_memory_allocation(layout->used_pages, __LINE__, __FILE__,
                          "Access used page map");
  layout->used_pages[0] = 1;
  layout->used_pages[1] = 1;
  layout->required_pages = 2;
  layout->highest_used_page = 1;

  uint8_t *scratch = (uint8_t *)malloc(layout->page_size);
  check_memory_allocation(scratch, __LINE__, __FILE__,
                          "Access page scratch");

  if (!access_parse_global_map(data, length, layout, scratch)) {
    free(scratch);
    return false;
  }
  layout->inferred_size = (uint64_t)layout->required_pages
                          * layout->page_size;

  uint32_t project_evidence = 0;

  for (uint32_t page_number = 1;
       page_number <= layout->highest_used_page; page_number++) {
    if (!layout->used_pages[page_number]) {
      continue;
    }
    if (!access_copy_page(data, length, layout, page_number, scratch)
        || !access_page_valid(scratch, layout)) {
      layout->failure_offset = (uint64_t)page_number * layout->page_size;
      layout->repair_offset = layout->failure_offset;
      free(scratch);
      return false;
    }
    access_note_semantics(scratch, layout, &project_evidence);
  }
  if (layout->required_pages > layout->available_pages) {
    layout->failure_offset = (uint64_t)layout->available_pages
                             * layout->page_size;
    layout->repair_offset = layout->failure_offset;
    free(scratch);
    return false;
  }
  if (!access_page_relationships_valid(data, length, layout, scratch)) {
    free(scratch);
    return false;
  }
  access_extend_contiguous_extent(data, length, layout, scratch);
  free(scratch);
  const uint32_t modern_project_evidence = project_evidence & UINT32_C(0x07);
  const uint32_t legacy_project_evidence =
      (project_evidence >> 3) & UINT32_C(0x07);

  if ((modern_project_evidence
       & (modern_project_evidence - UINT32_C(1))) != 0
      || (legacy_project_evidence
          & (legacy_project_evidence - UINT32_C(1))) != 0) {
    layout->profile = ACCESS_PROFILE_MPD;
  }
  layout->failure_offset = layout->inferred_size;
  layout->repair_offset = layout->inferred_size;
  return true;
}

static inline char *access_header_discovery(
    char *base, uint64_t offset, uint64_t remaining, char **matchpos,
    uint32_t *matchlen, uint32_t blocksize) {
  (void)blocksize;
  if (!base || !matchpos || !matchlen) {
    return NULL;
  }
  *matchpos = NULL;
  *matchlen = 20;
  const uint8_t *region = (const uint8_t *)base + offset;
  uint64_t searched = 0;

  while (searched + 20 <= remaining) {
    const uint8_t *candidate = memchr(region + searched, 0,
                                      (size_t)(remaining - searched - 19));

    if (!candidate) {
      break;
    }
    const uint64_t position = (uint64_t)(candidate - region);
    AccessLayout layout;

    if (access_header_parse(candidate, remaining - position, &layout)) {
      *matchpos = (char *)candidate;
      return NULL;
    }
    searched = position + 1;
  }
  return NULL;
}

static inline char *access_no_header_discovery(
    char *base, uint64_t offset, uint64_t remaining, char **matchpos,
    uint32_t *matchlen, uint32_t blocksize) {
  (void)base;
  (void)offset;
  (void)remaining;
  (void)blocksize;
  if (matchpos) {
    *matchpos = NULL;
  }
  if (matchlen) {
    *matchlen = 0;
  }
  return NULL;
}

static inline uint32_t access_block_validate(
    char *data, uint64_t length, BlockValidationDecision *decision,
    uint64_t *validates_to, uint32_t needleidx, uint32_t blocksize,
    void *blockhashkey) {
  (void)blockhashkey;
  (void)blocksize;
  if (!data || !decision || !validates_to || length == 0) {
    return needleidx;
  }
  *validates_to = length - 1;
  if (*decision == BLOCK_CONFIDENCE_INVALID) {
    *decision = BLOCK_CONFIDENCE_LOW;
  }
  if (scalpel_state.no_defrag) {
    return needleidx;
  }

  AccessLayout layout;

  if (access_header_parse((const uint8_t *)data, length, &layout)) {
    *decision = BLOCK_CONFIDENCE_VALID;
    return needleidx;
  }

  uint32_t evidence = 0;
  // Jet pages are 2048 bytes and ACE pages are 4096 bytes. Scan at the smaller
  // alignment and accept either page limit so isolated sub-page Scalpel blocks
  // can recognize an ACE header without having the database header in hand.
  const uint32_t stride = ACCESS_JET3_PAGE_SIZE;

  for (uint64_t offset = 0; offset + 32 <= length; offset += stride) {
    const uint8_t *page = (const uint8_t *)data + offset;

    const uint8_t page_type = page[0] & UINT8_C(0x07);

    const bool typed_page = page_type >= ACCESS_PAGE_DATA
        && page_type <= ACCESS_PAGE_USAGE_MAP
        && ((page[0] & UINT8_C(0xf8)) == 0
            || (page[0] & UINT8_C(0xf8)) == UINT8_C(0x08));
    const bool opaque_page = page[0] == UINT8_C(0x08);
    // Jet3 table definitions store "VC" here, not Jet4's free-space count.
    const bool jet3_table = page_type == ACCESS_PAGE_TABLE_DEFINITION
        && page[2] == 'V' && page[3] == 'C';

    if ((typed_page || opaque_page) && page[1] == 1
        && (jet3_table
            || access_read_le16(page + 2) <= ACCESS_JET4_PAGE_SIZE)) {
      evidence++;
    }
  }
  if (evidence != 0 && *decision < ACCESS_BLOCK_CONFIDENCE) {
    *decision = (BlockValidationDecision)ACCESS_BLOCK_CONFIDENCE;
  }
  return needleidx;
}

static inline void access_file_validate(char *data, uint64_t length,
                                        bool *validates,
                                        uint64_t *validates_to,
                                        bool *promising,
                                        uint32_t needleidx,
                                        uint32_t blocksize,
                                        void *carvehashkey) {
  (void)needleidx;
  (void)carvehashkey;
  if (!validates || !validates_to || !promising) {
    return;
  }
  *validates = false;
  *validates_to = 0;
  *promising = false;

  AccessLayout layout;

  if (!access_header_parse((const uint8_t *)data, length, &layout)) {
    return;
  }
  const bool valid = access_parse((const uint8_t *)data, length, &layout);

  if (valid) {
    *validates_to = layout.inferred_size - 1;
    // Jet and ACE allocation structures do not authenticate opaque row data
    // or free-page contents. Accept the complete structure under an explicit
    // contiguous-only assumption; otherwise retain it for independent review.
    if (scalpel_state.no_defrag) {
      *validates = true;
    }
    else {
      *promising = true;
    }
  }
  else {
    *promising = true;
    if (blocksize != 0 && layout.failure_offset >= blocksize) {
      *validates_to = (layout.failure_offset / blocksize) * blocksize - 1;
    }
    else {
      *validates_to = 19;
    }
    if (*validates_to >= length) {
      *validates_to = length - 1;
    }
  }
  access_layout_clear(&layout);
}

static inline const char *access_profile_filetype(AccessProfile profile) {
  switch (profile) {
  case ACCESS_PROFILE_MDB:
    return "mdb";
  case ACCESS_PROFILE_ACCDB:
    return "accdb";
  case ACCESS_PROFILE_MPD:
    return "mpd";
  case ACCESS_PROFILE_UNKNOWN:
  default:
    return "access";
  }
}

static inline void access_assign_candidate_profile(CarveInfo *candidate,
                                                   AccessProfile profile) {
  if (!candidate) {
    return;
  }
  const char *filetype = access_profile_filetype(profile);

  if (strcmp(filetype, "access") == 0) {
    return;
  }
  for (uint32_t index = 0; index < scalpel_state.num_specs; index++) {
    if (strcmp(scalpel_state.search_specs[index].FILETYPE, filetype) == 0) {
      candidate->needleidx = (int32_t)index;
      candidate->filetype = scalpel_state.search_specs[index].FILETYPE;
      return;
    }
  }
}

static inline void access_candidate_classify(CarveInfo *candidate,
                                             bool *validates,
                                             uint64_t *validates_to,
                                             bool *promising) {
  (void)validates_to;
  (void)promising;
  if (!candidate || !candidate->b || !validates || !*validates) {
    return;
  }

  AccessLayout layout;
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(
      candidate->b);
  const uint64_t length = blockvector_get_data_length(candidate->b);

  if (access_parse(data, length, &layout)) {
    access_assign_candidate_profile(candidate, layout.profile);
  }
  access_layout_clear(&layout);
}

static inline bool access_candidate_is_contiguous(
    const CarveInfo *candidate) {
  if (!candidate || !candidate->b) {
    return false;
  }

  const uint64_t blocks = blockvector_get_num_blocks(candidate->b);

  if (blocks < 2) {
    return true;
  }
  const int64_t first = blockvector_get_actual_blocknumber(candidate->b, 0);

  if (first < 0) {
    return false;
  }
  for (uint64_t slot = 1; slot < blocks; slot++) {
    if (blockvector_get_actual_blocknumber(candidate->b, slot)
        != first + (int64_t)slot) {
      return false;
    }
  }
  return true;
}

// Keep whole-image reconstruction searches responsive to queue shutdown and
// checkpoint requests without exposing partially tested mappings.
//
static inline bool access_reassembly_poll(ThreadWork *work,
                                          CarveInfo **candidate,
                                          uuid_string_t uuidp,
                                          uuid_string_t uuidc,
                                          uint64_t *iterations, AccessCarveState *state) {
  if (!work || !candidate || !*candidate || !iterations) {
    return true;
  }
  (*iterations)++;
  const bool return_to_idle = atomic_load_explicit(
      &REASS_RETURN_TO_IDLE, memory_order_acquire);

  if (!return_to_idle
      && *iterations % ACCESS_REASSEMBLY_POLL_INTERVAL != 0) {
    return false;
  }
  if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
    return true;
  }
  if (return_to_idle) {
    access_search_save(*candidate, state);
    if (reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
      return true;
    }
  }
  return false;
}

// Confirm that a physical run is still available and does not reuse a block
// already present in the retained prefix or in another run in the trial.
//
static inline bool access_reassembly_range_available(
    const CarveInfo *candidate, int64_t first, uint64_t count,
    uint64_t protected_prefix_blocks,
    int64_t excluded_first, uint64_t excluded_count) {
  if (!candidate || !candidate->b || first < 0) {
    return false;
  }
  if (count == 0) {
    return true;
  }
  const uint64_t image_blocks =
      filemirror_apparent_blocks(scalpel_state.filemirror);
  const uint64_t start = (uint64_t)first;

  if (start >= image_blocks || count > image_blocks - start) {
    return false;
  }
  if (excluded_first >= 0 && excluded_count != 0) {
    const uint64_t excluded_start = (uint64_t)excluded_first;
    const uint64_t end = start + count;
    const uint64_t excluded_end = excluded_start + excluded_count;

    if (start < excluded_end && excluded_start < end) {
      return false;
    }
  }
  const uint64_t candidate_blocks =
      blockvector_get_num_blocks(candidate->b);

  if (protected_prefix_blocks > candidate_blocks) {
    protected_prefix_blocks = candidate_blocks;
  }
  for (uint64_t offset = 0; offset < count; offset++) {
    const int64_t apparent = first + (int64_t)offset;
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);

    if (actual < 0
        || filemirror_actual_block_covered(
               scalpel_state.filemirror, actual)) {
      return false;
    }
    for (uint64_t slot = 0; slot < protected_prefix_blocks; slot++) {
      if (blockvector_get_apparent_blocknumber(candidate->b, slot)
          == apparent) {
        return false;
      }
    }
  }
  return true;
}

// A relocated extent is stronger when the blocks immediately outside it do
// not look like a continuation of the same file type. This is ranking evidence,
// not an exclusion rule; low-confidence blocks remain eligible inside a run.
//
static inline bool access_reassembly_boundary_separated(
    const CarveInfo *candidate, int64_t apparent) {
  if (!candidate || apparent < 0
      || (uint64_t)apparent
             >= filemirror_apparent_blocks(scalpel_state.filemirror)) {
    return true;
  }
  const int64_t actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror, apparent);

  if (actual < 0
      || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
    return true;
  }
  return filemirror_get_blocktype(
             scalpel_state.filemirror, actual, candidate->needleidx)
         < ACCESS_BLOCK_CONFIDENCE;
}

// Rank a run by its weakest block. Low-confidence blocks remain eligible, but
// a complete reconstruction supported by format evidence is preferred over an
// otherwise equal reconstruction assembled from structurally opaque blocks.
//
static inline BlockValidationDecision access_reassembly_run_confidence(
    const CarveInfo *candidate, int64_t first, uint64_t count) {
  if (!candidate || first < 0 || count == 0) {
    return BLOCK_CONFIDENCE_INVALID;
  }
  BlockValidationDecision confidence = BLOCK_CONFIDENCE_VALID;

  for (uint64_t offset = 0; offset < count; offset++) {
    const int64_t apparent = first + (int64_t)offset;
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);

    if (actual < 0) {
      return BLOCK_CONFIDENCE_INVALID;
    }
    const BlockValidationDecision block_confidence =
        filemirror_get_blocktype(
            scalpel_state.filemirror, actual, candidate->needleidx);

    if (block_confidence < confidence) {
      confidence = block_confidence;
    }
  }
  return confidence;
}

static inline int64_t access_reassembly_run_reservations(
    int64_t first, uint64_t count) {
  if (!scalpel_state.reservations || first < 0 || count == 0) {
    return 0;
  }
  int64_t total = 0;

  for (uint64_t offset = 0; offset < count; offset++) {
    if (offset > (uint64_t)(INT64_MAX - first)) {
      return INT64_MAX;
    }
    const int64_t apparent = first + (int64_t)offset;
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);
    const int64_t reserved = actual < 0 ? 0
        : filemirror_actual_block_reserved(
              scalpel_state.filemirror, actual);

    if (reserved > 0) {
      if (total > INT64_MAX - reserved) {
        return INT64_MAX;
      }
      total += reserved;
    }
  }
  return total;
}

static inline int access_reassembly_compare_run_rank(
    const AccessRunRank *first, const AccessRunRank *second) {
  if (!first || !second) {
    return 0;
  }
  if (first->confidence != second->confidence) {
    return first->confidence > second->confidence ? 1 : -1;
  }
  if (first->boundary_score != second->boundary_score) {
    return first->boundary_score > second->boundary_score ? 1 : -1;
  }
  if (first->structure_score != second->structure_score) {
    return first->structure_score > second->structure_score ? 1 : -1;
  }
  if (first->reservations != second->reservations) {
    return first->reservations < second->reservations ? 1 : -1;
  }
  return 0;
}

// Zero and confidence runs are unambiguous placement evidence only when their
// logical extent covers complete Access pages. Smaller Scalpel blocks can be
// zero or structurally opaque inside an otherwise valid database page.
//
static inline bool access_reassembly_span_covers_complete_pages(
    uint64_t first_block, uint64_t count, uint32_t page_size) {
  const uint64_t blocksize = scalpel_state.blocksize;

  if (blocksize == 0 || page_size == 0 || count == 0
      || first_block > UINT64_MAX / blocksize
      || count > UINT64_MAX / blocksize) {
    return false;
  }
  const uint64_t first_byte = first_block * blocksize;
  const uint64_t span_bytes = count * blocksize;

  return first_byte % page_size == 0 && span_bytes % page_size == 0;
}

// Reassembly needs the complete allocation map before all database pages have
// been reconstructed. The map is stored near the header and can therefore be
// decoded independently of the later pages that caused parser failure.
//
static inline bool access_reassembly_build_usage_layout(
    const uint8_t *data, uint64_t length, AccessLayout *layout) {
  if (!layout) {
    return false;
  }
  memset(layout, 0, sizeof(*layout));
  if (!access_header_parse(data, length, layout)
      || layout->unsupported_encoding || layout->page_size == 0) {
    return false;
  }
  const uint64_t available_pages = length / layout->page_size;

  if (available_pages < 2 || available_pages > UINT32_MAX) {
    return false;
  }
  layout->available_pages = (uint32_t)available_pages;
  layout->used_pages = (uint8_t *)calloc(layout->available_pages, 1);
  check_memory_allocation(layout->used_pages, __LINE__, __FILE__,
                          "Access reassembly usage map");
  layout->used_pages[0] = 1;
  layout->used_pages[1] = 1;
  layout->required_pages = 2;
  layout->highest_used_page = 1;

  uint8_t scratch[ACCESS_JET4_PAGE_SIZE];

  if (!access_parse_global_map(data, length, layout, scratch)) {
    access_layout_clear(layout);
    return false;
  }
  return true;
}

static inline bool access_reassembly_span_contains_allocated_page(
    uint64_t first_block, uint64_t count, const AccessLayout *layout) {
  if (!layout || !layout->used_pages
      || !access_reassembly_span_covers_complete_pages(
             first_block, count, layout->page_size)) {
    return false;
  }
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t first_page = first_block * blocksize / layout->page_size;
  const uint64_t page_count = count * blocksize / layout->page_size;

  if (first_page > layout->available_pages
      || page_count > layout->available_pages - first_page) {
    return false;
  }
  for (uint64_t page = first_page;
       page < first_page + page_count; page++) {
    if (layout->used_pages[page] != 0) {
      return true;
    }
  }
  return false;
}

// Copy a physical run into its proposed logical position in a complete trial
// image. Short terminal image blocks are zero padded just as blockvectors are.
//
static inline bool access_reassembly_copy_run(
    uint8_t *data, uint64_t data_length, uint64_t destination_slot,
    int64_t source_first, uint64_t count) {
  if (!data || source_first < 0 || scalpel_state.blocksize == 0) {
    return false;
  }
  const uint64_t blocksize = scalpel_state.blocksize;

  for (uint64_t offset = 0; offset < count; offset++) {
    if (destination_slot + offset > UINT64_MAX / blocksize) {
      return false;
    }
    const uint64_t destination = (destination_slot + offset) * blocksize;

    if (destination >= data_length) {
      return false;
    }
    const int64_t apparent = source_first + (int64_t)offset;
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);
    uint64_t source_length = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, actual, &source_length);
    const uint64_t destination_length =
        data_length - destination < blocksize
            ? data_length - destination : blocksize;

    if (!source || source_length == 0) {
      return false;
    }
    const uint64_t copy_length = source_length < destination_length
                                     ? source_length : destination_length;

    memcpy(data + destination, source, (size_t)copy_length);
    if (copy_length < destination_length) {
      memset(data + destination + copy_length, 0,
             (size_t)(destination_length - copy_length));
    }
  }
  return true;
}

// Rank a proposed run using page structure even when the database allocation
// map marks the corresponding logical pages free. Full LVAL continuation pages
// carry the next logical page number, which is stronger placement evidence than
// a generic page header. A mismatch lowers rank but never excludes the run.
//
static inline uint32_t access_reassembly_run_structure_score(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint64_t first_byte, uint64_t range_length, uint8_t *scratch) {
  if (!data || !layout || !scratch || layout->page_size == 0
      || range_length == 0 || first_byte >= length) {
    return 0;
  }
  const uint64_t available = length - first_byte;
  const uint64_t checked_length = range_length < available
                                      ? range_length : available;
  const uint64_t last_byte = first_byte + checked_length - 1;
  const uint64_t first_page = first_byte / layout->page_size;
  const uint64_t last_page = last_byte / layout->page_size;
  uint32_t run_score = UINT32_MAX;

  for (uint64_t page = first_page; page <= last_page; page++) {
    if (page >= layout->available_pages
        || !access_copy_page(
               data, length, layout, (uint32_t)page, scratch)) {
      return 0;
    }
    uint32_t page_score = access_page_plausible(scratch, layout) ? 1 : 0;

    if (access_page_valid(scratch, layout)) {
      page_score = 2;
    }

    const uint8_t page_type = scratch[0] & UINT8_C(0x07);
    const uint32_t owner = access_read_le32(scratch + 4);

    if (page_type == ACCESS_PAGE_DATA
        && owner == ACCESS_LONG_VALUE_PAGE_MARKER
        && page_score >= 2) {
      page_score = 3;

      const uint32_t row_count_offset = layout->version == 0 ? 8 : 12;
      const uint32_t row_offset = layout->version == 0 ? 10 : 14;
      const uint32_t row_count = access_read_le16(
          scratch + row_count_offset);
      const uint32_t directory_end = row_offset + row_count * 2;
      const uint32_t free_space = access_read_le16(scratch + 2);

      if (row_count == 1 && free_space == 4
          && directory_end <= layout->page_size - 4) {
        const uint32_t row_start = access_read_le16(
            scratch + row_offset) & ACCESS_ROW_OFFSET_MASK;

        if (row_start == directory_end + 4
            && row_start <= layout->page_size - 4) {
          const uint32_t next = access_read_le32(scratch + row_start);
          const uint32_t next_page = next >> 8;
          const uint32_t next_row = next & UINT32_C(0xff);

          page_score = next_row == 0 && next_page == page + 1 ? 4 : 1;
        }
      }
    }
    if (page_score < run_score) {
      run_score = page_score;
    }
  }
  return run_score == UINT32_MAX ? 0 : run_score;
}

// Reject a trial when an allocated page touched by the proposed mapping fails
// the same page or relationship checks used by the complete parser. A caller can
// defer relationship checks until every range referenced by that page has been
// materialized. Unallocated pages remain unconstrained because they can retain
// stale data that is unrelated to the current database.
//
static inline bool access_reassembly_pages_valid(
    const uint8_t *data, uint64_t length, AccessLayout *layout,
    uint64_t first_byte, uint64_t range_length, uint8_t *scratch,
    uint8_t *target, bool relationships) {
  if (!data || !layout || !scratch || !target) {
    return false;
  }
  if (!layout->used_pages || layout->page_size == 0
      || range_length == 0 || first_byte >= length) {
    return true;
  }

  const uint64_t available = length - first_byte;
  const uint64_t checked_length = range_length < available
                                      ? range_length : available;
  const uint64_t last_byte = first_byte + checked_length - 1;
  const uint64_t first_page = first_byte / layout->page_size;
  const uint64_t last_page = last_byte / layout->page_size;

  for (uint64_t page = first_page; page <= last_page; page++) {
    if (page >= layout->available_pages) {
      return false;
    }
    if (!layout->used_pages[page]) {
      continue;
    }
    if (!access_copy_page(data, length, layout, (uint32_t)page, scratch)
        || !access_page_valid(scratch, layout)
        || (relationships
            && !access_page_relationship_valid(
                data, length, layout, (uint32_t)page, scratch, target))) {
      return false;
    }
  }
  return true;
}

// Compare the file bytes represented by two mappings. Different physical
// blocks are equivalent when they contribute identical bytes to the recovered
// file, including the zero padding used for a short terminal image block.
//
static inline bool access_reassembly_mappings_equal(
    const int64_t *first, const int64_t *second, uint64_t count,
    uint64_t data_length) {
  if (!first || !second || scalpel_state.blocksize == 0) {
    return false;
  }
  const uint64_t blocksize = scalpel_state.blocksize;

  for (uint64_t slot = 0; slot < count; slot++) {
    if (first[slot] == second[slot]) {
      continue;
    }
    if (slot > UINT64_MAX / blocksize) {
      return false;
    }
    const uint64_t destination = slot * blocksize;

    if (destination >= data_length) {
      break;
    }
    const uint64_t compare_length =
        data_length - destination < blocksize
            ? data_length - destination : blocksize;
    const int64_t first_actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, first[slot]);
    const int64_t second_actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, second[slot]);
    uint64_t first_length = 0;
    uint64_t second_length = 0;
    const uint8_t *first_data = (const uint8_t *)
        filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, first_actual, &first_length);
    const uint8_t *second_data = (const uint8_t *)
        filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, second_actual, &second_length);

    if (!first_data || !second_data) {
      return false;
    }
    if (first_length > compare_length) {
      first_length = compare_length;
    }
    if (second_length > compare_length) {
      second_length = compare_length;
    }
    const uint64_t common_length = first_length < second_length
                                       ? first_length : second_length;

    if (common_length != 0
        && memcmp(first_data, second_data, (size_t)common_length) != 0) {
      return false;
    }
    uint8_t nonzero = 0;

    for (uint64_t offset = common_length; offset < first_length; offset++) {
      nonzero |= first_data[offset];
    }
    for (uint64_t offset = common_length; offset < second_length; offset++) {
      nonzero |= second_data[offset];
    }
    if (nonzero != 0) {
      return false;
    }
  }
  return true;
}

static inline bool access_reassembly_parse_trial(
    uint8_t *data, uint64_t length, bool *valid,
    uint64_t *progress, uint64_t *repair_offset,
    AccessProfile *profile) {
  if (!data || !valid || !progress || !repair_offset || !profile) {
    return false;
  }
  AccessLayout layout;

  *valid = access_parse(data, length, &layout);
  *progress = *valid ? layout.inferred_size : layout.failure_offset;
  *repair_offset = *valid ? layout.inferred_size : layout.repair_offset;
  *profile = layout.profile;
  access_layout_clear(&layout);
  return true;
}

static inline void access_reassembly_fill_prefix_mapping(
    const CarveInfo *candidate, int64_t *mapping, uint64_t count) {
  if (!candidate || !candidate->b || !mapping) {
    return;
  }
  for (uint64_t slot = 0; slot < count; slot++) {
    mapping[slot] = blockvector_get_apparent_blocknumber(candidate->b, slot);
  }
}

// Install and revalidate a complete mapping before publishing it. Noncontiguous
// Access recovery remains PROMISING because page structure supplies strong
// consistency evidence but no whole-file cryptographic integrity check.
//
static inline bool access_reassembly_commit_mapping(
    CarveInfo *candidate, const int64_t *mapping, uint64_t total_blocks,
    uint64_t length, AccessProfile *profile) {
  if (!candidate || !candidate->b || !mapping || !profile
      || total_blocks == 0 || length == 0) {
    return false;
  }
  resize_blockvector(candidate->b, total_blocks);
  for (uint64_t slot = 0; slot < total_blocks; slot++) {
    blockvector_set_apparent_blocknumber(candidate->b, slot, mapping[slot]);
  }
  blockvector_set_data_length(candidate->b, length);
  normalize_blockvector(candidate->b);
  inflate_blockvector(candidate->b);

  AccessLayout layout;
  const bool valid = access_parse(
      (const uint8_t *)blockvector_get_data_pointer(candidate->b),
      blockvector_get_data_length(candidate->b), &layout);

  if (!valid) {
    access_layout_clear(&layout);
    return false;
  }
  // A complete Jet or ACE mapping can contain trailing allocation-slack pages
  // that are not referenced by an internal table. The complete parser has
  // validated the requested trial, so retain its represented length.
  const uint64_t final_length = length;

  *profile = layout.profile;
  access_layout_clear(&layout);
  blockvector_set_data_length(candidate->b, final_length);
  resize_blockvector(candidate->b,
                     CEILDIV(final_length, scalpel_state.blocksize));
  candidate->best_validates_to = final_length - 1;
  return true;
}

// Extend a structurally complete database through physically adjacent,
// nonzero allocation-slack pages. A zero page is treated as a physical file
// boundary because it cannot be distinguished safely from external padding.
// The candidate is kept in a parser-valid state before every checkpoint poll.
//
static inline AccessRecoveryResult access_reassembly_extend_contiguous_tail(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, AccessProfile *profile, AccessCarveState *state) {
  if (!work || !candidate || !*candidate || !(*candidate)->b || !profile
      || scalpel_state.blocksize == 0) {
    return ACCESS_RECOVERY_NO_MATCH;
  }

  BlockVector *blockvector = (*candidate)->b;
  AccessLayout layout;
  const bool initially_valid = access_parse(
      (const uint8_t *)blockvector_get_data_pointer(blockvector),
      blockvector_get_data_length(blockvector), &layout);

  if (!initially_valid || layout.page_size == 0
      || layout.inferred_size == 0) {
    access_layout_clear(&layout);
    return ACCESS_RECOVERY_NO_MATCH;
  }

  AccessSearchProgress *saved = &state->progress;
  if (!saved->tail_started) {
    saved->tail_started = true;
    saved->tail_initial_length = layout.inferred_size;
    saved->tail_accepted_length = layout.inferred_size;
    saved->tail_extended = false;
  }
  const uint64_t initial_length = saved->tail_initial_length;
  const uint64_t initial_blocks = CEILDIV(
      initial_length, scalpel_state.blocksize);
  uint64_t accepted_length = saved->tail_accepted_length;
  uint64_t accepted_blocks = CEILDIV(accepted_length, scalpel_state.blocksize);
  uint64_t iterations = 0;
  bool extended = saved->tail_extended;
  uint8_t *scratch = (uint8_t *)malloc(layout.page_size);

  check_memory_allocation(scratch, __LINE__, __FILE__,
                          "Access tail page");
  *profile = layout.profile;

  resize_blockvector(blockvector, accepted_blocks);
  blockvector_set_data_length(blockvector, accepted_length);
  normalize_blockvector(blockvector);
  inflate_blockvector(blockvector);

  while (*candidate) {
    const uint64_t page_size = layout.page_size;
    const uint64_t maximum_size =
        scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE;

    if (accepted_length > UINT64_MAX - page_size
        || accepted_length + page_size > maximum_size) {
      break;
    }
    const uint64_t probe_length = accepted_length + page_size;
    const uint64_t page_number = accepted_length / page_size;

    if (page_number > UINT32_MAX) {
      break;
    }
    const uint64_t needed_blocks = CEILDIV(
        probe_length, scalpel_state.blocksize);
    bool materialized = true;

    while (blockvector_get_num_blocks(blockvector) < needed_blocks) {
      const uint64_t current_blocks =
          blockvector_get_num_blocks(blockvector);
      const int64_t previous = blockvector_get_apparent_blocknumber(
          blockvector, current_blocks - 1);

      if (previous < 0 || previous == INT64_MAX
          || !access_reassembly_range_available(
              *candidate, previous + 1, 1, current_blocks, -1, 0)) {
        materialized = false;
        break;
      }
      resize_blockvector(blockvector, current_blocks + 1);
      blockvector_set_apparent_blocknumber(
          blockvector, current_blocks, previous + 1);
    }

    if (!materialized) {
      resize_blockvector(blockvector, accepted_blocks);
      blockvector_set_data_length(blockvector, accepted_length);
      normalize_blockvector(blockvector);
      inflate_blockvector(blockvector);
      break;
    }

    blockvector_set_data_length(blockvector, probe_length);
    normalize_blockvector(blockvector);
    inflate_blockvector(blockvector);
    layout.available_pages = (uint32_t)page_number + 1;

    const bool plausible = access_copy_page(
        (const uint8_t *)blockvector_get_data_pointer(blockvector),
        probe_length, &layout, (uint32_t)page_number, scratch)
        && access_page_plausible(scratch, &layout);
    const bool all_zero = plausible
        && access_page_all_zero(scratch, layout.page_size);

    if (all_zero && scalpel_state.write_promising
        && !access_candidate_is_contiguous(*candidate)) {
      int64_t *zero_tail_mapping = (int64_t *)malloc(
          needed_blocks * sizeof(*zero_tail_mapping));

      check_memory_allocation(zero_tail_mapping, __LINE__, __FILE__,
                              "Access zero-tail mapping");
      access_reassembly_fill_prefix_mapping(
          *candidate, zero_tail_mapping, needed_blocks);
      (void)access_reassembly_write_mapping_hypothesis(
          *candidate, zero_tail_mapping, needed_blocks,
          probe_length, *profile);
      free(zero_tail_mapping);
    }

    if (!plausible || all_zero) {
      resize_blockvector(blockvector, accepted_blocks);
      blockvector_set_data_length(blockvector, accepted_length);
      normalize_blockvector(blockvector);
      inflate_blockvector(blockvector);
      break;
    }

    accepted_length = probe_length;
    accepted_blocks = needed_blocks;
    extended = true;
    blockvector_set_data_length(blockvector, accepted_length);
    resize_blockvector(blockvector, accepted_blocks);
    normalize_blockvector(blockvector);
    inflate_blockvector(blockvector);
    (*candidate)->best_validates_to = accepted_length - 1;

    saved->tail_accepted_length = accepted_length;
    saved->tail_extended = extended;
    if (access_reassembly_poll(
            work, candidate, uuidp, uuidc, &iterations, state)) {
      free(scratch);
      access_layout_clear(&layout);
      return ACCESS_RECOVERY_INTERRUPTED;
    }
  }

  free(scratch);
  access_layout_clear(&layout);

  if (!extended || !*candidate) {
    return ACCESS_RECOVERY_NO_MATCH;
  }

  AccessLayout final_layout;
  const bool final_valid = access_parse(
      (const uint8_t *)blockvector_get_data_pointer(blockvector),
      blockvector_get_data_length(blockvector), &final_layout);

  if (!final_valid) {
    access_layout_clear(&final_layout);
    resize_blockvector(blockvector, initial_blocks);
    blockvector_set_data_length(blockvector, initial_length);
    normalize_blockvector(blockvector);
    inflate_blockvector(blockvector);
    (*candidate)->best_validates_to = initial_length - 1;
    return ACCESS_RECOVERY_NO_MATCH;
  }

  *profile = final_layout.profile;
  access_layout_clear(&final_layout);
  resize_blockvector(
      blockvector, CEILDIV(accepted_length, scalpel_state.blocksize));
  blockvector_set_data_length(blockvector, accepted_length);
  normalize_blockvector(blockvector);
  inflate_blockvector(blockvector);
  (*candidate)->best_validates_to = accepted_length - 1;
  return ACCESS_RECOVERY_MATCH;
}

// Move one forward fragment boundary within a database page, retaining its
// header block. Reject overlap with every unchanged part of the mapping.
//
static inline bool access_reassembly_page_seam(
    const int64_t *mapping, uint64_t total_blocks, uint64_t cut,
    uint64_t shift, uint64_t blocks_per_page, int64_t *first) {
  if (!mapping || !first || blocks_per_page < 2 || cut == 0
      || cut >= total_blocks || shift == 0
      || shift > (cut - 1) % blocks_per_page
      || (cut - shift) / blocks_per_page == 0
      || mapping[cut - 1] < 0 || mapping[cut - 1] == INT64_MAX
      || mapping[cut] <= mapping[cut - 1] + 1
      || shift > (uint64_t)mapping[cut]) {
    return false;
  }
  const uint64_t start = cut - shift;
  const int64_t source = mapping[cut] - (int64_t)shift;

  for (uint64_t slot = start; slot < cut; slot++) {
    const uint64_t distance = cut - 1 - slot;

    if (distance > (uint64_t)mapping[cut - 1]
        || mapping[slot] != mapping[cut - 1] - (int64_t)distance) {
      return false;
    }
  }
  for (uint64_t slot = 0; slot < total_blocks; slot++) {
    if ((slot < start || slot >= cut)
        && mapping[slot] >= source && mapping[slot] < mapping[cut]) {
      return false;
    }
  }
  *first = source;
  return true;
}

// Select one advisory boundary from the original complete view. Free pages
// may contain arbitrary bytes; this never changes acceptance of that view.
//
static inline uint32_t access_reassembly_first_weak_free_page(
    const uint8_t *data, uint64_t length, const AccessLayout *layout,
    uint32_t original_pages) {
  if (!data || !layout || !layout->used_pages || layout->page_size == 0
      || layout->page_size > ACCESS_JET4_PAGE_SIZE || original_pages == 0
      || original_pages != length / layout->page_size
      || length % layout->page_size != 0) {
    return 0;
  }
  AccessLayout original = *layout;
  uint8_t page[ACCESS_JET4_PAGE_SIZE];

  original.available_pages = original_pages;
  for (uint32_t number = 1; number < original_pages; number++) {
    if (original.used_pages[number]) {
      continue;
    }
    if (!access_copy_page(data, length, &original, number, page)) {
      return 0;
    }
    if (!access_page_plausible(page, &original)
        && !access_page_valid(page, &original)) {
      return number;
    }
  }
  return 0;
}

// Relocate an existing positive gap only across original free pages. The
// unchanged allocated pages include every page defining the allocation map.
// Both old and replacement runs must be physically contiguous to fix gap width.
// Check physical overlap against the entire proposed view, including its tail.
//
static inline bool access_reassembly_free_page_seam(
    const CarveInfo *candidate, const int64_t *mapping, uint64_t total_blocks,
    uint64_t cut, uint64_t start, uint64_t blocks_per_page,
    const AccessLayout *layout, uint32_t original_pages, int64_t *first) {
  if (!candidate || !candidate->b || !mapping || !layout
      || !layout->used_pages || !first || blocks_per_page < 2
      || start < blocks_per_page || start >= cut || cut >= total_blocks
      || (cut - 1) / blocks_per_page >= original_pages
      || mapping[cut - 1] < 0 || mapping[cut - 1] == INT64_MAX
      || mapping[cut] <= mapping[cut - 1] + 1) {
    return false;
  }
  const uint64_t count = cut - start;

  if (count > (uint64_t)mapping[cut]) {
    return false;
  }
  for (uint64_t page = start / blocks_per_page;
       page <= (cut - 1) / blocks_per_page; page++) {
    if (layout->used_pages[page]) {
      return false;
    }
  }
  const uint64_t image_blocks =
      filemirror_apparent_blocks(scalpel_state.filemirror);

  for (uint64_t slot = start - 1; slot < cut; slot++) {
    if (mapping[slot] < 0 || (uint64_t)mapping[slot] >= image_blocks) {
      return false;
    }
  }
  const int64_t old_first_actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror, mapping[start - 1]);

  if (old_first_actual < 0
      || count > (uint64_t)(INT64_MAX - old_first_actual)) {
    return false;
  }
  for (uint64_t slot = start; slot < cut; slot++) {
    if (mapping[slot - 1] < 0 || mapping[slot - 1] == INT64_MAX
        || mapping[slot] != mapping[slot - 1] + 1
        || filemirror_actual_blocknumber(
               scalpel_state.filemirror, mapping[slot])
               != old_first_actual + (int64_t)(slot - start + 1)) {
      return false;
    }
  }
  const int64_t source = mapping[cut] - (int64_t)count;

  if (!access_reassembly_range_available(
          candidate, source, count + 1, 0, -1, 0)) {
    return false;
  }
  const int64_t first_actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror, source);

  if (first_actual < 0 || count > (uint64_t)(INT64_MAX - first_actual)) {
    return false;
  }
  for (uint64_t offset = 1; offset <= count; offset++) {
    if (filemirror_actual_blocknumber(
            scalpel_state.filemirror, source + (int64_t)offset)
        != first_actual + (int64_t)offset) {
      return false;
    }
  }
  for (uint64_t slot = 0; slot < total_blocks; slot++) {
    if (slot >= start && slot < cut) {
      continue;
    }
    const int64_t apparent = mapping[slot];

    if (apparent < 0 || (uint64_t)apparent >= image_blocks) {
      return false;
    }
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);

    if (actual < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)
        || (actual >= first_actual
            && actual < first_actual + (int64_t)count)) {
      return false;
    }
  }
  *first = source;
  return true;
}

// The tail probe enlarges available_pages without enlarging used_pages.
// Borrow the bitmap only within its captured original capacity, and never free
// this shallow view. This extra gate applies only to a newly moved free seam.
// Check changed free pages only: unrelated unchanged free garbage remains legal.
//
static inline bool access_reassembly_changed_free_pages_valid(
    const uint8_t *data, uint64_t length, const AccessLayout *layout,
    uint32_t original_pages, uint64_t first_page, uint64_t last_page) {
  if (!data || !layout || !layout->used_pages || layout->page_size == 0
      || layout->page_size > ACCESS_JET4_PAGE_SIZE
      || first_page == 0 || first_page > last_page
      || last_page >= original_pages
      || original_pages > length / layout->page_size) {
    return false;
  }
  AccessLayout original = *layout;
  uint8_t page[ACCESS_JET4_PAGE_SIZE];

  original.available_pages = original_pages;
  for (uint64_t number = first_page; number <= last_page; number++) {
    if (original.used_pages[number]
        || !access_copy_page(data, length, &original, (uint32_t)number, page)
        || (!access_page_plausible(page, &original)
            && !access_page_valid(page, &original))) {
      return false;
    }
  }
  return true;
}

// Publish a complete mapping without replacing the live recovery candidate.
// Access page relationships can prove structural consistency without proving
// which of several byte-distinct allocation-slack pages is the original one.
// Such alternatives remain PROMISING for independent verification.
//
static inline bool access_reassembly_write_mapping_hypothesis(
    CarveInfo *candidate, const int64_t *mapping, uint64_t total_blocks,
    uint64_t length, AccessProfile profile) {
  if (!candidate || !candidate->b || !mapping
      || !scalpel_state.write_promising) {
    return false;
  }
  BlockVector *parent_blockvector = candidate->b;
  BlockVector *hypothesis = NULL;
  const CarveInfoFlavor parent_flavor = candidate->flavor;
  const int32_t parent_needleidx = candidate->needleidx;
  const uint64_t parent_best_validates_to = candidate->best_validates_to;
  char *parent_filetype = candidate->filetype;

  clone_blockvector(parent_blockvector, &hypothesis, true);
  candidate->b = hypothesis;

  AccessProfile final_profile = profile;
  const bool complete = access_reassembly_commit_mapping(
      candidate, mapping, total_blocks, length, &final_profile);

  if (complete) {
    AccessLayout tail_layout;
    uint32_t page_size = 0;

    if (!access_candidate_is_contiguous(candidate)) {
      if (access_parse(
              (const uint8_t *)blockvector_get_data_pointer(candidate->b),
              blockvector_get_data_length(candidate->b), &tail_layout)) {
        page_size = tail_layout.page_size;
      }
    }
    else {
      memset(&tail_layout, 0, sizeof(tail_layout));
    }

    const uint32_t original_available_pages = page_size != 0
        ? tail_layout.available_pages : 0;
    uint32_t weak_free_page = 0;

    if (scalpel_state.blocksize != 0
        && page_size > scalpel_state.blocksize
        && page_size % scalpel_state.blocksize == 0
        && length % page_size == 0
        && total_blocks == length / scalpel_state.blocksize) {
      weak_free_page = access_reassembly_first_weak_free_page(
          (const uint8_t *)blockvector_get_data_pointer(candidate->b),
          length, &tail_layout, original_available_pages);
    }

    access_assign_candidate_profile(candidate, final_profile);
    candidate->flavor = PROMISING;
    write_candidate(&candidate, true);

    const uint64_t maximum_size =
        scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE;
    uint64_t hypothesis_attempts = 0;
    uint64_t published_tail_pages = 0;
    uint64_t published_blocks = total_blocks;

    if (page_size != 0 && mapping[total_blocks - 1] >= 0) {
      uint8_t *scratch = (uint8_t *)malloc(page_size);

      check_memory_allocation(scratch, __LINE__, __FILE__,
                              "Access tail hypothesis page");

      for (uint64_t tail_pages = 1;
           tail_pages <= ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT;
           tail_pages++) {
        hypothesis_attempts++;
        if (tail_pages > (UINT64_MAX - length) / page_size) {
          break;
        }
        const uint64_t extended_length = length + tail_pages * page_size;

        if (extended_length > maximum_size || extended_length > SIZE_MAX) {
          break;
        }
        const uint64_t extended_blocks = CEILDIV(
            extended_length, scalpel_state.blocksize);
        const uint64_t image_blocks =
            filemirror_apparent_blocks(scalpel_state.filemirror);

        if (extended_blocks < total_blocks
            || extended_blocks > image_blocks) {
          break;
        }
        int64_t *extended_mapping = (int64_t *)malloc(
            extended_blocks * sizeof(*extended_mapping));

        check_memory_allocation(extended_mapping, __LINE__, __FILE__,
                                "Access tail hypothesis");
        memcpy(extended_mapping, mapping,
               total_blocks * sizeof(*extended_mapping));

        bool available = true;

        if (extended_blocks > total_blocks) {
          const int64_t last = mapping[total_blocks - 1];
          const uint64_t added_blocks = extended_blocks - total_blocks;

          available = last >= 0
              && added_blocks <= (uint64_t)(INT64_MAX - last)
              && access_reassembly_range_available(
                    candidate, last + 1, added_blocks,
                    total_blocks, -1, 0);
          if (available) {
            for (uint64_t slot = total_blocks;
                 slot < extended_blocks; slot++) {
              extended_mapping[slot] =
                  last + 1 + (int64_t)(slot - total_blocks);
            }
          }
        }

        AccessProfile extended_profile = final_profile;

        if (available && access_reassembly_commit_mapping(
                candidate, extended_mapping, extended_blocks,
                extended_length, &extended_profile)) {
          const uint32_t page_number =
              (uint32_t)(extended_length / page_size - 1);

          tail_layout.available_pages = page_number + 1;
          if (access_copy_page(
                  (const uint8_t *)blockvector_get_data_pointer(candidate->b),
                  extended_length, &tail_layout, page_number, scratch)
              && access_page_plausible(scratch, &tail_layout)) {
            access_assign_candidate_profile(candidate, extended_profile);
            candidate->flavor = PROMISING;
            write_candidate(&candidate, true);
            published_tail_pages = tail_pages;
            published_blocks = extended_blocks;
          }
          else {
            free(extended_mapping);
            break;
          }
        }
        else {
          free(extended_mapping);
          break;
        }
        free(extended_mapping);
      }
      free(scratch);
    }

    // The parser may accept an opaque half-page on either side of a gap.
    // Preserve the original and all tail hypotheses before using the remaining
    // trial budget for single-boundary alternatives. These are not validation.
    const uint64_t blocksize = scalpel_state.blocksize;

    if (blocksize != 0 && page_size > blocksize
        && page_size % blocksize == 0
        && hypothesis_attempts < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT) {
      const uint64_t blocks_per_page = page_size / blocksize;
      int64_t *seam_mapping = (int64_t *)malloc(
          published_blocks * sizeof(*seam_mapping));
      unsigned char seam_digests[ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT][SHA256_DIGEST_LENGTH];
      uint64_t seam_lengths[ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT];
      uint32_t seams_written = 0;

      check_memory_allocation(seam_mapping, __LINE__, __FILE__,
                              "Access page seam hypothesis");
      for (uint64_t cut = blocks_per_page + 1;
           cut < total_blocks
               && hypothesis_attempts < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT;
           cut++) {
        if (mapping[cut - 1] < 0 || mapping[cut - 1] == INT64_MAX
            || mapping[cut] <= mapping[cut - 1] + 1) {
          continue;
        }
        for (uint64_t shift = 1;
             shift <= (cut - 1) % blocks_per_page
                 && hypothesis_attempts < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT;
             shift++) {
          // Only revisit lengths already published by the original writer.
          for (uint64_t views = published_tail_pages + 1;
               views != 0
                   && hypothesis_attempts < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT;
               views--) {
            const uint64_t seam_length = length + (views - 1) * page_size;
            const uint64_t seam_blocks = CEILDIV(seam_length, blocksize);
            int64_t first = -1;

            hypothesis_attempts++;
            memcpy(seam_mapping, mapping, total_blocks * sizeof(*seam_mapping));
            for (uint64_t slot = total_blocks; slot < seam_blocks; slot++) {
              seam_mapping[slot] = mapping[total_blocks - 1]
                  + 1 + (int64_t)(slot - total_blocks);
            }
            if (!access_reassembly_page_seam(
                    seam_mapping, seam_blocks, cut, shift, blocks_per_page,
                    &first)
                || !access_reassembly_range_available(
                       candidate, first, shift, 0, -1, 0)) {
              continue;
            }
            const int64_t first_actual = filemirror_actual_blocknumber(
                scalpel_state.filemirror, first);
            bool physical_run = first_actual >= 0
                && shift <= (uint64_t)(INT64_MAX - first_actual);

            for (uint64_t offset = 1; physical_run && offset <= shift; offset++) {
              physical_run = filemirror_actual_blocknumber(
                  scalpel_state.filemirror, first + (int64_t)offset)
                  == first_actual + (int64_t)offset;
            }
            if (!physical_run) {
              continue;
            }
            for (uint64_t offset = 0; offset < shift; offset++) {
              seam_mapping[cut - shift + offset] = first + (int64_t)offset;
            }
            AccessProfile seam_profile = final_profile;

            if (!access_reassembly_mappings_equal(
                    mapping + cut - shift, seam_mapping + cut - shift,
                    shift, shift * blocksize)
                && access_reassembly_commit_mapping(
                       candidate, seam_mapping, seam_blocks, seam_length,
                       &seam_profile)) {
              unsigned char digest[SHA256_DIGEST_LENGTH];
              bool repeated = false;

              SHA256((const unsigned char *)blockvector_get_data_pointer(candidate->b),
                     seam_length, digest);
              for (uint32_t prior = 0; prior < seams_written; prior++) {
                if (seam_lengths[prior] == seam_length
                    && memcmp(seam_digests[prior], digest, sizeof(digest)) == 0) {
                  repeated = true;
                  break;
                }
              }
              if (!repeated) {
                memcpy(seam_digests[seams_written], digest, sizeof(digest));
                seam_lengths[seams_written++] = seam_length;
                access_assign_candidate_profile(candidate, seam_profile);
                candidate->flavor = PROMISING;
                write_candidate(&candidate, true);
              }
            }
          }
        }
      }
      // All earlier tail and within-page alternatives have priority. Move only
      // the nearest existing gap after the original weak free page, never a gap
      // from a prior alternative or from a failed tail probe.
      if (weak_free_page != 0
          && hypothesis_attempts < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT) {
        const uint64_t weak_start = (uint64_t)weak_free_page * blocks_per_page;
        uint64_t cut = weak_start + 1;

        while (cut < total_blocks && mapping[cut - 1] >= 0
               && mapping[cut - 1] < INT64_MAX
               && mapping[cut] == mapping[cut - 1] + 1) {
          cut++;
        }
        if (cut < total_blocks) {
          for (uint64_t shift = 0;
               shift < blocks_per_page && shift < weak_start
                   && hypothesis_attempts < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT;
               shift++) {
            const uint64_t start = weak_start - shift;

            if (start / blocks_per_page == 0) {
              break;
            }
            for (uint64_t views = published_tail_pages + 1;
                 views != 0
                     && hypothesis_attempts < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT;
                 views--) {
              hypothesis_attempts++;
              const uint64_t tail_pages = views - 1;

              if (tail_pages > (UINT64_MAX - length) / page_size) {
                continue;
              }
              const uint64_t seam_length = length + tail_pages * page_size;
              const uint64_t seam_blocks = seam_length / blocksize;

              if (seam_length > SIZE_MAX || seam_length > maximum_size
                  || seam_blocks < total_blocks || seam_blocks > published_blocks
                  || mapping[total_blocks - 1] < 0
                  || seam_blocks - total_blocks
                         > (uint64_t)(INT64_MAX - mapping[total_blocks - 1])) {
                continue;
              }
              memcpy(seam_mapping, mapping, total_blocks * sizeof(*seam_mapping));
              for (uint64_t slot = total_blocks; slot < seam_blocks; slot++) {
                seam_mapping[slot] = mapping[total_blocks - 1]
                    + 1 + (int64_t)(slot - total_blocks);
              }
              int64_t first = -1;

              if (!access_reassembly_free_page_seam(
                      candidate, seam_mapping, seam_blocks, cut, start,
                      blocks_per_page, &tail_layout, original_available_pages,
                      &first)) {
                continue;
              }
              const uint64_t changed_blocks = cut - start;

              for (uint64_t offset = 0; offset < changed_blocks; offset++) {
                seam_mapping[start + offset] = first + (int64_t)offset;
              }
              AccessProfile seam_profile = final_profile;

              if (access_reassembly_mappings_equal(
                      mapping + start, seam_mapping + start, changed_blocks,
                      changed_blocks * blocksize)
                  || !access_reassembly_commit_mapping(
                         candidate, seam_mapping, seam_blocks, seam_length,
                         &seam_profile)
                  || !access_reassembly_changed_free_pages_valid(
                         (const uint8_t *)blockvector_get_data_pointer(candidate->b),
                         seam_length, &tail_layout, original_available_pages,
                         start / blocks_per_page, (cut - 1) / blocks_per_page)) {
                continue;
              }
              unsigned char digest[SHA256_DIGEST_LENGTH];
              bool repeated = false;

              SHA256((const unsigned char *)blockvector_get_data_pointer(candidate->b),
                     seam_length, digest);
              for (uint32_t prior = 0; prior < seams_written; prior++) {
                if (seam_lengths[prior] == seam_length
                    && memcmp(seam_digests[prior], digest, sizeof(digest)) == 0) {
                  repeated = true;
                  break;
                }
              }
              if (!repeated) {
                memcpy(seam_digests[seams_written], digest, sizeof(digest));
                seam_lengths[seams_written++] = seam_length;
                access_assign_candidate_profile(candidate, seam_profile);
                candidate->flavor = PROMISING;
                write_candidate(&candidate, true);
              }
            }
          }
        }
      }
      free(seam_mapping);
    }
    access_layout_clear(&tail_layout);
  }

  free_blockvector(&candidate->b);
  candidate->b = parent_blockvector;
  candidate->flavor = parent_flavor;
  candidate->needleidx = parent_needleidx;
  candidate->filetype = parent_filetype;
  candidate->best_validates_to = parent_best_validates_to;
  return complete;
}

// An invalid reference in the page preceding a proposed gap can originate in
// its opaque interior rather than its header block. Test single-boundary shifts
// before ordinary ranking discards that trial. The skip/shift ordinal limits
// extra full parses to sixteen per ordered search and resumes with its cursor.
// Publish only complete alternatives; leave the search mapping and parent intact.
//
static inline void access_reassembly_write_gap_seams(
    CarveInfo *candidate, int64_t *mapping, uint64_t total_blocks,
    uint64_t length, uint64_t cut, uint64_t skip, uint32_t page_size,
    uint64_t progress, uint64_t repair_offset) {
  const uint64_t blocksize = scalpel_state.blocksize;

  if (!candidate || !candidate->b || !mapping || !scalpel_state.write_promising
      || blocksize == 0 || page_size <= blocksize
      || page_size % blocksize != 0 || cut == 0 || cut >= total_blocks
      || cut > UINT64_MAX / blocksize || skip == 0
      || length == 0 || length > SIZE_MAX
      || cut * blocksize >= length || repair_offset < length
      || progress / page_size != (cut * blocksize - 1) / page_size) {
    return;
  }
  const uint64_t blocks_per_page = page_size / blocksize;
  const uint64_t shifts_per_skip = blocks_per_page - 1;

  if (skip - 1 > (ACCESS_REASSEMBLY_SEAM_TRIAL_LIMIT - 1) / shifts_per_skip) {
    return;
  }
  const uint64_t ordinal_base = (skip - 1) * shifts_per_skip;

  for (uint64_t shift = 1;
       shift <= (cut - 1) % blocks_per_page
           && ordinal_base + shift <= ACCESS_REASSEMBLY_SEAM_TRIAL_LIMIT;
       shift++) {
    int64_t first = -1;

    if (!access_reassembly_page_seam(
            mapping, total_blocks, cut, shift, blocks_per_page, &first)
        || !access_reassembly_range_available(
               candidate, first, shift, 0, -1, 0)) {
      continue;
    }
    const int64_t first_actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, first);
    bool physical_run = first_actual >= 0
        && shift <= (uint64_t)(INT64_MAX - first_actual);

    for (uint64_t offset = 1; physical_run && offset <= shift; offset++) {
      physical_run = filemirror_actual_blocknumber(
          scalpel_state.filemirror, first + (int64_t)offset)
          == first_actual + (int64_t)offset;
    }
    if (!physical_run) {
      continue;
    }
    const int64_t original_first = mapping[cut - shift];

    for (uint64_t offset = 0; offset < shift; offset++) {
      mapping[cut - shift + offset] = first + (int64_t)offset;
    }

    BlockVector *parent_blockvector = candidate->b;
    BlockVector *hypothesis = NULL;
    const CarveInfoFlavor parent_flavor = candidate->flavor;
    const int32_t parent_needleidx = candidate->needleidx;
    const uint64_t parent_best = candidate->best_validates_to;
    char *parent_filetype = candidate->filetype;
    AccessProfile profile = ACCESS_PROFILE_UNKNOWN;

    clone_blockvector(parent_blockvector, &hypothesis, true);
    candidate->b = hypothesis;
    if (access_reassembly_commit_mapping(
            candidate, mapping, total_blocks, length, &profile)) {
      access_assign_candidate_profile(candidate, profile);
      candidate->flavor = PROMISING;
      write_candidate(&candidate, true);
    }
    free_blockvector(&candidate->b);
    candidate->b = parent_blockvector;
    candidate->flavor = parent_flavor;
    candidate->needleidx = parent_needleidx;
    candidate->filetype = parent_filetype;
    candidate->best_validates_to = parent_best;
    for (uint64_t offset = 0; offset < shift; offset++) {
      mapping[cut - shift + offset] = original_first + (int64_t)offset;
    }
  }
}

// Sort physical blocks without subtraction overflow when checking duplicates.
//
static inline int access_reassembly_actual_block_compare(
    const void *left, const void *right) {
  const int64_t a = *(const int64_t *)left;
  const int64_t b = *(const int64_t *)right;

  return (a > b) - (a < b);
}

// A shifted suffix may contain allocation-map pages. Require the independently
// parsed allocation interpretation to stay unchanged; added tail pages are free.
// The layouts own separate bitmaps, each indexed only within its own extent.
//
static inline bool access_reassembly_free_gap_layout_matches(
    const AccessLayout *original, const AccessLayout *trial) {
  if (!original || !trial || !original->used_pages || !trial->used_pages
      || original->page_size != trial->page_size
      || original->version != trial->version
      || original->encoding_key != trial->encoding_key
      || original->ace != trial->ace || original->encoded != trial->encoded
      || original->unsupported_encoding || trial->unsupported_encoding
      || original->required_pages != trial->required_pages
      || original->highest_used_page != trial->highest_used_page
      || original->available_pages > trial->available_pages
      || memcmp(original->used_pages, trial->used_pages,
                original->available_pages) != 0) {
    return false;
  }
  for (uint32_t page = original->available_pages;
       page < trial->available_pages; page++) {
    if (trial->used_pages[page]) {
      return false;
    }
  }
  return true;
}

// One preferred equal-page trial can have a forward relationship failure before
// the parser reaches a later free-page gap. Add one classifier-derived boundary,
// then only contiguous tail views. The failed-view parse and every base/tail
// attempt share the early sixteen allowance, disjoint from subpage seam trials.
// Keep this atomic: restore the parent before the caller advances next_skip.
//
static inline void access_reassembly_write_free_gap(
    CarveInfo *candidate, const uint8_t *data, const int64_t *mapping,
    uint64_t total_blocks, uint64_t length, uint64_t prefix_blocks,
    uint64_t skip, uint64_t preferred_skip, uint32_t page_size) {
  const uint64_t blocksize = scalpel_state.blocksize;

  if (!candidate || !candidate->b || !data || !mapping
      || !scalpel_state.filemirror || !scalpel_state.search_specs
      || !scalpel_state.write_promising || blocksize == 0
      || page_size != blocksize || page_size > ACCESS_JET4_PAGE_SIZE
      || skip == 0 || skip == UINT64_MAX || skip != preferred_skip
      || length == 0 || length > SIZE_MAX
      || length > ACCESS_MAXIMUM_DATABASE_SIZE || length % blocksize != 0
      || total_blocks != length / blocksize || prefix_blocks < 2
      || prefix_blocks >= total_blocks
      || total_blocks > SIZE_MAX / sizeof(int64_t)
      || candidate->needleidx < 0
      || (uint32_t)candidate->needleidx >= scalpel_state.num_specs) {
    return;
  }
  uint64_t maximum_size =
      scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE;

  if (length > maximum_size) {
    return;
  }
  uint64_t attempts = 0;
  AccessLayout original;

  attempts++;
  const bool valid = access_parse(data, length, &original);
  BlockVector *parent_blockvector = candidate->b;
  BlockVector *hypothesis = NULL;
  const CarveInfoFlavor parent_flavor = candidate->flavor;
  const int32_t parent_needleidx = candidate->needleidx;
  const uint64_t parent_best = candidate->best_validates_to;
  char *parent_filetype = candidate->filetype;
  int64_t *original_actual = NULL;
  int64_t *trial_mapping = NULL;
  int64_t *actual_blocks = NULL;

  // The complete allocation map and local-page pass precede relationships.
  // Earlier parser failures cannot supply these distinct, allocated endpoints.
  if (valid || original.unsupported_encoding || !original.used_pages
      || original.page_size != page_size
      || original.available_pages != total_blocks
      || original.required_pages < 2
      || original.required_pages > original.available_pages
      || original.highest_used_page >= original.available_pages
      || original.inferred_size != (uint64_t)original.required_pages * page_size
      || original.failure_offset < (uint64_t)page_size * 2
      || original.failure_offset >= prefix_blocks * blocksize
      || original.failure_offset % page_size != 0
      || original.repair_offset < prefix_blocks * blocksize
      || original.repair_offset >= length
      || original.repair_offset % page_size != 0
      || !original.used_pages[original.failure_offset / page_size]
      || !original.used_pages[original.repair_offset / page_size]) {
    goto cleanup;
  }
  const uint64_t image_blocks =
      filemirror_apparent_blocks(scalpel_state.filemirror);

  if (mapping[prefix_blocks - 1] < 0
      || mapping[prefix_blocks - 1] == INT64_MAX
      || skip > (uint64_t)(INT64_MAX - mapping[prefix_blocks - 1] - 1)
      || mapping[prefix_blocks]
             != mapping[prefix_blocks - 1] + 1 + (int64_t)skip) {
    goto cleanup;
  }
  original_actual = malloc(total_blocks * sizeof(*original_actual));
  check_memory_allocation(original_actual, __LINE__, __FILE__,
                          "Access free-gap original physical mapping");
  const uint64_t live_blocks = blockvector_get_num_blocks(parent_blockvector);

  // Check the supplied full view, not slots beyond the shorter live candidate.
  // Apparent adjacency alone can conceal covered physical blocks.
  for (uint64_t slot = 0; slot < total_blocks; slot++) {
    const int64_t apparent = mapping[slot];

    if (apparent < 0 || (uint64_t)apparent >= image_blocks) {
      goto cleanup;
    }
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);

    if (actual < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
      goto cleanup;
    }
    uint64_t available = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, actual, &available);

    if (!source || available < blocksize
        || memcmp(data + slot * blocksize, source, (size_t)blocksize) != 0) {
      goto cleanup;
    }
    // The supplied prefix may exceed the live vector: compare only their
    // common slots. The full input map stays immutable, and each trial retains
    // every supplied slot before the new boundary, including non-live slots.
    if (slot < prefix_blocks && slot < live_blocks
        && (blockvector_get_apparent_blocknumber(parent_blockvector, slot) != apparent
            || blockvector_get_actual_blocknumber(parent_blockvector, slot) != actual)) {
      goto cleanup;
    }
    original_actual[slot] = actual;
    if (slot > prefix_blocks
        && (mapping[slot - 1] == INT64_MAX
            || apparent != mapping[slot - 1] + 1
            || original_actual[slot - 1] == INT64_MAX
            || actual != original_actual[slot - 1] + 1)) {
      goto cleanup;
    }
  }

  uint8_t scratch[ACCESS_JET4_PAGE_SIZE];
  const uint64_t repair_page = original.repair_offset / page_size;
  uint64_t weak_page = 0;

  for (uint64_t page = prefix_blocks; page < repair_page; page++) {
    if (original.used_pages[page]) {
      continue;
    }
    if (!access_copy_page(data, length, &original, (uint32_t)page, scratch)) {
      goto cleanup;
    }
    if (!access_page_plausible(scratch, &original)
        && !access_page_valid(scratch, &original)) {
      weak_page = page;
      break;
    }
  }
  // Keep an unchanged following block at the original preferred boundary.
  if (weak_page <= prefix_blocks) {
    goto cleanup;
  }
  const int64_t low_first = mapping[weak_page];
  const int64_t low_actual = original_actual[weak_page];
  uint64_t gap_width = 0;

  for (uint64_t offset = 0;
       offset <= ACCESS_REASSEMBLY_SEAM_TRIAL_LIMIT; offset++) {
    if (offset > (uint64_t)(INT64_MAX - low_first)
        || offset > (uint64_t)(INT64_MAX - low_actual)
        || (uint64_t)low_first + offset >= image_blocks) {
      goto cleanup;
    }
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, low_first + (int64_t)offset);

    if (actual != low_actual + (int64_t)offset
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
      goto cleanup;
    }
    const BlockValidationDecision confidence = filemirror_get_blocktype(
        scalpel_state.filemirror, actual, parent_needleidx);

    if (confidence >= ACCESS_BLOCK_CONFIDENCE) {
      if (offset == 0
          || filemirror_actual_block_is_zero(scalpel_state.filemirror, actual)) {
        goto cleanup;
      }
      gap_width = offset;
      break;
    }
  }
  if (gap_width == 0
      || gap_width > (uint64_t)(INT64_MAX - mapping[total_blocks - 1])) {
    goto cleanup;
  }
  const uint64_t tail_limit = ACCESS_REASSEMBLY_SEAM_TRIAL_LIMIT - 2;

  if (total_blocks > SIZE_MAX / sizeof(int64_t) - tail_limit) {
    goto cleanup;
  }
  const uint64_t capacity = total_blocks + tail_limit;
  const int64_t first_actual = low_actual + (int64_t)gap_width;
  const int64_t last = mapping[total_blocks - 1] + (int64_t)gap_width;

  trial_mapping = malloc(capacity * sizeof(*trial_mapping));
  actual_blocks = malloc(capacity * sizeof(*actual_blocks));
  check_memory_allocation(trial_mapping, __LINE__, __FILE__,
                          "Access free-gap trial mapping");
  check_memory_allocation(actual_blocks, __LINE__, __FILE__,
                          "Access free-gap physical duplicate check");
  clone_blockvector(parent_blockvector, &hypothesis, true);
  candidate->b = hypothesis;

  for (uint64_t tail_pages = 0;
       tail_pages <= tail_limit && attempts < ACCESS_REASSEMBLY_SEAM_TRIAL_LIMIT;
       tail_pages++) {
    // Charge rejected preflights too. Never call the expanding hypothesis writer.
    attempts++;
    if (tail_pages > (UINT64_MAX - length) / blocksize
        || tail_pages > (uint64_t)(INT64_MAX - last)) {
      break;
    }
    const uint64_t trial_length = length + tail_pages * blocksize;
    const uint64_t trial_blocks = total_blocks + tail_pages;
    const uint64_t run_blocks = trial_blocks - weak_page;

    if (trial_length > maximum_size || trial_length > SIZE_MAX
        || trial_length > ACCESS_MAXIMUM_DATABASE_SIZE
        || run_blocks - 1 > (uint64_t)(INT64_MAX - first_actual)) {
      break;
    }
    memcpy(trial_mapping, mapping, total_blocks * sizeof(*trial_mapping));
    for (uint64_t slot = weak_page; slot < total_blocks; slot++) {
      trial_mapping[slot] += (int64_t)gap_width;
    }
    for (uint64_t slot = total_blocks; slot < trial_blocks; slot++) {
      trial_mapping[slot] = last + 1 + (int64_t)(slot - total_blocks);
    }
    if (!access_reassembly_range_available(
            candidate, trial_mapping[weak_page], run_blocks, 0, -1, 0)) {
      break;
    }
    bool physical = true;

    for (uint64_t slot = 0; slot < trial_blocks; slot++) {
      const int64_t apparent = trial_mapping[slot];

      if (apparent < 0 || (uint64_t)apparent >= image_blocks) {
        physical = false;
        break;
      }
      const int64_t actual = filemirror_actual_blocknumber(
          scalpel_state.filemirror, apparent);
      const int64_t expected = slot < weak_page ? original_actual[slot]
          : first_actual + (int64_t)(slot - weak_page);
      uint64_t available = 0;

      if (actual < 0 || actual != expected
          || filemirror_actual_block_covered(scalpel_state.filemirror, actual)
          || !filemirror_actual_block_data_pointer(
                 scalpel_state.filemirror, actual, &available)
          || available < blocksize) {
        physical = false;
        break;
      }
      actual_blocks[slot] = actual;
    }
    if (!physical) {
      break;
    }
    qsort(actual_blocks, (size_t)trial_blocks, sizeof(*actual_blocks),
          access_reassembly_actual_block_compare);
    for (uint64_t slot = 1; slot < trial_blocks; slot++) {
      if (actual_blocks[slot] == actual_blocks[slot - 1]) {
        physical = false;
        break;
      }
    }
    if (!physical) {
      break;
    }
    resize_blockvector(candidate->b, trial_blocks);
    for (uint64_t slot = 0; slot < trial_blocks; slot++) {
      blockvector_set_apparent_blocknumber(candidate->b, slot, trial_mapping[slot]);
    }
    blockvector_set_data_length(candidate->b, trial_length);
    normalize_blockvector(candidate->b);
    inflate_blockvector(candidate->b);
    const uint8_t *trial_data = (const uint8_t *)blockvector_get_data_pointer(
        candidate->b);

    if (!trial_data || blockvector_get_data_length(candidate->b) != trial_length
        || memcmp(trial_data, data, (size_t)(weak_page * blocksize)) != 0) {
      break;
    }
    for (uint64_t slot = 0; slot < trial_blocks; slot++) {
      const int64_t expected = slot < weak_page ? original_actual[slot]
          : first_actual + (int64_t)(slot - weak_page);

      if (blockvector_get_apparent_blocknumber(candidate->b, slot)
              != trial_mapping[slot]
          || blockvector_get_actual_blocknumber(candidate->b, slot) != expected) {
        physical = false;
        break;
      }
    }
    if (!physical) {
      break;
    }
    AccessLayout parsed;
    const bool parsed_valid = access_parse(trial_data, trial_length, &parsed);
    bool admissible = parsed_valid
        && access_reassembly_free_gap_layout_matches(&original, &parsed);

    if (admissible && tail_pages != 0) {
      admissible = access_copy_page(
          trial_data, trial_length, &parsed, (uint32_t)(trial_blocks - 1), scratch)
          && access_page_plausible(scratch, &parsed);
    }
    if (admissible) {
      access_assign_candidate_profile(candidate, parsed.profile);
      const uint64_t resolved_maximum =
          scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE;

      if (resolved_maximum < maximum_size) {
        maximum_size = resolved_maximum;
      }
      admissible = trial_length <= maximum_size;
    }
    access_layout_clear(&parsed);
    if (!admissible) {
      break;
    }
    candidate->best_validates_to = trial_length - 1;
    candidate->flavor = PROMISING;
    write_candidate(&candidate, true);
  }

cleanup:
  if (hypothesis) {
    free_blockvector(&candidate->b);
  }
  candidate->b = parent_blockvector;
  candidate->flavor = parent_flavor;
  candidate->needleidx = parent_needleidx;
  candidate->filetype = parent_filetype;
  candidate->best_validates_to = parent_best;
  free(actual_blocks);
  free(trial_mapping);
  free(original_actual);
  access_layout_clear(&original);
}

// A terminal physical zero run is only a trial boundary when the unchanged
// mapping has a live relationship failure into its complete allocated pages.
// This does not infer EOF or validate any replacement mapping.
//
static inline uint64_t access_reassembly_terminal_boundary(
    const uint8_t *data, uint64_t length, const int64_t *mapping,
    uint64_t first_block) {
  const uint64_t blocksize = scalpel_state.blocksize;

  if (!data || !mapping || blocksize == 0 || length == 0
      || length > SIZE_MAX || length > UINT64_MAX - (blocksize - 1)) {
    return 0;
  }
  const uint64_t blocks = CEILDIV(length, blocksize);

  if (first_block == 0 || first_block >= blocks) {
    return 0;
  }
  AccessLayout header;

  if (!access_header_parse(data, length, &header)
      || header.unsupported_encoding || header.page_size == 0
      || length % header.page_size != 0) {
    return 0;
  }
  const uint64_t image_blocks =
      filemirror_apparent_blocks(scalpel_state.filemirror);
  uint64_t zero_suffix = blocks;

  // Check the unchanged mapping once and locate its contiguous physical zero
  // suffix. Later page-aligned starts must not repeat a full parse or memcmp.
  for (uint64_t next = blocks; next != 0; next--) {
    const uint64_t slot = next - 1;
    const int64_t apparent = mapping[slot];

    if (apparent < 0 || (uint64_t)apparent >= image_blocks) {
      return 0;
    }
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);

    if (actual < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
      return 0;
    }
    uint64_t available = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, actual, &available);
    const uint64_t offset = slot * blocksize;
    const uint64_t needed = length - offset < blocksize
        ? length - offset : blocksize;

    if (!source || available < needed
        || memcmp(data + offset, source, (size_t)needed) != 0) {
      return 0;
    }
    if (zero_suffix == next
        && (next == blocks || (apparent < INT64_MAX
                               && apparent + 1 == mapping[next]))
        && filemirror_actual_block_is_zero(
               scalpel_state.filemirror, actual)) {
      zero_suffix = slot;
    }
  }
  if (zero_suffix == blocks) {
    return 0;
  }
  if (first_block < zero_suffix) {
    first_block = zero_suffix;
  }
  // A duplicated physical block in the earlier mapping forbids every suffix
  // start up to and including its logical position in the zero run.
  for (uint64_t slot = 0; slot < zero_suffix; slot++) {
    if (mapping[slot] >= mapping[zero_suffix]
        && mapping[slot] <= mapping[blocks - 1]) {
      const uint64_t after_overlap = zero_suffix
          + (uint64_t)(mapping[slot] - mapping[zero_suffix]) + 1;

      if (first_block < after_overlap) {
        first_block = after_overlap;
      }
    }
  }
  if (first_block >= blocks) {
    return 0;
  }

  AccessLayout layout;
  const bool valid = access_parse(data, length, &layout);
  bool supported = !valid && !layout.unsupported_encoding
      && layout.page_size != 0 && layout.used_pages
      && length % layout.page_size == 0
      && layout.failure_offset >= layout.page_size
      && layout.failure_offset < layout.repair_offset
      && layout.repair_offset < length
      && layout.repair_offset % layout.page_size == 0;
  uint64_t boundary = 0;

  if (supported) {
    const uint64_t repair_page = layout.repair_offset / layout.page_size;

    supported = repair_page < layout.available_pages
        && layout.used_pages[repair_page] != 0;
  }
  if (supported) {
    for (uint64_t slot = first_block; slot < blocks; slot++) {
      const uint64_t first_byte = slot * blocksize;

      if (first_byte > layout.repair_offset) {
        break;
      }
      if (first_byte % layout.page_size != 0
          || first_byte <= layout.failure_offset) {
        continue;
      }
      uint8_t page[ACCESS_JET4_PAGE_SIZE];

      if (access_reassembly_pages_valid(
              data, length, &layout, layout.page_size,
              first_byte - layout.page_size, page, page, false)) {
        boundary = slot;
      }
      // A later start includes every allocated prefix page checked here.
      // A local failure cannot be repaired by advancing within this zero run.
      break;
    }
  }
  access_layout_clear(&layout);
  return boundary;
}

// Test physically ordered tails in increasing gap width. Complete mappings are
// ranked by block evidence, physical boundaries, and locality. Partial
// mappings must advance beyond the retained prefix and prefer the nearest
// continuation before block confidence and parser progress.
//
static inline AccessRecoveryResult access_reassembly_gap_search(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t current_progress,
    uint64_t preferred_skip, uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    int64_t *solution_mapping, uint64_t *partial_progress,
    uint64_t *partial_repair_offset, uint64_t *partial_mapping_blocks,
    AccessProfile *profile,
    uint64_t *iterations,
    uint32_t *hypotheses_written, bool *mapping_committed, AccessCarveState *state, AccessSolverState *record) {
  if (!work || !candidate || !*candidate || !trial_data || !trial_mapping
      || !partial_mapping || !solution_mapping || !partial_progress
      || !partial_repair_offset || !partial_mapping_blocks
      || !profile || !iterations
      || !hypotheses_written
      || !mapping_committed || prefix_blocks >= total_blocks) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t remaining = total_blocks - prefix_blocks;
  const int64_t previous = trial_mapping[prefix_blocks - 1];
  const uint64_t image_blocks =
      filemirror_apparent_blocks(scalpel_state.filemirror);

  if (previous < 0 || (uint64_t)previous + 1 > image_blocks
      || remaining > image_blocks - ((uint64_t)previous + 1)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t first = (uint64_t)previous + 1;
  const uint64_t max_skip = image_blocks - first - remaining;
  AccessLayout gap_layout;
  const uint32_t page_size = access_header_parse(
      trial_data, target_length, &gap_layout) ? gap_layout.page_size : 0;
  AccessGapProgress *cursor = &record->progress.gap;

  *mapping_committed = false;

  for (uint64_t skip = cursor->next_skip; skip <= max_skip; skip++) {
    const uint64_t source_start = first + skip;

    if (source_start <= INT64_MAX
        && access_reassembly_range_available(
            *candidate, (int64_t)source_start, remaining,
            prefix_blocks, -1, 0)
        && access_reassembly_copy_run(
            trial_data, target_length, prefix_blocks,
            (int64_t)source_start, remaining)) {
      for (uint64_t offset = 0; offset < remaining; offset++) {
        trial_mapping[prefix_blocks + offset] =
            (int64_t)(source_start + offset);
      }

      const bool preferred = skip == preferred_skip;
      uint64_t supported_mapping_blocks = prefix_blocks;
      uint64_t terminal_zero_blocks = 0;

      if (preferred) {
        for (uint64_t offset = 0; offset < remaining; offset++) {
          const int64_t apparent = (int64_t)(source_start + offset);
          const int64_t actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, apparent);

          if (actual < 0
              || !filemirror_actual_block_is_zero(
                     scalpel_state.filemirror, actual)) {
            continue;
          }

          uint64_t end = offset;

          while (end < remaining) {
            const int64_t zero_apparent =
                (int64_t)(source_start + end);
            const int64_t zero_actual = filemirror_actual_blocknumber(
                scalpel_state.filemirror, zero_apparent);

            if (zero_actual < 0
                || !filemirror_actual_block_is_zero(
                       scalpel_state.filemirror, zero_actual)) {
              break;
            }
            end++;
          }
          if (end == remaining) {
            terminal_zero_blocks = prefix_blocks + offset;
          }
          if (end < remaining) {
            const int64_t following_apparent =
                (int64_t)(source_start + end);
            const int64_t following_actual = filemirror_actual_blocknumber(
                scalpel_state.filemirror, following_apparent);
            const BlockValidationDecision following_confidence =
                following_actual < 0 ? BLOCK_CONFIDENCE_INVALID
                : filemirror_get_blocktype(
                      scalpel_state.filemirror, following_actual,
                      (*candidate)->needleidx);
            const bool complete_page_span =
                access_reassembly_span_covers_complete_pages(
                    prefix_blocks + offset, end - offset, page_size);

            if (following_confidence >= ACCESS_BLOCK_CONFIDENCE
                && complete_page_span) {
              supported_mapping_blocks = prefix_blocks + offset;
            }
          }
          if (supported_mapping_blocks > prefix_blocks || end >= remaining) {
            break;
          }
          offset = end - 1;
        }
      }

      bool valid = false;
      uint64_t progress = 0;
      uint64_t repair_offset = 0;
      AccessProfile trial_profile = ACCESS_PROFILE_UNKNOWN;

      access_reassembly_parse_trial(trial_data, target_length, &valid,
                                    &progress, &repair_offset,
                                    &trial_profile);
      if (!valid) {
        if (preferred && page_size == scalpel_state.blocksize) {
          access_reassembly_write_free_gap(
              *candidate, trial_data, trial_mapping, total_blocks, target_length,
              prefix_blocks, skip, preferred_skip, page_size);
        }
        access_reassembly_write_gap_seams(
            *candidate, trial_mapping, total_blocks, target_length,
            prefix_blocks, skip, page_size, progress, repair_offset);
      }
      if (preferred && !valid && terminal_zero_blocks > prefix_blocks) {
        const uint64_t terminal_boundary = access_reassembly_terminal_boundary(
            trial_data, target_length, trial_mapping, terminal_zero_blocks);

        if (terminal_boundary != 0) {
          supported_mapping_blocks = terminal_boundary;
        }
      }
      if (scalpel_state.mode_verbose && skip == preferred_skip) {
        lock_fprintf(
            stdout,
            "Access preferred ordered gap width %" PRIu64
            " reached byte %" PRIu64 ", repair offset %" PRIu64
            ", complete=%s.\n",
            skip, progress, repair_offset, valid ? "true" : "false");
      }
      if (valid) {
        const BlockValidationDecision confidence =
            access_reassembly_run_confidence(
                *candidate, (int64_t)source_start, remaining);
        uint32_t boundary_score = 0;

        if (access_reassembly_boundary_separated(
                *candidate, (int64_t)source_start - 1)) {
          boundary_score++;
        }
        if (access_reassembly_boundary_separated(
                *candidate, (int64_t)(source_start + remaining))) {
          boundary_score++;
        }
        const bool better =
            !cursor->have_complete || preferred > cursor->complete_preferred
            || (preferred == cursor->complete_preferred
                && confidence > cursor->complete_confidence)
            || (preferred == cursor->complete_preferred
                && confidence == cursor->complete_confidence
                && boundary_score > cursor->complete_boundary_score)
            || (preferred == cursor->complete_preferred
                && confidence == cursor->complete_confidence
                && boundary_score == cursor->complete_boundary_score
                && skip < cursor->complete_skip);

        if (better) {
          memcpy(solution_mapping, trial_mapping,
                 total_blocks * sizeof(*solution_mapping));
          cursor->complete_confidence = confidence;
          cursor->complete_boundary_score = boundary_score;
          cursor->complete_skip = skip;
          cursor->complete_preferred = preferred;
          cursor->complete_profile = trial_profile;
          cursor->have_complete = true;
        }
        // A fully parsed mapping at the detected physical gap is committed
        // below, so no alternative gap width can supersede it.
        if (preferred) {
          break;
        }
      }
      else if (progress > current_progress
               || supported_mapping_blocks > prefix_blocks) {
        uint64_t progressed_blocks = CEILDIV(
            progress, scalpel_state.blocksize);

        if (progressed_blocks > total_blocks) {
          progressed_blocks = total_blocks;
        }
        uint64_t mapping_blocks = progressed_blocks;

        if (supported_mapping_blocks > prefix_blocks) {
          mapping_blocks = supported_mapping_blocks;
        }
        const uint64_t extension_blocks = mapping_blocks > prefix_blocks
            ? mapping_blocks - prefix_blocks : 1;
        const BlockValidationDecision confidence =
            access_reassembly_run_confidence(
                *candidate, (int64_t)source_start, extension_blocks);
        const bool extends_prefix = mapping_blocks > prefix_blocks;
        const bool supported = confidence >= ACCESS_BLOCK_CONFIDENCE;
        const bool preferred_mapping = preferred && extends_prefix;
        const bool better =
            preferred_mapping > cursor->partial_preferred
            || (preferred_mapping == cursor->partial_preferred
                && extends_prefix > cursor->partial_extends_prefix)
            || (preferred_mapping == cursor->partial_preferred
                && extends_prefix == cursor->partial_extends_prefix
                && skip < cursor->partial_skip)
            || (preferred_mapping == cursor->partial_preferred
                && extends_prefix == cursor->partial_extends_prefix
                && skip == cursor->partial_skip
                && supported > cursor->partial_supported)
            || (preferred_mapping == cursor->partial_preferred
                && extends_prefix == cursor->partial_extends_prefix
                && skip == cursor->partial_skip
                && supported == cursor->partial_supported
                && progress > *partial_progress)
            || (preferred_mapping == cursor->partial_preferred
                && extends_prefix == cursor->partial_extends_prefix
                && skip == cursor->partial_skip
                && supported == cursor->partial_supported
                && progress == *partial_progress
                && confidence > cursor->partial_confidence);

        if (better) {
          if (scalpel_state.mode_verbose) {
            lock_fprintf(
                stdout,
                "Access ordered reconstruction advanced to byte "
                "%" PRIu64 " with gap width %" PRIu64
                ", repair offset %" PRIu64 ", and confidence %u.\n",
                progress, skip, repair_offset,
                (unsigned int)confidence);
          }
          memcpy(partial_mapping, trial_mapping,
                 total_blocks * sizeof(*partial_mapping));
          *partial_progress = progress;
          *partial_repair_offset = repair_offset;
          *partial_mapping_blocks = mapping_blocks;
          cursor->partial_confidence = confidence;
          cursor->partial_skip = skip;
          cursor->partial_extends_prefix = extends_prefix;
          cursor->partial_supported = supported;
          cursor->partial_preferred = preferred_mapping;
        }
      }
    }
    cursor->next_skip = skip + 1;
    if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)) {
      return ACCESS_RECOVERY_INTERRUPTED;
    }
  }
  if (scalpel_state.mode_verbose && *partial_progress > current_progress) {
    lock_fprintf(stdout,
                 "Access ordered reconstruction stopped at byte "
                 "%" PRIu64 " with gap width %" PRIu64
                 " and confidence %u.\n",
                 *partial_progress, cursor->partial_skip,
                 (unsigned int)cursor->partial_confidence);
  }
  if (cursor->have_complete) {
    if (!cursor->complete_preferred && cursor->partial_preferred
        && cursor->complete_confidence < ACCESS_BLOCK_CONFIDENCE) {
      return ACCESS_RECOVERY_MATCH;
    }
    if (scalpel_state.mode_verbose) {
      lock_fprintf(
          stdout,
          "Access ordered reconstruction retained gap width %" PRIu64
          " at logical block %" PRIu64
          " with confidence %u and boundary score %u.\n",
          cursor->complete_skip, prefix_blocks,
          (unsigned int)cursor->complete_confidence, cursor->complete_boundary_score);
    }
    if (cursor->complete_preferred) {
      BlockVector *original = NULL;

      clone_blockvector((*candidate)->b, &original, true);
      if (access_reassembly_commit_mapping(
              *candidate, solution_mapping, total_blocks, target_length,
              &cursor->complete_profile)) {
        free_blockvector(&original);
        *profile = cursor->complete_profile;
        *mapping_committed = true;
        return ACCESS_RECOVERY_MATCH;
      }
      free_blockvector(&(*candidate)->b);
      (*candidate)->b = original;
    }

    const bool written = access_reassembly_write_mapping_hypothesis(
        *candidate, solution_mapping, total_blocks, target_length,
        cursor->complete_profile);

    if (written) {
      (*hypotheses_written)++;
    }
    *profile = cursor->complete_profile;
    return ACCESS_RECOVERY_MATCH;
  }
  return *partial_mapping_blocks > prefix_blocks
      ? ACCESS_RECOVERY_MATCH : ACCESS_RECOVERY_NO_MATCH;
}

static inline AccessRecoveryResult access_reassembly_try_gap(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t current_progress,
    uint64_t preferred_skip, uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    int64_t *solution_mapping, uint64_t *partial_progress,
    uint64_t *partial_repair_offset, uint64_t *partial_mapping_blocks,
    AccessProfile *profile,
    uint64_t *iterations,
    uint32_t *hypotheses_written, bool *mapping_committed, AccessCarveState *state) {
  AccessSolverState *record = access_solver_state(
      state, preferred_skip == UINT64_MAX ? 1 : 0, *candidate,
      prefix_blocks, total_blocks, target_length, preferred_skip,
      *partial_progress, *partial_repair_offset, *partial_mapping_blocks,
      *profile, *hypotheses_written, partial_mapping);
  AccessSolverProgress *p = &record->progress;
  if (!p->finished) {
    p->result = access_reassembly_gap_search(
        work, candidate, uuidp, uuidc, prefix_blocks, total_blocks,
        target_length, current_progress, preferred_skip, trial_data,
        trial_mapping, record->partial_mapping, record->solution_mapping,
        &p->partial_progress, &p->partial_repair_offset, &p->partial_mapping_blocks,
        &p->profile, iterations, &p->hypotheses_written, &p->mapping_committed,
        state, record);
    p->finished = p->result != ACCESS_RECOVERY_INTERRUPTED;
  }
  memcpy(partial_mapping, record->partial_mapping, total_blocks * sizeof(*partial_mapping));
  memcpy(solution_mapping, record->solution_mapping, total_blocks * sizeof(*solution_mapping));
  *partial_progress = p->partial_progress;
  *partial_repair_offset = p->partial_repair_offset;
  *partial_mapping_blocks = p->partial_mapping_blocks;
  *profile = p->profile;
  *hypotheses_written = p->hypotheses_written;
  *mapping_committed = p->mapping_committed;
  return p->result;
}

// Reconstruct one displaced contiguous run. Fragmentator-style displacement
// leaves an equal-sized physical hole at the logical run position, so the
// ordered suffix begins after that hole. Physical isolation distinguishes a
// relocated run from compatible pages inside another database; confidence and
// reservations then rank mappings that pass local checks and complete parsing.
// Every byte-distinct mapping in the best successful rank remains available as
// a PROMISING alternative.
//
static inline AccessRecoveryResult access_reassembly_displaced_search(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t preferred_run_length,
    uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    uint64_t *partial_progress, uint64_t *partial_repair_offset,
    uint64_t *partial_mapping_blocks,
    AccessProfile *profile, uint64_t *iterations,
    uint32_t *hypotheses_written, bool *strong_hypothesis,
    bool *partial_has_file_local_support, bool *mapping_committed,
    AccessCarveState *state, AccessSolverState *record) {
  if (!work || !candidate || !*candidate || !trial_data || !trial_mapping
      || !partial_mapping || !partial_progress || !partial_repair_offset
      || !partial_mapping_blocks
      || !profile || !iterations
      || !hypotheses_written || !strong_hypothesis
      || !partial_has_file_local_support || !mapping_committed
      || prefix_blocks == 0 || prefix_blocks >= total_blocks) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t remaining = total_blocks - prefix_blocks;
  const int64_t previous = trial_mapping[prefix_blocks - 1];
  const uint64_t image_blocks =
      filemirror_apparent_blocks(scalpel_state.filemirror);
  AccessDisplacedProgress *cursor = &record->progress.displaced;

  if (previous < 0) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  bool fragmented_prefix = false;

  for (uint64_t slot = 1; slot < prefix_blocks; slot++) {
    const int64_t prior = trial_mapping[slot - 1];
    const int64_t apparent = trial_mapping[slot];

    if (prior < 0 || apparent < 0 || prior == INT64_MAX
        || apparent != prior + 1) {
      fragmented_prefix = true;
      break;
    }
  }
  uint8_t page_scratch[ACCESS_JET4_PAGE_SIZE];
  uint8_t target_scratch[ACCESS_JET4_PAGE_SIZE];


  const bool have_preferred_run = preferred_run_length != 0
      && preferred_run_length <= remaining;

  for (uint64_t run_index = cursor->next_run; run_index < remaining; run_index++) {
    uint64_t run_length = run_index + 1;

    if (have_preferred_run) {
      if (run_index == 0) {
        run_length = preferred_run_length;
      }
      else if (run_index < preferred_run_length) {
        run_length = run_index;
      }
      else {
        run_length = run_index + 1;
      }
    }

    if ((uint64_t)previous + 1 > UINT64_MAX - run_length) {
      break;
    }
    const uint64_t suffix_start =
        (uint64_t)previous + 1 + run_length;
    const uint64_t suffix_count = remaining - run_length;
    uint64_t suffix_supported_count = suffix_count;

    if (suffix_start > INT64_MAX
        || (suffix_count != 0
            && !access_reassembly_range_available(
                *candidate, (int64_t)suffix_start, suffix_count,
                prefix_blocks, -1, 0))) {
      continue;
    }
    if (suffix_count != 0
        && !access_reassembly_copy_run(
            trial_data, target_length, prefix_blocks + run_length,
            (int64_t)suffix_start, suffix_count)) {
      continue;
    }
    for (uint64_t offset = 0; offset < suffix_count; offset++) {
      trial_mapping[prefix_blocks + run_length + offset] =
          (int64_t)(suffix_start + offset);
    }

    for (uint64_t offset = 0; offset < suffix_count; offset++) {
      const int64_t apparent = (int64_t)(suffix_start + offset);
      const int64_t actual = filemirror_actual_blocknumber(
          scalpel_state.filemirror, apparent);

      if (actual < 0
          || !filemirror_actual_block_is_zero(
                 scalpel_state.filemirror, actual)) {
        continue;
      }
      uint64_t end = offset;

      while (end < suffix_count) {
        const int64_t zero_apparent = (int64_t)(suffix_start + end);
        const int64_t zero_actual = filemirror_actual_blocknumber(
            scalpel_state.filemirror, zero_apparent);

        if (zero_actual < 0
            || !filemirror_actual_block_is_zero(
                   scalpel_state.filemirror, zero_actual)) {
          break;
        }
        end++;
      }
      if (end < suffix_count) {
        const int64_t following_apparent =
            (int64_t)(suffix_start + end);
        const int64_t following_actual = filemirror_actual_blocknumber(
            scalpel_state.filemirror, following_apparent);
        const BlockValidationDecision following_confidence =
            following_actual < 0 ? BLOCK_CONFIDENCE_INVALID
            : filemirror_get_blocktype(
                  scalpel_state.filemirror, following_actual,
                  (*candidate)->needleidx);

        if (scalpel_state.blocksize >= record->layout.page_size
            && following_confidence >= ACCESS_BLOCK_CONFIDENCE
            && access_reassembly_span_covers_complete_pages(
                   prefix_blocks + run_length + offset,
                   end - offset, record->layout.page_size)) {
          suffix_supported_count = offset;
        }
      }
      break;
    }

    const uint64_t suffix_slot = prefix_blocks + run_length;

    if (suffix_slot > UINT64_MAX / (uint64_t)scalpel_state.blocksize) {
      continue;
    }
    const uint64_t suffix_offset =
        suffix_slot * (uint64_t)scalpel_state.blocksize;

    if (suffix_supported_count != 0) {
      if (suffix_offset >= target_length) {
        continue;
      }
      uint64_t suffix_validation_length = target_length - suffix_offset;

      if (suffix_supported_count
          <= UINT64_MAX / (uint64_t)scalpel_state.blocksize) {
        const uint64_t supported_length =
            suffix_supported_count * (uint64_t)scalpel_state.blocksize;

        if (supported_length < suffix_validation_length) {
          suffix_validation_length = supported_length;
        }
      }
      if (!access_reassembly_pages_valid(
              trial_data, target_length, &record->layout, suffix_offset,
              suffix_validation_length, page_scratch,
              target_scratch, false)) {
        continue;
      }
    }

    if (run_length > image_blocks) {
      break;
    }
    const uint64_t last_source = image_blocks - run_length;

    const int64_t excluded_first = suffix_count == 0
                                       ? -1 : (int64_t)suffix_start;
    for (uint64_t source_start = run_index == cursor->next_run ? cursor->next_source : 0; source_start <= last_source;
         source_start++) {
      if (source_start <= (uint64_t)INT64_MAX - run_length
          && access_reassembly_range_available(
              *candidate, (int64_t)source_start, run_length,
              prefix_blocks, excluded_first, suffix_count)
          && access_reassembly_copy_run(
              trial_data, target_length, prefix_blocks,
              (int64_t)source_start, run_length)
          && access_reassembly_pages_valid(
              trial_data, target_length, &record->layout,
              prefix_blocks * (uint64_t)scalpel_state.blocksize,
              run_length * (uint64_t)scalpel_state.blocksize,
              page_scratch, target_scratch, true)) {
        for (uint64_t offset = 0; offset < run_length; offset++) {
          trial_mapping[prefix_blocks + offset] =
              (int64_t)(source_start + offset);
        }

        bool valid = false;
        uint64_t progress = 0;
        uint64_t repair_offset = 0;
        AccessProfile trial_profile = ACCESS_PROFILE_UNKNOWN;

        access_reassembly_parse_trial(trial_data, target_length, &valid,
                                      &progress, &repair_offset,
                                      &trial_profile);
        AccessRunRank rank;
        const bool matches_preferred = have_preferred_run
            && run_length == preferred_run_length;

        rank.structure_score = access_reassembly_run_structure_score(
            trial_data, target_length, &record->layout,
            prefix_blocks * (uint64_t)scalpel_state.blocksize,
            run_length * (uint64_t)scalpel_state.blocksize,
            page_scratch);
        rank.confidence = access_reassembly_run_confidence(
            *candidate, (int64_t)source_start, run_length);
        rank.reservations = access_reassembly_run_reservations(
            (int64_t)source_start, run_length);
        rank.boundary_score = 0;
        if (access_reassembly_boundary_separated(
                *candidate, (int64_t)source_start - 1)) {
          rank.boundary_score++;
        }
        if (access_reassembly_boundary_separated(
                *candidate,
                (int64_t)(source_start + run_length))) {
          rank.boundary_score++;
        }
        if (valid) {
          AccessRunRank best_rank = {
            cursor->best_structure_score, cursor->best_confidence,
            cursor->best_reservations, cursor->best_boundary_score
          };
          const bool preferred_better = fragmented_prefix
              && matches_preferred && !cursor->best_matches_preferred;
          const bool same_preference = !fragmented_prefix
              || matches_preferred == cursor->best_matches_preferred;
          const int rank_comparison = cursor->have_best
              ? access_reassembly_compare_run_rank(
                    &rank, &best_rank) : 1;
          const bool better = !cursor->have_best
              || preferred_better
              || (same_preference
                  && (rank_comparison > 0
                      || (rank_comparison == 0
                          && run_length < cursor->best_run_length)));

          if (better) {
            if (scalpel_state.mode_verbose) {
              lock_fprintf(
                  stdout,
                  "Access displaced reconstruction selected run length "
                  "%" PRIu64 " from apparent block %" PRIu64
                  " at logical block %" PRIu64
                  " with structure score %u, confidence %u, reservations "
                  "%" PRId64 ", and boundary score %u.\n",
                  run_length, source_start, prefix_blocks,
                  rank.structure_score,
                  (unsigned int)rank.confidence, rank.reservations,
                  rank.boundary_score);
            }
            *profile = trial_profile;
            cursor->have_best = true;
            cursor->ambiguous = false;
            cursor->best_structure_score = rank.structure_score;
            cursor->best_confidence = rank.confidence;
            cursor->best_reservations = rank.reservations;
            cursor->best_boundary_score = rank.boundary_score;
            cursor->best_run_length = run_length;
            cursor->best_matches_preferred = matches_preferred;
            cursor->best_sources[0] = source_start;
            cursor->best_source_count = 1;
          }
          else if (rank_comparison == 0
                   && run_length == cursor->best_run_length
                   && source_start != cursor->best_sources[0]) {
            if (scalpel_state.mode_verbose) {
              lock_fprintf(
                  stdout,
                  "Access displaced reconstruction has another "
                  "top-ranked run length %" PRIu64
                  " from apparent block %" PRIu64 ".\n",
                  run_length, source_start);
            }
            cursor->ambiguous = true;
            if (cursor->best_source_count < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT) {
              cursor->best_sources[cursor->best_source_count++] = source_start;
            }
          }

          // Page numbers and row links can repeat across independent
          // databases. Keep a bounded set at each structural rank so strong
          // evidence from one database cannot erase the correct lower-ranked
          // physical hypothesis for another database.
          uint32_t hypothesis_level = rank.structure_score;

          if (hypothesis_level >= ACCESS_REASSEMBLY_STRUCTURE_LEVELS) {
            hypothesis_level = ACCESS_REASSEMBLY_STRUCTURE_LEVELS - 1;
          }
          AccessRunRank hypothesis_rank = rank;
          AccessRunRank best_hypothesis_rank = {
            rank.structure_score, cursor->hypothesis_confidence[hypothesis_level],
            cursor->hypothesis_reservations[hypothesis_level],
            cursor->hypothesis_boundary_score[hypothesis_level]
          };

          hypothesis_rank.reservations = 0;
          best_hypothesis_rank.reservations = 0;
          const bool hypothesis_preferred_better = fragmented_prefix
              && matches_preferred
              && !cursor->hypothesis_matches_preferred[hypothesis_level];
          const bool same_hypothesis_preference = !fragmented_prefix
              || matches_preferred
                     == cursor->hypothesis_matches_preferred[hypothesis_level];
          const int hypothesis_comparison =
              cursor->have_hypothesis_rank[hypothesis_level]
              ? access_reassembly_compare_run_rank(
                    &hypothesis_rank, &best_hypothesis_rank) : 1;
          const bool better_hypothesis =
              !cursor->have_hypothesis_rank[hypothesis_level]
              || hypothesis_preferred_better
              || (same_hypothesis_preference
                  && (hypothesis_comparison > 0
                      || (hypothesis_comparison == 0
                          && run_length
                                 < cursor->hypothesis_run_length[hypothesis_level])));

          if (better_hypothesis) {
            cursor->have_hypothesis_rank[hypothesis_level] = true;
            cursor->hypothesis_matches_preferred[hypothesis_level] =
                matches_preferred;
            cursor->hypothesis_confidence[hypothesis_level] = rank.confidence;
            cursor->hypothesis_reservations[hypothesis_level] = rank.reservations;
            cursor->hypothesis_boundary_score[hypothesis_level] =
                rank.boundary_score;
            cursor->hypothesis_run_length[hypothesis_level] = run_length;
            cursor->hypothesis_sources[hypothesis_level][0] = source_start;
            cursor->hypothesis_run_lengths[hypothesis_level][0] = run_length;
            cursor->hypothesis_profiles[hypothesis_level][0] = trial_profile;
            cursor->hypothesis_count[hypothesis_level] = 1;
          }
          else if (same_hypothesis_preference
                   && hypothesis_comparison == 0
                   && run_length
                          == cursor->hypothesis_run_length[hypothesis_level]
                   && cursor->hypothesis_count[hypothesis_level]
                          < ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT) {
            const uint32_t index = cursor->hypothesis_count[hypothesis_level];

            cursor->hypothesis_sources[hypothesis_level][index] = source_start;
            cursor->hypothesis_run_lengths[hypothesis_level][index] = run_length;
            cursor->hypothesis_profiles[hypothesis_level][index] = trial_profile;
            cursor->hypothesis_count[hypothesis_level]++;
          }
        }
        else {
          const uint64_t candidate_mapping_blocks =
              prefix_blocks + run_length + suffix_supported_count;

          if (candidate_mapping_blocks > prefix_blocks) {
            const int rank_comparison = cursor->have_partial
                ? access_reassembly_compare_run_rank(
                      &rank, &cursor->best_partial_rank) : 1;
            const bool better = !cursor->have_partial
                || matches_preferred > cursor->partial_matches_preferred
                || (matches_preferred == cursor->partial_matches_preferred
                    && progress > cursor->best_partial_progress)
                || (matches_preferred == cursor->partial_matches_preferred
                    && progress == cursor->best_partial_progress
                    && repair_offset > cursor->best_partial_repair_offset)
                || (matches_preferred == cursor->partial_matches_preferred
                    && progress == cursor->best_partial_progress
                    && repair_offset == cursor->best_partial_repair_offset
                    && rank_comparison > 0)
                || (matches_preferred == cursor->partial_matches_preferred
                    && progress == cursor->best_partial_progress
                    && repair_offset == cursor->best_partial_repair_offset
                    && rank_comparison == 0
                    && run_length < cursor->best_partial_run_length);

            if (better) {
              memcpy(partial_mapping, trial_mapping,
                     total_blocks * sizeof(*partial_mapping));
              cursor->have_partial = true;
              cursor->partial_ambiguous = false;
              cursor->partial_matches_preferred = matches_preferred;
              cursor->best_partial_progress = progress;
              cursor->best_partial_repair_offset = repair_offset;
              cursor->best_partial_blocks = candidate_mapping_blocks;
              cursor->best_partial_run_length = run_length;
              cursor->best_partial_source = source_start;
              cursor->best_partial_rank = rank;
              cursor->best_partial_profile = trial_profile;
            }
            else if (matches_preferred == cursor->partial_matches_preferred
                     && progress == cursor->best_partial_progress
                     && repair_offset == cursor->best_partial_repair_offset
                     && rank_comparison == 0
                     && run_length == cursor->best_partial_run_length
                     && !access_reassembly_mappings_equal(
                         partial_mapping, trial_mapping, total_blocks,
                         target_length)) {
              cursor->partial_ambiguous = true;
            }
          }
        }
      }
      cursor->next_run = run_index;
      cursor->next_source = source_start + 1;
      if (access_reassembly_poll(work, candidate, uuidp, uuidc,
                                 iterations, state)) {
        return ACCESS_RECOVERY_INTERRUPTED;
      }
    }
    cursor->next_run = run_index + 1;
    cursor->next_source = 0;
    if (cursor->have_best && cursor->best_boundary_score == 2
        && cursor->best_run_length == run_length) {
      break;
    }
  }
  if (!cursor->have_best) {
    if (cursor->have_partial && !cursor->partial_ambiguous) {
      const bool repairs_allocated_page =
          access_reassembly_span_contains_allocated_page(
              prefix_blocks, cursor->best_partial_run_length, &record->layout);
      *partial_has_file_local_support = repairs_allocated_page
          && cursor->best_partial_rank.structure_score >= 4
          && cursor->best_partial_rank.confidence >= ACCESS_BLOCK_CONFIDENCE
          && cursor->best_partial_rank.boundary_score == 2;
      if (scalpel_state.mode_verbose) {
        lock_fprintf(
            stdout,
            "Access displaced partial selected run length %" PRIu64
            " from apparent block %" PRIu64
            " at logical block %" PRIu64
            " with structure score %u, confidence %u, reservations "
            "%" PRId64 ", boundary score %u, and allocated-page "
            "support=%s.\n",
            cursor->best_partial_run_length, cursor->best_partial_source, prefix_blocks,
            cursor->best_partial_rank.structure_score,
            (unsigned int)cursor->best_partial_rank.confidence,
            cursor->best_partial_rank.reservations,
            cursor->best_partial_rank.boundary_score,
            repairs_allocated_page ? "true" : "false");
      }
      *partial_progress = cursor->best_partial_progress;
      *partial_repair_offset = cursor->best_partial_repair_offset;
      *partial_mapping_blocks = cursor->best_partial_blocks;
      *profile = cursor->best_partial_profile;
      return ACCESS_RECOVERY_MATCH;
    }
    return cursor->partial_ambiguous
        ? ACCESS_RECOVERY_AMBIGUOUS : ACCESS_RECOVERY_NO_MATCH;
  }

  const uint64_t suffix_start =
      (uint64_t)previous + 1 + cursor->best_run_length;
  const uint64_t suffix_count = remaining - cursor->best_run_length;

  for (uint64_t offset = 0; offset < suffix_count; offset++) {
    trial_mapping[prefix_blocks + cursor->best_run_length + offset] =
        (int64_t)(suffix_start + offset);
  }

  for (uint64_t offset = 0; offset < cursor->best_run_length; offset++) {
    trial_mapping[prefix_blocks + offset] =
        (int64_t)(cursor->best_sources[0] + offset);
  }

  // Continue a unique, physically isolated, file-local repair in the live
  // candidate. The next loop can then detect and repair a later discontinuity.
  if (!cursor->ambiguous && cursor->best_source_count == 1 && cursor->best_boundary_score == 2
      && cursor->best_structure_score >= 4) {
    BlockVector *original = NULL;

    clone_blockvector((*candidate)->b, &original, true);
    if (access_reassembly_commit_mapping(
            *candidate, trial_mapping, total_blocks, target_length,
            profile)) {
      free_blockvector(&original);
      *mapping_committed = true;
      return ACCESS_RECOVERY_MATCH;
    }
    free_blockvector(&(*candidate)->b);
    (*candidate)->b = original;
  }

  // An unbounded run can be an interior slice of an unrelated database, so
  // retain one fallback per structural rank. Preserve every bounded candidate
  // tied on confidence and physical isolation at that rank.
  uint32_t written_here = 0;
  uint32_t total_hypothesis_count = 0;
  bool wrote_bounded_hypothesis = false;

  for (uint32_t level = 0;
       level < ACCESS_REASSEMBLY_STRUCTURE_LEVELS; level++) {
    if (!cursor->have_hypothesis_rank[level]) {
      continue;
    }
    total_hypothesis_count += cursor->hypothesis_count[level];
    const uint32_t write_count = cursor->hypothesis_boundary_score[level] == 0
                                     ? 1 : cursor->hypothesis_count[level];

    for (uint32_t index = 0; index < write_count; index++) {
      const uint64_t run_length =
          cursor->hypothesis_run_lengths[level][index];
      const uint64_t source_start = cursor->hypothesis_sources[level][index];
      const uint64_t hypothesis_suffix_start =
          (uint64_t)previous + 1 + run_length;
      const uint64_t hypothesis_suffix_count = remaining - run_length;

      for (uint64_t offset = 0; offset < run_length; offset++) {
        trial_mapping[prefix_blocks + offset] =
            (int64_t)(source_start + offset);
      }
      for (uint64_t offset = 0;
           offset < hypothesis_suffix_count; offset++) {
        trial_mapping[prefix_blocks + run_length + offset] =
            (int64_t)(hypothesis_suffix_start + offset);
      }
      if (access_reassembly_write_mapping_hypothesis(
              *candidate, trial_mapping, total_blocks, target_length,
              cursor->hypothesis_profiles[level][index])) {
        written_here++;
        if (cursor->hypothesis_boundary_score[level] == 2) {
          wrote_bounded_hypothesis = true;
        }
      }
    }
  }
  *hypotheses_written += written_here;
  *strong_hypothesis = wrote_bounded_hypothesis;
  return cursor->ambiguous || total_hypothesis_count > 1
      ? ACCESS_RECOVERY_AMBIGUOUS : ACCESS_RECOVERY_MATCH;
}

static inline AccessRecoveryResult access_reassembly_try_displaced_run(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t prefix_blocks, uint64_t total_blocks,
    uint64_t target_length, uint64_t preferred_run_length,
    uint8_t *trial_data,
    int64_t *trial_mapping, int64_t *partial_mapping,
    uint64_t *partial_progress, uint64_t *partial_repair_offset,
    uint64_t *partial_mapping_blocks,
    AccessProfile *profile, uint64_t *iterations,
    uint32_t *hypotheses_written, bool *strong_hypothesis,
    bool *partial_has_file_local_support, bool *mapping_committed, AccessCarveState *state) {
  const unsigned index = preferred_run_length == UINT64_MAX ? 3 : 2;
  AccessSolverState *record = access_solver_state(
      state, index, *candidate, prefix_blocks, total_blocks, target_length,
      preferred_run_length, *partial_progress, *partial_repair_offset,
      *partial_mapping_blocks, *profile, *hypotheses_written, partial_mapping);
  if (!record->progress.displaced.layout_ready) {
    (void)access_parse(trial_data, target_length, &record->layout);
    record->progress.displaced.layout_ready = true;
  }
  AccessSolverProgress *p = &record->progress;
  if (!p->finished) {
    p->result = access_reassembly_displaced_search(
        work, candidate, uuidp, uuidc, prefix_blocks, total_blocks,
        target_length, preferred_run_length, trial_data, trial_mapping,
        record->partial_mapping, &p->partial_progress, &p->partial_repair_offset,
        &p->partial_mapping_blocks, &p->profile, iterations, &p->hypotheses_written,
        &p->strong_hypothesis, &p->file_local_support, &p->mapping_committed,
        state, record);
    p->finished = p->result != ACCESS_RECOVERY_INTERRUPTED;
  }
  memcpy(partial_mapping, record->partial_mapping, total_blocks * sizeof(*partial_mapping));
  *partial_progress = p->partial_progress;
  *partial_repair_offset = p->partial_repair_offset;
  *partial_mapping_blocks = p->partial_mapping_blocks;
  *profile = p->profile;
  *hypotheses_written = p->hypotheses_written;
  *strong_hypothesis = p->strong_hypothesis;
  *partial_has_file_local_support = p->file_local_support;
  *mapping_committed = p->mapping_committed;
  return p->result;
}

// Repair a database at the first logical page rejected by the Jet or ACE
// parser. Ordered-tail and displaced-run proofs are attempted before the
// single-page fallback, and only candidates that move the structural frontier
// forward are retained.
//
static inline void access_reassembly(ThreadWork *work,
                                     CarveInfo **candidate,
                                     uuid_string_t uuidp,
                                     uuid_string_t uuidc) {
  if (!candidate || !*candidate || !(*candidate)->b || scalpel_state.blocksize == 0) {
    if (candidate && *candidate) {
      destroy_candidate(candidate);
    }
    return;
  }
  normalize_blockvector((*candidate)->b);
  inflate_blockvector((*candidate)->b);
  AccessCarveState *state = carve_get_state((*candidate)->carvehashkey);
  if (!state) {
    state = calloc(1, sizeof(*state));
    check_memory_allocation(state, __LINE__, __FILE__, "Access search state");
    state->progress.magic = ACCESS_SEARCH_MAGIC;
    state->progress.retained_blocks = blockvector_get_num_blocks((*candidate)->b);
    state->progress.last_reviewed_repair_blocks = UINT64_MAX;
    state->progress.prefix_view = access_prefix_view(*candidate);
  }
  else if (!XXH128_isEqual(state->progress.view, validator_search_view(*candidate))) {
    access_search_reset(state);
    // A completed review cannot exclude alternatives in a changed source view.
    state->progress.have_last_reviewed_mapping = false;
  }
  access_reassembly_continue(work, candidate, uuidp, uuidc, state);
  access_free_carve_state((void **)&state);
}

// Extend a retained trailing zero run only when the unchanged ordered mapping
// has a relationship failure in that run. Scratch continuation bytes are not
// retained; the existing solvers still decide whether any repair is acceptable.
//
static inline AccessRecoveryResult access_reassembly_endpoint_boundary(
    ThreadWork *work, CarveInfo **candidate, uuid_string_t uuidp,
    uuid_string_t uuidc, uint64_t first_block, uint64_t retained_blocks,
    uint64_t target_length, uint8_t *trial_data, const int64_t *trial_mapping,
    const AccessLayout *support_layout, uint64_t *run_width,
    uint64_t *iterations, AccessCarveState *state) {
  const uint64_t blocksize = scalpel_state.blocksize;

  if (!work || !candidate || !*candidate || !(*candidate)->b
      || !trial_data || !trial_mapping || !support_layout || !run_width
      || !iterations || !state || blocksize == 0
      || target_length == 0 || target_length > SIZE_MAX
      || target_length > UINT64_MAX - (blocksize - 1)
      || first_block == 0 || first_block >= retained_blocks
      || retained_blocks > blockvector_get_num_blocks((*candidate)->b)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t target_blocks = CEILDIV(target_length, blocksize);
  const int64_t first_apparent = trial_mapping[first_block];

  if (first_apparent < 0 || retained_blocks >= target_blocks
      || target_blocks - first_block - 1
             > (uint64_t)(INT64_MAX - first_apparent)
      || !access_reassembly_range_available(
             *candidate, first_apparent, target_blocks - first_block,
             first_block, -1, 0)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }

  uint64_t end = retained_blocks;

  while (end < target_blocks) {
    const int64_t apparent = first_apparent + (int64_t)(end - first_block);
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);

    if (actual < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
      return ACCESS_RECOVERY_NO_MATCH;
    }
    if (!filemirror_actual_block_is_zero(scalpel_state.filemirror, actual)) {
      break;
    }
    end++;
    if (access_preparation_poll(
            work, candidate, uuidp, uuidc, iterations, state)) {
      memset(trial_data + retained_blocks * blocksize, 0,
             (size_t)(target_length - retained_blocks * blocksize));
      return ACCESS_RECOVERY_INTERRUPTED;
    }
  }
  if (end >= target_blocks
      || !access_reassembly_span_contains_allocated_page(
             first_block, end - first_block, support_layout)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const int64_t following_actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror,
      first_apparent + (int64_t)(end - first_block));

  if (following_actual < 0
      || filemirror_actual_block_covered(
             scalpel_state.filemirror, following_actual)
      || filemirror_get_blocktype(scalpel_state.filemirror, following_actual,
                               (*candidate)->needleidx)
      < ACCESS_BLOCK_CONFIDENCE) {
    return ACCESS_RECOVERY_NO_MATCH;
  }

  AccessRecoveryResult result = ACCESS_RECOVERY_NO_MATCH;
  bool complete = true;

  for (uint64_t slot = first_block; slot < target_blocks; slot++) {
    const int64_t apparent = first_apparent + (int64_t)(slot - first_block);
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, apparent);

    if (actual < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
      complete = false;
      break;
    }
    uint64_t source_length = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, actual, &source_length);
    const uint64_t offset = slot * blocksize;
    const uint64_t length = target_length - offset < blocksize
        ? target_length - offset : blocksize;

    if (!source || source_length < length
        || (slot < retained_blocks && trial_mapping[slot] != apparent)) {
      complete = false;
      break;
    }
    if (slot >= retained_blocks) {
      memcpy(trial_data + offset, source, (size_t)length);
    }
    if (access_preparation_poll(
            work, candidate, uuidp, uuidc, iterations, state)) {
      result = ACCESS_RECOVERY_INTERRUPTED;
      complete = false;
      break;
    }
  }
  if (complete) {
    AccessLayout unchanged;
    const bool valid = access_parse(trial_data, target_length, &unchanged);

    if (!valid && unchanged.repair_offset >= first_block * blocksize
        && unchanged.repair_offset < end * blocksize) {
      *run_width = end - first_block;
      result = ACCESS_RECOVERY_MATCH;
    }
    access_layout_clear(&unchanged);
  }
  memset(trial_data + retained_blocks * blocksize, 0,
         (size_t)(target_length - retained_blocks * blocksize));
  return result;
}

// Index-supported continuation. No full-file validation authority.
/* SPDX-License-Identifier: Apache-2.0
 * Optional index-key evidence for Access recovery, not a full-file validator.
 * General97 ASCII table derived from Jackcess index_codes_gen_97.txt,
 * revision 629675eb2c3c2801b669a418637a53fc391f3ef8.
 * Reference encoding: Copyright (c) 2008 Health Market Science, Inc.;
 * Copyright (c) 2016 James Ahlborn; Copyright (c) 2024 Markus Spann.
 * See THIRD_PARTY_NOTICES, Jackcess section. Unsupported is never rejection.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define AK_PAGE_SIZE 2048u
#define AK_MAX_COLUMNS 255u
#define AK_MAX_INDEX_COLUMNS 10u
#define AK_MAX_ENTRIES 256u
#define AK_MAX_PAGE_TESTS 4096u
#define AK_MAX_REFERENCE_TESTS 16384u

typedef enum {
  AK_UNKNOWN = 0,
  AK_COMPLETE_SUPPORTED,
  AK_KNOWN_CONFLICT
} AKState;

enum {
  AK_U_VIEW = 1u << 0,
  AK_U_LEAF = 1u << 1,
  AK_U_SCHEMA = 1u << 2,
  AK_U_DESTINATION = 1u << 3,
  AK_U_ROW = 1u << 4,
  AK_U_TEXT = 1u << 5,
  AK_U_BUDGET = 1u << 6,
  AK_U_EMPTY = 1u << 7,
  AK_U_ALLOCATION = 1u << 8,
  AK_U_FREE = 1u << 9
};

typedef struct {
  const uint8_t *data;
  size_t known_bytes;
  uint32_t page_size;
  uint32_t version;
  uint32_t encoding_key;
  bool encoded;
  size_t current_prefix_pages;
  /* Complete map for this candidate: one byte/page, zero free, nonzero used.
   * Capacity is actual readable storage, not a mutable layout extent. The
   * caller must establish complete, supported map provenance for this view;
   * this helper neither decodes nor authenticates the map itself. */
  const uint8_t *allocated_pages;
  size_t allocation_pages;
  size_t allocation_capacity;
  bool allocation_complete;
} AKView;

typedef struct {
  uint32_t page_tests_left;
  uint32_t reference_tests_left;
} AKBudget;

typedef struct {
  AKState state;
  uint32_t unknown_reasons;
  uint32_t references;
  uint32_t matches;
  uint32_t conflicts;
  uint32_t unknowns;
  uint32_t cross_matches;
  uint32_t cross_conflicts;
  uint32_t cross_unknowns;
  uint32_t old_internal_matches;
  uint32_t new_internal_matches;
  uint32_t complete_indexes;
  uint32_t conflicting_indexes;
  uint32_t unknown_indexes;
  uint32_t free_pages_skipped;
  uint32_t free_leaf_skips;
  uint32_t free_owner_skips;
  uint32_t free_target_skips;
} AKResult;

typedef void (*AKObserveLeaf)(uint32_t leaf, const AKResult *result, void *context);

typedef struct {
  uint16_t number;
  uint16_t fixed_offset;
  uint16_t variable_index;
  uint16_t length;
  uint16_t sort_order;
  uint16_t codepage;
  uint8_t type;
  uint8_t flags;
} AKColumn;

typedef struct {
  uint16_t max_columns;
  uint16_t variable_columns;
  uint16_t fixed_extent;
  uint16_t indexed_count;
  AKColumn indexed[AK_MAX_INDEX_COLUMNS];
} AKSchema;
/* Included after the unchanged AK types. Observation only, no evidence rules. */

typedef struct {
  uint32_t target, row, key_start, key_length, reason, outcome;
  bool target_in_domain, target_allocated, target_known, reference_charged;
} AJ3REntry;

typedef struct {
  const AKView *view;
  uint32_t leaf, owner, declared_entries, entry_count;
  uint32_t pages_before, references_before, pages_after, references_after;
  uint32_t prior_matches, prior_conflicts, prior_unknowns, prior_references_left;
  bool schema_known, directory_complete, raw_roster_complete;
  bool evidence_scan_complete, anchor_eligible, observer_error;
  AKSchema schema;
  AKResult result;
  AJ3REntry entries[AK_MAX_ENTRIES];
} AJ3RLeaf;

static _Thread_local AJ3RLeaf *aj3r_active;

static inline void aj3r_observe_schema(uint32_t leaf, uint32_t owner, const AKSchema *schema);
static inline void aj3r_observe_directory(uint32_t leaf, uint32_t entries);
static inline void aj3r_observe_entry(uint32_t leaf, uint32_t ordinal, uint32_t target,
    uint8_t row, size_t start, size_t end, uint32_t reason,
    const AKResult *result, const AKBudget *budget);

static inline void aj3r_observe_schema(uint32_t leaf, uint32_t owner, const AKSchema *schema) {
  if (aj3r_active && aj3r_active->leaf == leaf) {
    aj3r_active->owner = owner;
    aj3r_active->schema = *schema;
    aj3r_active->schema_known = true;
  }
}

static inline void aj3r_observe_directory(uint32_t leaf, uint32_t entries) {
  if (aj3r_active && aj3r_active->leaf == leaf) {
    aj3r_active->declared_entries = entries;
    aj3r_active->directory_complete = true;
  }
}

static inline void aj3r_observe_entry(uint32_t leaf, uint32_t ordinal, uint32_t target,
    uint8_t row, size_t start, size_t end, uint32_t reason,
    const AKResult *result, const AKBudget *budget) {
  AJ3RLeaf *out = aj3r_active;
  if (!out || out->leaf != leaf) {
    return;
  }
  if (ordinal >= AK_MAX_ENTRIES || ordinal != out->entry_count
      || end < start || end > AK_PAGE_SIZE) {
    out->observer_error = true;
    return;
  }
  AJ3REntry *entry = &out->entries[out->entry_count++];
  entry->target = target;
  entry->row = row;
  entry->key_start = (uint32_t)start;
  entry->key_length = (uint32_t)(end - start);
  entry->reason = reason;
  const uint32_t matches = result->matches - out->prior_matches;
  const uint32_t conflicts = result->conflicts - out->prior_conflicts;
  const uint32_t unknowns = result->unknowns - out->prior_unknowns;
  if (matches + conflicts + unknowns != 1 || matches > 1 || conflicts > 1 || unknowns > 1) {
    out->observer_error = true;
  }
  entry->outcome = matches ? 1u : conflicts ? 2u : 0u;
  entry->target_in_domain = target < out->view->allocation_pages;
  entry->target_allocated = entry->target_in_domain
      && out->view->allocated_pages[target] != 0;
  entry->target_known = target < out->view->known_bytes / AK_PAGE_SIZE;
  entry->reference_charged = budget->reference_tests_left < out->prior_references_left;
  out->prior_matches = result->matches;
  out->prior_conflicts = result->conflicts;
  out->prior_unknowns = result->unknowns;
  out->prior_references_left = budget->reference_tests_left;
}

/* Nonsemantic per-leaf initialization for the existing exact AK observer. */

typedef struct {
  AJ3RLeaf leaf;
  uint32_t starts;
} AJ3DTap;

static _Thread_local AJ3DTap *aj3d_active_tap;
static inline void aj3d_start_leaf(const AKView *view, uint32_t number,
                                  const AKBudget *budget);

static inline void aj3d_start_leaf(const AKView *view, uint32_t number,
                                  const AKBudget *budget) {
  if (!aj3d_active_tap) {
    return;
  }
  AJ3RLeaf *out = &aj3d_active_tap->leaf;
  memset(out, 0, sizeof(*out));
  out->view = view;
  out->leaf = number;
  out->pages_before = budget->page_tests_left;
  out->references_before = out->prior_references_left = budget->reference_tests_left;
  aj3r_active = out;
  aj3d_active_tap->starts++;
}


/* S and G handlers both emit these inline bytes. No ASCII handler has extras. */
static const uint8_t ak_gen97_ascii[95] = {
  0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
  0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26,
  0x27, 0x60, 0x61, 0x62, 0x64, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6f, 0x70, 0x72,
  0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
  0x2d, 0x60, 0x61, 0x62, 0x64, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6f, 0x70, 0x72,
  0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x2e, 0x2f, 0x30, 0x31
};

// Private helper declarations; definition order is unchanged.
static inline uint16_t ak_le16(const uint8_t *p);
static inline uint32_t ak_le32(const uint8_t *p);
static inline bool ak_view_ok(const AKView *v, const AKBudget *budget);
static inline bool ak_allocation_ok(const AKView *v);
static inline const uint8_t *ak_page(const AKView *v, uint32_t number,
                                    AKBudget *budget, uint32_t *reason);
static inline bool ak_span(size_t limit, size_t offset, size_t length);
static inline bool ak_skip_names(const uint8_t *p, size_t limit,
                                 uint32_t count, size_t *offset);
static inline bool ak_schema(const uint8_t *tdef, uint32_t leaf, AKSchema *schema);
static inline bool ak_append(uint8_t *key, size_t *length, uint8_t byte);
static inline bool ak_row_key(const uint8_t *page, uint32_t owner, uint8_t row,
                              const AKSchema *schema, uint8_t *key,
                              size_t *key_length, uint32_t *reason);
static inline AKResult ak_evaluate_leaf(const AKView *view, uint32_t number,
                                        AKBudget *budget);
static inline AKResult ak_scan_known_leaves(const AKView *view, AKBudget *budget,
                                           AKObserveLeaf observe, void *context);

static inline uint16_t ak_le16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t ak_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
      | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline bool ak_view_ok(const AKView *v, const AKBudget *budget) {
  return v && budget && v->data && v->page_size == AK_PAGE_SIZE
      && v->version == 0 && v->encoding_key == 0 && !v->encoded
      && v->known_bytes % AK_PAGE_SIZE == 0
      && v->known_bytes / AK_PAGE_SIZE <= UINT32_MAX
      && v->current_prefix_pages <= v->known_bytes / AK_PAGE_SIZE
      && budget->page_tests_left <= AK_MAX_PAGE_TESTS
      && budget->reference_tests_left <= AK_MAX_REFERENCE_TESTS;
}

static inline bool ak_allocation_ok(const AKView *v) {
  return v->allocated_pages && v->allocation_complete
      && v->allocation_pages != 0 && v->allocation_pages <= UINT32_MAX
      && v->allocation_pages <= v->allocation_capacity
      && v->known_bytes / AK_PAGE_SIZE <= v->allocation_pages;
}

static inline const uint8_t *ak_page(const AKView *v, uint32_t number,
                                    AKBudget *budget, uint32_t *reason) {
  if (number >= v->known_bytes / AK_PAGE_SIZE) {
    *reason |= AK_U_DESTINATION;
    return NULL;
  }
  if (budget->page_tests_left == 0) {
    *reason |= AK_U_BUDGET;
    return NULL;
  }
  budget->page_tests_left--;
  if (v->allocated_pages[number] == 0) {
    *reason |= AK_U_FREE;
    return NULL;
  }
  return v->data + (size_t)number * AK_PAGE_SIZE;
}

static inline bool ak_span(size_t limit, size_t offset, size_t length) {
  return offset <= limit && length <= limit - offset;
}

static inline bool ak_skip_names(const uint8_t *p, size_t limit,
                                 uint32_t count, size_t *offset) {
  for (uint32_t i = 0; i < count; i++) {
    if (!ak_span(limit, *offset, 1)) {
      return false;
    }
    const size_t n = p[(*offset)++];
    if (!ak_span(limit, *offset, n)) {
      return false;
    }
    *offset += n;
  }
  return true;
}

/* Discover by column numbers and root descriptor; names are skipped, not used. */
static inline bool ak_schema(const uint8_t *tdef, uint32_t leaf, AKSchema *schema) {
  if (tdef[0] != 2 || tdef[1] != 1 || tdef[2] != 'V' || tdef[3] != 'C'
      || ak_le32(tdef + 4) != 0) {
    return false;
  }
  const uint32_t limit = ak_le32(tdef + 8);
  const uint32_t maximum = ak_le16(tdef + 21);
  const uint32_t variables = ak_le16(tdef + 23);
  const uint32_t count = ak_le16(tdef + 25);
  const uint32_t logical = ak_le32(tdef + 27);
  const uint32_t physical = ak_le32(tdef + 31);
  if (limit < 43 || limit > AK_PAGE_SIZE || count == 0
      || count > maximum || maximum > AK_MAX_COLUMNS || variables > maximum
      || physical == 0 || physical > (limit - 43) / 8
      || logical > limit / 20) {
    return false;
  }
  size_t offset = 43 + (size_t)physical * 8;
  if (!ak_span(limit, offset, (size_t)count * 18)) {
    return false;
  }
  AKColumn columns[AK_MAX_COLUMNS];
  bool seen[AK_MAX_COLUMNS] = {false};
  bool seen_variable[AK_MAX_COLUMNS] = {false};
  memset(schema, 0, sizeof(*schema));
  schema->max_columns = (uint16_t)maximum;
  schema->variable_columns = (uint16_t)variables;
  for (uint32_t i = 0; i < count; i++, offset += 18) {
    const uint8_t *p = tdef + offset;
    AKColumn c = {ak_le16(p + 1), ak_le16(p + 14), ak_le16(p + 3),
                  ak_le16(p + 16), ak_le16(p + 9), ak_le16(p + 11), p[0], p[13]};
    if (c.number >= maximum || seen[c.number]) {
      return false;
    }
    seen[c.number] = true;
    columns[c.number] = c;
    if ((c.flags & 1) == 0) {
      if (c.variable_index >= variables || seen_variable[c.variable_index]) {
        return false;
      }
      seen_variable[c.variable_index] = true;
    }
    if ((c.flags & 1) != 0 && c.type != 1) {
      const uint32_t end = (uint32_t)c.fixed_offset + c.length;
      if (end >= AK_PAGE_SIZE) {
        return false;
      }
      if (end > schema->fixed_extent) {
        schema->fixed_extent = (uint16_t)end;
      }
    }
  }
  if (!ak_skip_names(tdef, limit, count, &offset)
      || !ak_span(limit, offset, (size_t)physical * 39)) {
    return false;
  }
  size_t selected = 0;
  uint32_t matches = 0;
  for (uint32_t i = 0; i < physical; i++) {
    const size_t candidate = offset + (size_t)i * 39;
    if (ak_le32(tdef + candidate + 34) == leaf) {
      selected = candidate;
      matches++;
    }
  }
  if (matches != 1) {
    return false;
  }
  offset += (size_t)physical * 39;
  if (!ak_span(limit, offset, (size_t)logical * 20)) {
    return false;
  }
  offset += (size_t)logical * 20;
  if (!ak_skip_names(tdef, limit, logical, &offset)) {
    return false;
  }
  bool indexed[AK_MAX_COLUMNS] = {false};
  for (uint32_t i = 0; i < AK_MAX_INDEX_COLUMNS; i++) {
    const uint8_t *p = tdef + selected + (size_t)i * 3;
    const uint16_t number = ak_le16(p);
    if (number == UINT16_MAX) {
      continue;
    }
    if (number >= maximum || !seen[number] || indexed[number] || p[2] != 1) {
      return false;
    }
    indexed[number] = true;
    const AKColumn c = columns[number];
    const bool integer = c.type == 4 && (c.flags & 1) != 0 && c.length == 4;
    const bool text = c.type == 10 && (c.flags & 1) == 0
        && c.length > 0 && c.length <= 255 && c.sort_order == 1033
        && c.codepage == 1252 && c.variable_index < variables;
    if (!integer && !text) {
      return false;
    }
    schema->indexed[schema->indexed_count++] = c;
  }
  return schema->indexed_count != 0;
}

static inline bool ak_append(uint8_t *key, size_t *length, uint8_t byte) {
  if (*length >= AK_PAGE_SIZE - 4) {
    return false;
  }
  key[(*length)++] = byte;
  return true;
}

/* No lookup/overflow traversal, row jumps, non-ASCII or generalized collation. */
static inline bool ak_row_key(const uint8_t *page, uint32_t owner, uint8_t row,
                              const AKSchema *schema, uint8_t *key,
                              size_t *key_length, uint32_t *reason) {
  *key_length = 0;
  *reason |= AK_U_ROW;
  if (page[0] != 1 || page[1] != 1 || ak_le16(page + 2) > AK_PAGE_SIZE
      || ak_le32(page + 4) != owner) {
    return false;
  }
  const uint32_t count = ak_le16(page + 8);
  const size_t directory_end = 10 + (size_t)count * 2;
  if (count > 255 || row >= count || directory_end > AK_PAGE_SIZE) {
    return false;
  }
  size_t start = 0, stop = 0, previous = AK_PAGE_SIZE;
  for (uint32_t i = 0; i < count; i++) {
    const uint16_t word = ak_le16(page + 10 + (size_t)i * 2);
    const size_t current = word & 0x1fff;
    if (current < directory_end || current > previous
        || (current == previous && (i == row || (word & 0xe000) != 0xc000))) {
      return false;
    }
    if (i == row) {
      if ((word & 0xe000) != 0) {
        return false;
      }
      start = current;
      stop = previous;
    }
    previous = current;
  }
  if (stop - start > 256) {
    return false;
  }
  const uint32_t row_columns = page[start];
  if (row_columns > schema->max_columns) {
    return false;
  }
  const size_t null_bytes = (row_columns + 7) / 8;
  if (null_bytes > stop - start - 1) {
    return false;
  }
  const size_t null_start = stop - null_bytes;
  uint16_t offsets[AK_MAX_COLUMNS + 1];
  uint32_t variable_count = 0;
  size_t fixed_limit = null_start;
  /* A LONG-only index still lives in a row with the table's variable footer.
   * Decode that geometry before comparing any field, including all-null keys.
   * At row length <=256 Jet3 has no jump bytes (TableImpl.java:772-804). */
  if (schema->variable_columns != 0) {
    if (null_start <= start + 1) {
      return false;
    }
    variable_count = page[null_start - 1];
    if (variable_count > schema->variable_columns
        || variable_count > AK_MAX_COLUMNS || null_start < variable_count + 2) {
      return false;
    }
    const size_t top = null_start - 2;
    const size_t bottom = top - variable_count;
    if (start + 1 + schema->fixed_extent > bottom) {
      return false;
    }
    for (uint32_t n = 0; n <= variable_count; n++) {
      offsets[n] = page[top - n];
      if (offsets[n] < 1 + schema->fixed_extent
          || offsets[n] > bottom - start
          || (n != 0 && offsets[n] < offsets[n - 1])) {
        return false;
      }
    }
    fixed_limit = start + offsets[0];
  }
  if (!ak_span(fixed_limit, start + 1, schema->fixed_extent)) {
    return false;
  }
  for (uint32_t i = 0; i < schema->indexed_count; i++) {
    const AKColumn *c = &schema->indexed[i];
    const bool is_null = c->number >= row_columns
        || (page[null_start + c->number / 8] & (1u << (c->number % 8))) == 0;
    if (is_null) {
      if (!ak_append(key, key_length, 0)) {
        return false;
      }
      continue;
    }
    if (!ak_append(key, key_length, 0x7f)) {
      return false;
    }
    if (c->type == 4) {
      const size_t value = start + 1 + c->fixed_offset;
      if (!ak_span(fixed_limit, value, 4)) {
        return false;
      }
      if (!ak_append(key, key_length, (uint8_t)(page[value + 3] ^ 0x80))
          || !ak_append(key, key_length, page[value + 2])
          || !ak_append(key, key_length, page[value + 1])
          || !ak_append(key, key_length, page[value])) {
        return false;
      }
      continue;
    }
    if (c->variable_index >= variable_count) {
      return false;
    }
    const size_t a = start + offsets[c->variable_index];
    const size_t b = start + offsets[c->variable_index + 1];
    if (b - a > c->length) {
      return false;
    }
    for (size_t n = a; n < b; n++) {
      if (page[n] < 32 || page[n] > 126) {
        *reason = AK_U_TEXT;
        return false;
      }
    }
    size_t end = b;
    while (end > a && page[end - 1] == ' ') {
      end--;
    }
    for (size_t n = a; n < end; n++) {
      if (!ak_append(key, key_length, ak_gen97_ascii[page[n] - 32])) {
        return false;
      }
    }
    if (!ak_append(key, key_length, 0)) {
      return false;
    }
  }
  *reason = 0;
  return true;
}

static inline AKResult ak_evaluate_leaf(const AKView *view, uint32_t number,
                                        AKBudget *budget) {
  AKResult result = {0};
  result.unknown_indexes = 1;
  if (!ak_view_ok(view, budget)) {
    result.unknown_reasons = AK_U_VIEW;
    return result;
  }
  if (!ak_allocation_ok(view)) {
    result.unknown_reasons = AK_U_ALLOCATION;
    return result;
  }
  const uint8_t *leaf = ak_page(view, number, budget, &result.unknown_reasons);
  if (!leaf) {
    result.free_leaf_skips = (result.unknown_reasons & AK_U_FREE) ? 1u : 0u;
    return result;
  }
  if (leaf[0] != 4 || leaf[1] != 1 || ak_le16(leaf + 2) > AK_PAGE_SIZE
      || ak_le16(leaf + 20) != 0 || ak_le32(leaf + 8) != 0
      || ak_le32(leaf + 12) != 0 || ak_le32(leaf + 16) != 0) {
    result.unknown_reasons |= AK_U_LEAF;
    return result;
  }
  const uint32_t owner = ak_le32(leaf + 4);
  const uint8_t *tdef = ak_page(view, owner, budget, &result.unknown_reasons);
  AKSchema schema;
  if (!tdef || !ak_schema(tdef, number, &schema)) {
    result.free_owner_skips = (result.unknown_reasons & AK_U_FREE) ? 1u : 0u;
    result.unknown_reasons |= AK_U_SCHEMA;
    return result;
  }
  uint16_t ends[AK_MAX_ENTRIES];
/* AJ3_TAP_BEGIN_1 */
  aj3r_observe_schema(number, owner, &schema);
/* AJ3_TAP_END_1 */

  uint32_t entries = 0;
  for (uint32_t relative = 0; relative < (248 - 22) * 8; relative++) {
    if ((leaf[22 + relative / 8] & (1u << (relative % 8))) == 0) {
      continue;
    }
    if (relative == 0 || relative > AK_PAGE_SIZE - 248
        || entries == AK_MAX_ENTRIES
        || relative < (entries ? ends[entries - 1] : 0) + 5u) {
      result.unknown_reasons |= AK_U_LEAF;
      return result;
    }
    ends[entries++] = (uint16_t)relative;
  }
  if (entries == 0) {
    result.unknown_reasons |= AK_U_EMPTY;
    return result;
  }
  result.references = entries;
/* AJ3_TAP_BEGIN_2 */
  aj3r_observe_directory(number, entries);
/* AJ3_TAP_END_2 */

  size_t start = 248;
  for (uint32_t i = 0; i < entries; i++) {
    const size_t end = 248 + ends[i];
    const uint32_t target = ((uint32_t)leaf[end - 4] << 16)
        | ((uint32_t)leaf[end - 3] << 8) | leaf[end - 2];
    const uint8_t row = leaf[end - 1];
    const bool old_leaf = number < view->current_prefix_pages;
    const bool old_target = target < view->current_prefix_pages;
    const bool crosses = old_leaf != old_target;
    uint32_t reason = 0;
    bool supported = false;
    size_t key_length = 0;
    uint8_t key[AK_PAGE_SIZE];
    if (budget->reference_tests_left == 0) {
      reason |= AK_U_BUDGET;
    }
    else {
      budget->reference_tests_left--;
      const uint8_t *page = ak_page(view, target, budget, &reason);
      if (page) {
        supported = ak_row_key(page, owner, row, &schema, key, &key_length, &reason);
      }
    }
    if (!supported) {
      result.unknowns++;
      result.unknown_reasons |= reason;
      result.free_target_skips += (reason & AK_U_FREE) ? 1u : 0u;
      result.cross_unknowns += crosses ? 1u : 0u;
    }
    else if (key_length != end - start - 4
             || memcmp(key, leaf + start, key_length) != 0) {
      result.conflicts++;
      result.cross_conflicts += crosses ? 1u : 0u;
    }
    else {
      result.matches++;
      result.cross_matches += crosses ? 1u : 0u;
      result.old_internal_matches += old_leaf && old_target ? 1u : 0u;
      result.new_internal_matches += !old_leaf && !old_target ? 1u : 0u;
    }

/* AJ3_TAP_BEGIN_3 */
    aj3r_observe_entry(number, i, target, row, start, end - 4, reason, &result, budget);
/* AJ3_TAP_END_3 */
    start = end;
  }
  if (result.conflicts != 0) {
    result.state = AK_KNOWN_CONFLICT;
    result.conflicting_indexes = 1;
    result.unknown_indexes = 0;
  }
  else if (result.unknowns == 0) {
    result.state = AK_COMPLETE_SUPPORTED;
    result.complete_indexes = 1;
    result.unknown_indexes = 0;
  }
  return result;
}

/* Shared budget across discovery and every allocated known leaf. Free pages
 * cost one discovery unit but their bytes are never read or counted as leaves.
 * Unsupported/non-root allocated leaves are unknown, never silently omitted. */
static inline AKResult ak_scan_known_leaves(const AKView *view, AKBudget *budget,
                                           AKObserveLeaf observe, void *context) {
  AKResult total = {0};
  if (!ak_view_ok(view, budget)) {
    total.unknown_reasons = AK_U_VIEW;
    total.unknown_indexes = 1;
    return total;
  }
  if (!ak_allocation_ok(view)) {
    total.unknown_reasons = AK_U_ALLOCATION;
    total.unknown_indexes = 1;
    return total;
  }
  const size_t count = view->known_bytes / AK_PAGE_SIZE;
  for (size_t n = 0; n < count; n++) {
    if (budget->page_tests_left == 0) {
      total.unknown_reasons |= AK_U_BUDGET;
      total.unknown_indexes++;
      break;
    }
    budget->page_tests_left--;
    if (view->allocated_pages[n] == 0) {
      total.free_pages_skipped++;
      continue;
    }
    const uint8_t *page = view->data + n * AK_PAGE_SIZE;
    if ((page[0] & 7u) != 4) {
      continue;
    }

/* AJ3_TAP_BEGIN_4 */
    aj3d_start_leaf(view, (uint32_t)n, budget);
/* AJ3_TAP_END_4 */
    const AKResult one = ak_evaluate_leaf(view, (uint32_t)n, budget);
    if (observe) {
      observe((uint32_t)n, &one, context);
    }
#define AK_SUM(field) total.field += one.field
    AK_SUM(references); AK_SUM(matches); AK_SUM(conflicts); AK_SUM(unknowns);
    AK_SUM(cross_matches); AK_SUM(cross_conflicts); AK_SUM(cross_unknowns);
    AK_SUM(old_internal_matches); AK_SUM(new_internal_matches);
    AK_SUM(complete_indexes); AK_SUM(conflicting_indexes); AK_SUM(unknown_indexes);
    AK_SUM(free_leaf_skips); AK_SUM(free_owner_skips); AK_SUM(free_target_skips);
#undef AK_SUM
    total.unknown_reasons |= one.unknown_reasons;
  }
  if (total.conflicts != 0) {
    total.state = AK_KNOWN_CONFLICT;
  }
  else if (total.complete_indexes != 0 && total.unknown_indexes == 0) {
    total.state = AK_COMPLETE_SUPPORTED;
  }
  else if (total.complete_indexes == 0 && total.unknown_indexes == 0) {
    total.unknown_reasons |= AK_U_EMPTY;
  }
  return total;
}
/* Optional structural evidence using AccessLayout and the
 * existing access_copy_page/access_page_valid/access_read_* definitions.
 * No file acceptance, allocation-map parsing, search, or typed-key evidence. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ACCESS_PENDING_MAX_PAGE_VISITS UINT32_C(4096)
#define ACCESS_PENDING_MAX_REFERENCE_VISITS UINT32_C(16384)

typedef enum {
  ACCESS_PENDING_INCOMPLETE = 0,
  ACCESS_PENDING_COMPATIBLE,
  ACCESS_PENDING_CONFLICTING
} AccessPendingStructureState;

enum {
  ACCESS_PENDING_INPUT = 1u << 0,
  ACCESS_PENDING_UNSUPPORTED = 1u << 1,
  ACCESS_PENDING_MAP = 1u << 2,
  ACCESS_PENDING_UNKNOWN_BYTES = 1u << 3,
  ACCESS_PENDING_PAGE_CAP = 1u << 4,
  ACCESS_PENDING_REFERENCE_CAP = 1u << 5
};

typedef struct {
  const uint8_t *data;
  uint64_t known_bytes;
  uint64_t prefix_bytes;
  const AccessLayout *layout;
  /* Actual readable used_pages storage, not an enlarged available_pages.
   * Caller authenticates a complete supported map for this candidate. */
  size_t map_capacity;
  bool map_complete;
} AccessPendingStructureView;

typedef struct {
  uint32_t page_visits_left;
  uint32_t reference_visits_left;
} AccessPendingStructureBudget;

typedef struct {
  AccessPendingStructureState state;
  uint32_t reasons;
  bool complete_known_scan;
  uint32_t page_visits;
  uint32_t page_copies;
  uint32_t reference_visits;
  uint32_t origin_slots;
  uint32_t free_origins;
  uint32_t local_pages;
  uint32_t local_bad;
  uint32_t relationship_origins;
  uint32_t known_endpoints;
  uint32_t matched_references;
  uint32_t deferred_references;
  uint32_t bad_references;
  uint32_t capped_references;
  uint32_t bad_after_deferred;
  uint32_t owner_bad;
  uint32_t known_free_targets;
  uint32_t matched_free_targets;
  /* These count allocated-endpoint structural matches, never typed keys,
   * independent edges, uniqueness, or support for a live-state commit. */
  uint32_t cross_owner;
  uint32_t cross_reciprocal;
  uint32_t cross_child;
  uint32_t cross_leaf;
  uint32_t old_internal;
  uint32_t new_internal;
} AccessPendingStructureResult;

typedef enum {
  ACCESS_PENDING_OWNER,
  ACCESS_PENDING_PREVIOUS,
  ACCESS_PENDING_NEXT,
  ACCESS_PENDING_CHILD,
  ACCESS_PENDING_LEAF
} AccessPendingStructureEdge;

// Private helper declarations; definition order is unchanged.
static inline bool access_pending_take_page(AccessPendingStructureBudget *b,
                                            AccessPendingStructureResult *r);
static inline bool access_pending_take_reference(AccessPendingStructureBudget *b,
                                                 AccessPendingStructureResult *r);
static inline void access_pending_bad(AccessPendingStructureResult *r,
                                      bool local, bool owner);
static inline bool access_pending_edge(const AccessPendingStructureView *v,
                                       AccessPendingStructureBudget *b,
                                       AccessPendingStructureResult *r,
                                       uint32_t from, uint32_t to, uint32_t owner,
                                       uint32_t row, AccessPendingStructureEdge edge);
static inline bool access_pending_relationships(const AccessPendingStructureView *v,
                                                AccessPendingStructureBudget *b,
                                                AccessPendingStructureResult *r,
                                                uint32_t number, const uint8_t *page);
static inline AccessPendingStructureResult access_pending_structure_inspect(
    const AccessPendingStructureView *v, AccessPendingStructureBudget *b);
static inline AccessPendingStructureResult access_pending_structure_scan(
    const AccessPendingStructureView *v, AccessPendingStructureBudget *b,
    bool stop_on_conflict);

static inline bool access_pending_take_page(AccessPendingStructureBudget *b,
                                            AccessPendingStructureResult *r) {
  if (b->page_visits_left == 0) {
    r->reasons |= ACCESS_PENDING_PAGE_CAP;
    return false;
  }
  b->page_visits_left--;
  r->page_visits++;
  return true;
}

static inline bool access_pending_take_reference(AccessPendingStructureBudget *b,
                                                 AccessPendingStructureResult *r) {
  if (b->reference_visits_left == 0) {
    r->reasons |= ACCESS_PENDING_REFERENCE_CAP;
    return false;
  }
  b->reference_visits_left--;
  r->reference_visits++;
  return true;
}

static inline void access_pending_bad(AccessPendingStructureResult *r,
                                      bool local, bool owner) {
  if (local) {
    r->local_bad++;
  }
  else {
    r->bad_references++;
  }
  r->owner_bad += owner ? 1u : 0u;
  r->bad_after_deferred += r->deferred_references != 0 ? 1u : 0u;
}

/* Preserve the production relationship predicates, including checks against
 * known free targets. Only unknown bytes defer; out-of-domain targets are bad.
 * False means budget exhaustion, NOT a relationship contradiction. */
static inline bool access_pending_edge(const AccessPendingStructureView *v,
                                       AccessPendingStructureBudget *b,
                                       AccessPendingStructureResult *r,
                                       uint32_t from, uint32_t to, uint32_t owner,
                                       uint32_t row, AccessPendingStructureEdge edge) {
  if (!access_pending_take_reference(b, r)) {
    return false;
  }
  const AccessLayout *layout = v->layout;
  if (to >= layout->available_pages) {
    access_pending_bad(r, false, edge == ACCESS_PENDING_OWNER);
    return true;
  }
  const uint64_t end = ((uint64_t)to + 1) * layout->page_size;
  if (end > v->known_bytes) {
    r->deferred_references++;
    return true;
  }
  if (!access_pending_take_page(b, r)) {
    r->capped_references++;
    return false;
  }
  uint8_t target[ACCESS_JET3_PAGE_SIZE];
  r->page_copies++;
  if (!access_copy_page(v->data, v->known_bytes, layout, to, target)) {
    access_pending_bad(r, false, edge == ACCESS_PENDING_OWNER);
    return true;
  }
  r->known_endpoints++;
  const bool allocated = layout->used_pages[to] != 0;
  r->known_free_targets += allocated ? 0u : 1u;
  const uint8_t type = target[0] & UINT8_C(7);
  bool valid;
  if (edge == ACCESS_PENDING_OWNER) {
    valid = type == ACCESS_PAGE_TABLE_DEFINITION;
  }
  else if (edge == ACCESS_PENDING_LEAF) {
    valid = type == ACCESS_PAGE_DATA && access_read_le32(target + 4) == owner
        && row < access_read_le16(target + 8);
  }
  else {
    valid = type == ACCESS_PAGE_INDEX_NODE || type == ACCESS_PAGE_INDEX_LEAF;
    if (edge == ACCESS_PENDING_PREVIOUS) {
      valid = valid && access_read_le32(target + 12) == from;
    }
    else if (edge == ACCESS_PENDING_NEXT) {
      valid = valid && access_read_le32(target + 8) == from;
    }
  }
  if (!valid) {
    access_pending_bad(r, false, edge == ACCESS_PENDING_OWNER);
    return true;
  }
  r->matched_references++;
  if (!allocated) {
    r->matched_free_targets++;
    return true;
  }
  const bool old_from = ((uint64_t)from + 1) * layout->page_size <= v->prefix_bytes;
  const bool old_to = end <= v->prefix_bytes;
  if (old_from == old_to) {
    r->old_internal += old_from ? 1u : 0u;
    r->new_internal += old_from ? 0u : 1u;
  }
  else if (edge == ACCESS_PENDING_OWNER) {
    r->cross_owner++;
  }
  else if (edge == ACCESS_PENDING_LEAF) {
    r->cross_leaf++;
  }
  else if (edge == ACCESS_PENDING_CHILD) {
    r->cross_child++;
  }
  else {
    r->cross_reciprocal++;
  }
  return true;
}

static inline bool access_pending_relationships(const AccessPendingStructureView *v,
                                                AccessPendingStructureBudget *b,
                                                AccessPendingStructureResult *r,
                                                uint32_t number, const uint8_t *page) {
  const uint8_t type = page[0] & UINT8_C(7);
  const uint32_t owner = access_read_le32(page + 4);
  const bool index = type == ACCESS_PAGE_INDEX_NODE || type == ACCESS_PAGE_INDEX_LEAF;
  if (index || (type == ACCESS_PAGE_TABLE_DEFINITION && owner != 0)
      || (type == ACCESS_PAGE_DATA && owner != 0 && owner != ACCESS_LONG_VALUE_PAGE_MARKER)) {
    if (!access_pending_edge(v, b, r, number, owner, owner, 0, ACCESS_PENDING_OWNER)) {
      return false;
    }
  }
  if (!index) {
    return true;
  }
  const uint32_t previous = access_read_le32(page + 8);
  const uint32_t next = access_read_le32(page + 12);
  const uint32_t child = access_read_le32(page + 16);
  if (previous != 0
      && !access_pending_edge(v, b, r, number, previous, owner, 0, ACCESS_PENDING_PREVIOUS)) {
    return false;
  }
  if (next != 0
      && !access_pending_edge(v, b, r, number, next, owner, 0, ACCESS_PENDING_NEXT)) {
    return false;
  }
  if (child != 0
      && !access_pending_edge(v, b, r, number, child, owner, 0, ACCESS_PENDING_CHILD)) {
    return false;
  }
  if (type != ACCESS_PAGE_INDEX_LEAF) {
    return true;
  }
  const uint32_t mask_start = UINT32_C(0x16);
  const uint32_t entry_base = UINT32_C(0xf8);
  uint32_t entry_start = entry_base;
  for (uint32_t relative = 1; relative <= ACCESS_JET3_PAGE_SIZE - entry_base; relative++) {
    const uint32_t mask_byte = mask_start + relative / 8;
    if (mask_byte >= entry_base || (page[mask_byte] & (UINT8_C(1) << (relative & 7))) == 0) {
      continue;
    }
    const uint32_t end = entry_base + relative;
    if (end < entry_start + 4) {
      if (!access_pending_take_reference(b, r)) {
        return false;
      }
      access_pending_bad(r, false, false);
    }
    else if (!access_pending_edge(v, b, r, number, access_read_be24(page + end - 4),
                                  owner, page[end - 1], ACCESS_PENDING_LEAF)) {
      return false;
    }
    entry_start = end;
  }
  return true;
}

/* Full-known, uncapped result is equivalent to access_page_valid at allocated
 * origins >=1 AND access_page_relationship_valid at allocated origins >=2.
 * Layout/map/data stay unchanged. A compatible result is not access_parse. */
static inline AccessPendingStructureResult access_pending_structure_scan(
    const AccessPendingStructureView *v, AccessPendingStructureBudget *b,
    bool stop_on_conflict) {
  AccessPendingStructureResult r = {0};
  if (!v || !b || !v->data || !v->layout || v->known_bytes > SIZE_MAX
      || v->prefix_bytes > v->known_bytes
      || b->page_visits_left > ACCESS_PENDING_MAX_PAGE_VISITS
      || b->reference_visits_left > ACCESS_PENDING_MAX_REFERENCE_VISITS) {
    r.reasons = ACCESS_PENDING_INPUT;
    return r;
  }
  const AccessLayout *layout = v->layout;
  if (layout->version != 0 || layout->page_size != ACCESS_JET3_PAGE_SIZE
      || layout->encoding_key != 0 || layout->encoded || layout->unsupported_encoding
      || layout->ace) {
    r.reasons = ACCESS_PENDING_UNSUPPORTED;
    return r;
  }
  if (!v->map_complete || !layout->used_pages || layout->available_pages < 2
      || layout->available_pages > ACCESS_MAXIMUM_DATABASE_SIZE / ACCESS_JET3_PAGE_SIZE
      || layout->available_pages > v->map_capacity) {
    r.reasons = ACCESS_PENDING_MAP;
    return r;
  }
  const uint64_t extent = (uint64_t)layout->available_pages * layout->page_size;
  if (v->known_bytes > extent) {
    r.reasons = ACCESS_PENDING_INPUT;
    return r;
  }
  if (v->known_bytes < extent) {
    r.reasons |= ACCESS_PENDING_UNKNOWN_BYTES;
  }
  const uint32_t known_pages = (uint32_t)(v->known_bytes / layout->page_size);
  r.complete_known_scan = true;
  for (uint32_t number = 1; number < known_pages; number++) {
    if (!access_pending_take_page(b, &r)) {
      r.complete_known_scan = false;
      break;
    }
    r.origin_slots++;
    if (layout->used_pages[number] == 0) {
      r.free_origins++;
      continue;
    }
    uint8_t page[ACCESS_JET3_PAGE_SIZE];
    r.local_pages++;
    r.page_copies++;
    if (!access_copy_page(v->data, v->known_bytes, layout, number, page)) {
      access_pending_bad(&r, true, false);
      if (stop_on_conflict) {
        r.complete_known_scan = false;
        break;
      }
      continue;
    }
    if (!access_page_valid(page, layout)) {
      access_pending_bad(&r, true, false);
      if (stop_on_conflict) {
        r.complete_known_scan = false;
        break;
      }
    }
    if (number >= 2) {
      r.relationship_origins++;
      if (!access_pending_relationships(v, b, &r, number, page)) {
        r.complete_known_scan = false;
        break;
      }
      if (stop_on_conflict && r.bad_references) {
        r.complete_known_scan = false;
        break;
      }
    }
  }
  if (r.local_bad != 0 || r.bad_references != 0) {
    r.state = ACCESS_PENDING_CONFLICTING;
  }
  else if (r.complete_known_scan && r.reasons == 0 && r.deferred_references == 0) {
    r.state = ACCESS_PENDING_COMPATIBLE;
  }
  return r;
}

// Full diagnostic scans retain all counters and contradictions. The search
// alone may stop at a definite conflict; unknown bytes never justify a stop.
static inline AccessPendingStructureResult access_pending_structure_inspect(
    const AccessPendingStructureView *v, AccessPendingStructureBudget *b) {
  return access_pending_structure_scan(v, b, false);
}
// SPDX-License-Identifier: GPL-3.0-only
// Pair-enumeration feasibility for the bounded optional search.

#include <stdint.h>

#define ACCESS_PAIR_MAX_RUNS UINT64_C(4096)

typedef enum {
  ACCESS_PAIR_INVALID,
  ACCESS_PAIR_EXCEEDS_ALLOWANCE,
  ACCESS_PAIR_FITS
} AccessPairStatus;

typedef struct {
  AccessPairStatus status;
  // Exact additional pairs only for FITS; zero for the other outcomes.
  uint64_t required_pairs;
} AccessPairFeasibility;

static inline AccessPairFeasibility access_pending_pair_feasibility(
    uint64_t image_blocks, uint64_t remaining_runs, uint64_t next_run,
    uint64_t next_source, uint64_t allowance);

// Test the remaining whole-image pair enumeration, not format acceptance.
// The caller supplies remaining lifetime allowance; nothing is charged/reset.
// FINISHED is represented by (remaining_runs + 1, 0), requiring zero pairs.
// This validates only the supplied geometry/cursor, not other saved state.
//
static inline AccessPairFeasibility access_pending_pair_feasibility(
    uint64_t image_blocks, uint64_t remaining_runs, uint64_t next_run,
    uint64_t next_source, uint64_t allowance) {
  AccessPairFeasibility result = {ACCESS_PAIR_INVALID, 0};
  if (image_blocks == 0 || image_blocks > (uint64_t)INT64_MAX
      || remaining_runs == 0 || remaining_runs > ACCESS_PAIR_MAX_RUNS
      || remaining_runs > image_blocks || next_run == 0
      || next_run > remaining_runs + 1) {
    return result;
  }
  if (next_run == remaining_runs + 1) {
    if (next_source == 0) {
      result.status = ACCESS_PAIR_FITS;
    }
    return result;
  }
  if (next_source > image_blocks - next_run) {
    return result;
  }

  uint64_t left = allowance;
  for (uint64_t run = next_run; run <= remaining_runs; run++) {
    uint64_t pairs = image_blocks - run + 1;
    if (run == next_run) {
      pairs -= next_source;
    }
    if (pairs > left) {
      result.status = ACCESS_PAIR_EXCEEDS_ALLOWANCE;
      return result;
    }
    left -= pairs;
  }
  result.status = ACCESS_PAIR_FITS;
  result.required_pairs = allowance - left;
  return result;
}


typedef struct {
  bool future_key;
  bool positive;
} AccessPendingKeys;

// Private helper declarations; definition order is unchanged.
static inline void access_pending_observe_key(uint32_t leaf,
    const AKResult *result, void *context);
static inline uint32_t access_pending_allowance(uint64_t limit,
    uint64_t spent, uint32_t per_trial);
static inline bool access_pending_usage(const uint8_t *data, uint64_t known,
    uint64_t target, AccessLayout *layout);
static inline AKResult access_pending_keys(const uint8_t *data, uint64_t known,
    uint64_t prefix, const AccessLayout *layout, AccessPendingProgress *progress,
    AccessPendingKeys *keys);
static inline AccessRecoveryResult access_pending_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint8_t *trial, uint64_t blocks, uint64_t total,
    uint64_t target, uint64_t *iterations, uint64_t *selected_source,
    uint64_t *selected_run);

static inline void access_pending_observe_key(uint32_t leaf,
    const AKResult *result, void *context) {
  (void)leaf;
  AccessPendingKeys *keys = context;
  keys->future_key |= result->cross_unknowns != 0;
  keys->positive |= result->state == AK_COMPLETE_SUPPORTED
      && result->cross_matches != 0;
}

static inline uint32_t access_pending_allowance(uint64_t limit,
    uint64_t spent, uint32_t per_trial) {
  if (spent >= limit) {
    return 0;
  }
  const uint64_t left = limit - spent;
  return left < per_trial ? (uint32_t)left : per_trial;
}

// The inline allocation row must be entirely known and cover the target.
// No presumed suffix is read to reconstruct this geometry after a checkpoint.
static inline bool access_pending_usage(const uint8_t *data, uint64_t known,
    uint64_t target, AccessLayout *layout) {
  memset(layout, 0, sizeof(*layout));
  if (!access_header_parse(data, known, layout) || layout->encoded
      || layout->encoding_key != 0 || layout->version != 0
      || layout->page_size != ACCESS_JET3_PAGE_SIZE
      || known < 2 * ACCESS_JET3_PAGE_SIZE
      || known % ACCESS_JET3_PAGE_SIZE != 0
      || target % ACCESS_JET3_PAGE_SIZE != 0
      || target / ACCESS_JET3_PAGE_SIZE > AK_MAX_PAGE_TESTS) {
    return false;
  }
  const uint8_t *page = data + ACCESS_JET3_PAGE_SIZE;
  const uint32_t count = access_read_le16(page + 8);
  const uint16_t row_word = access_read_le16(page + 10);
  const uint32_t start = row_word & ACCESS_ROW_OFFSET_MASK;
  if (page[0] != ACCESS_PAGE_DATA || page[1] != 1 || count == 0 || count > 255
      || (row_word & UINT16_C(0xe000)) != 0 || start < 10 + count * 2
      || start > ACCESS_JET3_PAGE_SIZE - 6 || page[start] != ACCESS_MAP_INLINE) {
    return false;
  }
  const uint32_t first = access_read_le32(page + start + 1);
  const uint64_t covered = (ACCESS_JET3_PAGE_SIZE - start - 5) * UINT64_C(8);
  const uint64_t total = target / ACCESS_JET3_PAGE_SIZE;
  if (first > 2 || (uint64_t)first + covered < total) {
    return false;
  }
  layout->available_pages = (uint32_t)total;
  layout->required_pages = 2;
  layout->highest_used_page = 1;
  layout->used_pages = calloc((size_t)total, 1);
  check_memory_allocation(layout->used_pages, __LINE__, __FILE__, "Access optional usage map");
  layout->used_pages[0] = layout->used_pages[1] = 1;
  uint8_t scratch[ACCESS_JET4_PAGE_SIZE];
  if (!access_parse_global_map(data, known, layout, scratch)
      || layout->required_pages != total) {
    access_layout_clear(layout);
    return false;
  }
  return true;
}

static inline AKResult access_pending_keys(const uint8_t *data, uint64_t known,
    uint64_t prefix, const AccessLayout *layout, AccessPendingProgress *progress,
    AccessPendingKeys *keys) {
  const uint32_t pages = access_pending_allowance(ACCESS_PENDING_PAGE_LIMIT,
      progress->pages, AK_MAX_PAGE_TESTS);
  const uint32_t references = access_pending_allowance(ACCESS_PENDING_REFERENCE_LIMIT,
      progress->references, AK_MAX_REFERENCE_TESTS);
  AKBudget budget = {pages, references};
  const AKView view = {
    data, (size_t)known, layout->page_size, layout->version, layout->encoding_key,
    layout->encoded, (size_t)(prefix / layout->page_size), layout->used_pages,
    layout->available_pages, layout->available_pages, true
  };
  const AKResult result = ak_scan_known_leaves(&view, &budget,
                                             access_pending_observe_key, keys);
  progress->pages += pages - budget.page_tests_left;
  progress->references += references - budget.reference_tests_left;
  return result;
}

static inline AccessRecoveryResult access_pending_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint8_t *trial, uint64_t blocks, uint64_t total,
    uint64_t target, uint64_t *iterations, uint64_t *selected_source,
    uint64_t *selected_run) {
  AccessPendingProgress *p = &state->pending;
  const uint64_t bs = scalpel_state.blocksize;
  const uint64_t image = filemirror_apparent_blocks(scalpel_state.filemirror);
  if (bs < ACCESS_JET3_PAGE_SIZE || bs % ACCESS_JET3_PAGE_SIZE != 0
      || blocks < 2 || total <= blocks || total > image || image > INT64_MAX
      || target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || target % bs != 0 || target / bs != total
      || target / ACCESS_JET3_PAGE_SIZE > AK_MAX_PAGE_TESTS) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t prefix = blocks * bs;
  if (blockvector_get_data_length((*candidate)->b) != prefix) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  // Inflation can pad the image's final block; known bytes must be real bytes.
  for (uint64_t slot = 0; slot < blocks; slot++) {
    const int64_t actual = blockvector_get_actual_blocknumber((*candidate)->b, slot);
    uint64_t available = 0;
    if (actual < 0 || !filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, actual, &available) || available < bs) {
      return ACCESS_RECOVERY_NO_MATCH;
    }
  }
  const uint64_t remaining = total - blocks;
  memcpy(trial, blockvector_get_data_pointer((*candidate)->b), (size_t)prefix);
  AccessLayout layout;
  if (!access_pending_usage(trial, prefix, target, &layout)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if ((p->flags & ACCESS_PENDING_STARTED) != 0
      && (p->image_blocks != image || p->prefix_blocks != blocks
          || p->total_blocks != total || p->target_length != target)) {
    access_pending_reset(p);
  }
  if ((p->flags & ACCESS_PENDING_STARTED) == 0) {
    state->progress.view = validator_search_view(*candidate);
    p->image_blocks = image;
    p->prefix_blocks = blocks;
    p->total_blocks = total;
    p->target_length = target;
    p->next_run = 1;
    p->flags = ACCESS_PENDING_STARTED;
    AccessPendingKeys keys = {0};
    const AKResult eligibility = access_pending_keys(trial, prefix, prefix, &layout, p, &keys);
    if (eligibility.unknown_reasons & AK_U_BUDGET) {
      p->flags |= ACCESS_PENDING_CAPPED;
    }
    else if (eligibility.conflicts || !keys.future_key) {
      p->flags |= ACCESS_PENDING_INELIGIBLE;
    }
  }
  if (!access_pending_state_valid(p, bs)) {
    access_layout_clear(&layout);
    return ACCESS_RECOVERY_NO_MATCH;
  }

  // An incomplete search cannot select a winner. Avoid trials that cannot
  // finish within the remaining lifetime pair allowance; retain normal fallback.
  // Skipped trials are not charged, so later scopes may have more budget.
  if ((p->flags & (ACCESS_PENDING_STARTED | ACCESS_PENDING_FINISHED
                  | ACCESS_PENDING_CAPPED | ACCESS_PENDING_INELIGIBLE))
          == ACCESS_PENDING_STARTED) {
    const AccessPairFeasibility cost = access_pending_pair_feasibility(
        image, remaining, p->next_run, p->next_source,
        ACCESS_PENDING_PAIR_LIMIT - p->pairs);
    if (cost.status == ACCESS_PAIR_INVALID) {
      access_layout_clear(&layout);
      return ACCESS_RECOVERY_NO_MATCH;
    }
    if (cost.status == ACCESS_PAIR_EXCEEDS_ALLOWANCE) {
      p->flags |= ACCESS_PENDING_CAPPED;
    }
  }

  while ((p->flags & ACCESS_PENDING_STARTED)
      && (p->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED
                      | ACCESS_PENDING_INELIGIBLE)) == 0) {
    const uint64_t run = p->next_run;
    const uint64_t source = p->next_source;
    const uint64_t known = (blocks + run) * bs;
    // Conservative materialization charge; helper copies consume page visits.
    const uint64_t copy_charge = known / layout.page_size;
    if (p->pairs == ACCESS_PENDING_PAIR_LIMIT
        || copy_charge > ACCESS_PENDING_COPY_LIMIT - p->copies) {
      p->flags |= ACCESS_PENDING_CAPPED;
      break;
    }
    p->pairs++;
    p->copies += copy_charge;
    bool usable = access_reassembly_range_available(*candidate, (int64_t)source,
                                                    run, blocks, -1, 0);
    // Apparent aliases must not reuse any physical block in the live prefix.
    for (uint64_t i = 0; usable && i < run; i++) {
      const int64_t actual = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                          (int64_t)(source + i));
      uint64_t available = 0;
      const void *data = filemirror_actual_block_data_pointer(
          scalpel_state.filemirror, actual, &available);
      // The general copy helper may zero-pad a short final disk block.
      if (!data || available < bs) {
        usable = false;
        break;
      }
      for (uint64_t j = 0; j < blocks; j++) {
        if (actual == blockvector_get_actual_blocknumber((*candidate)->b, j)) {
          usable = false;
          break;
        }
      }
    }
    bool positive = false;
    if (usable && access_reassembly_copy_run(trial, known, blocks, (int64_t)source, run)) {
      const uint32_t pages = access_pending_allowance(ACCESS_PENDING_PAGE_LIMIT,
          p->pages, ACCESS_PENDING_MAX_PAGE_VISITS);
      const uint32_t references = access_pending_allowance(ACCESS_PENDING_REFERENCE_LIMIT,
          p->references, ACCESS_PENDING_MAX_REFERENCE_VISITS);
      AccessPendingStructureBudget budget = {pages, references};
      const AccessPendingStructureView view = {
        trial, known, prefix, &layout, layout.available_pages, true
      };
      const AccessPendingStructureResult checked = access_pending_structure_scan(&view, &budget, true);
      p->pages += pages - budget.page_visits_left;
      p->references += references - budget.reference_visits_left;
      if (checked.reasons & (ACCESS_PENDING_PAGE_CAP | ACCESS_PENDING_REFERENCE_CAP)) {
        p->flags |= ACCESS_PENDING_CAPPED;
      }
      else if (checked.complete_known_scan && checked.state != ACCESS_PENDING_CONFLICTING
               && (checked.reasons & ~ACCESS_PENDING_UNKNOWN_BYTES) == 0) {
        AccessPendingKeys keys = {0};
        const AKResult key_result = access_pending_keys(trial, known, prefix, &layout, p, &keys);
        if (key_result.unknown_reasons & AK_U_BUDGET) {
          p->flags |= ACCESS_PENDING_CAPPED;
        }
        else {
          positive = key_result.conflicts == 0 && keys.positive;
        }
      }
    }
    if (positive) {
      if ((p->flags & ACCESS_PENDING_BEST) == 0) {
        p->flags |= ACCESS_PENDING_BEST;
        p->best_source = source;
        p->best_run = run;
      }
      else if (p->best_source != source) {
        p->flags |= ACCESS_PENDING_AMBIGUOUS;
      }
      else if (run > p->best_run) {
        p->best_run = run;
      }
    }
    // Every trial, including rejection, is committed before a checkpoint poll.
    if (source == image - run) {
      p->next_source = 0;
      p->next_run++;
      if (p->next_run > remaining && (p->flags & ACCESS_PENDING_CAPPED) == 0) {
        p->flags |= ACCESS_PENDING_FINISHED;
      }
    }
    else {
      p->next_source++;
    }
    if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)) {
      access_layout_clear(&layout);
      return ACCESS_RECOVERY_INTERRUPTED;
    }
  }
  AccessRecoveryResult result = ACCESS_RECOVERY_NO_MATCH;
  if (!XXH128_isEqual(state->progress.view, validator_search_view(*candidate))) {
    access_pending_reset(p);
    access_layout_clear(&layout);
    return result;
  }
  if ((p->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_BEST
                   | ACCESS_PENDING_CAPPED | ACCESS_PENDING_AMBIGUOUS))
          == (ACCESS_PENDING_FINISHED | ACCESS_PENDING_BEST)
      && access_reassembly_range_available(*candidate, (int64_t)p->best_source,
                                           p->best_run, blocks, -1, 0)) {
    *selected_source = p->best_source;
    *selected_run = p->best_run;
    result = ACCESS_RECOVERY_MATCH;
  }
  access_layout_clear(&layout);
  return result;
}

// Optional modern Access evidence helpers. Numeric and structural sections
// retain their respective license notices. See THIRD_PARTY_NOTICES.
#include <stdlib.h>


/* SPDX-License-Identifier: Apache-2.0
 * Optional evidence, not an Access validator or recovery policy.
 * Format/numeric rules derived from Jackcess revision
 * 629675eb2c3c2801b669a418637a53fc391f3ef8.
 * Reference: Copyright (c) 2005-2008 Health Market Science, Inc.;
 * Copyright (c) 2016 James Ahlborn; Copyright (c) 2024 Markus Spann.
 * See THIRD_PARTY_NOTICES, Jackcess section. Unsupported never means rejection.
 */
#ifndef ACCESS_JET4_LONG4_OPTIONAL_H
#define ACCESS_JET4_LONG4_OPTIONAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define AJK_PAGE_SIZE 4096u
#define AJK_MAX_PAGES 4096u
#define AJK_MAX_PAGE_TESTS 4096u
#define AJK_MAX_REFERENCE_TESTS 16384u
#define AJK_MAX_COLUMNS 255u
#define AJK_MAX_INDEX_COLUMNS 10u
#define AJK_MAX_ENTRIES 256u
#define AJK_MAX_KEY_BYTES 50u

typedef enum {
  AJK_UNKNOWN = 0, AJK_COMPLETE_SUPPORTED, AJK_KNOWN_CONFLICT
} AJKState;
enum {
  AJK_U_VIEW = 1u << 0, AJK_U_ALLOCATION = 1u << 1,
  AJK_U_LEAF = 1u << 2, AJK_U_SCHEMA = 1u << 3,
  AJK_U_DESTINATION = 1u << 4, AJK_U_ROW = 1u << 5,
  AJK_U_FREE = 1u << 6, AJK_U_BUDGET = 1u << 7,
  AJK_U_EMPTY = 1u << 8, AJK_U_ENTRY_CAP = 1u << 9
};
typedef struct {
  const uint8_t *data;
  size_t known_bytes;
  size_t current_prefix_pages;
  uint32_t page_size, version, encoding_key;
  bool ace, encoded, unsupported_encoding;
  /* Caller-authenticated complete bitmap for this view. Actual capacity is
   * independent of domain/known extent. No padded bytes may be called known. */
  const uint8_t *allocated_pages;
  size_t allocation_pages, allocation_capacity;
  bool allocation_complete;
/* ACCESS_PENDING_EXTENT_BEGIN */
  /* Optional metadata observer; a separate caller-owned reference allowance. */
  uint32_t *pending_checks_left;
/* ACCESS_PENDING_EXTENT_END */
} AJKView;
typedef struct {
  uint32_t page_tests_left, reference_tests_left;
} AJKBudget;
typedef struct {
  uint32_t matches, conflicts, unknowns;
} AJKCounts;
typedef struct {
  AJKState state;
  uint32_t unknown_reasons, references, matches, conflicts, unknowns;
  /* Bounded mask discovery may find more entries than remaining reference
   * allowance. Do not read their trailers or invent directional counts. */
  uint32_t unvisited_references;
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
  /* Complete cross-leaf dependency extent, not ownership of intervening bytes. */
  uint32_t required_known_pages;
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
  AJKCounts old_to_new, new_to_old, old_internal, new_internal;
  uint32_t complete_indexes, conflicting_indexes, unknown_indexes;
  uint32_t free_pages_skipped, free_leaf_skips, free_owner_skips, free_target_skips;
/* ACCESS_PENDING_EXTENT_BEGIN */
  uint32_t pending_extent, pending_checks;
  bool pending_capped;
/* ACCESS_PENDING_EXTENT_END */
} AJKResult;
typedef void (*AJKObserver)(uint32_t leaf, const AJKResult *, void *context);


static inline uint16_t ajk_le16(const uint8_t *p);
static inline uint32_t ajk_le32(const uint8_t *p);
static inline bool ajk_span(size_t limit, size_t offset, size_t length);
static inline bool ajk_view_ok(const AJKView *v, const AJKBudget *b);
static inline bool ajk_map_ok(const AJKView *v);
static inline const uint8_t *ajk_page(const AJKView *v, uint32_t page,
                                     AJKBudget *b, uint32_t *reason);


static inline uint16_t ajk_le16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t ajk_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
      | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline bool ajk_span(size_t limit, size_t offset, size_t length) {
  return offset <= limit && length <= limit - offset;
}
static inline bool ajk_view_ok(const AJKView *v, const AJKBudget *b) {
  return v && b && v->data && v->page_size == AJK_PAGE_SIZE
      && ((v->version == 1 && !v->ace)
          || (v->ace && (v->version == 2 || v->version == 3
                        || v->version == 5 || v->version == 6)))
      && !v->encoding_key && !v->encoded && !v->unsupported_encoding
      && v->known_bytes >= 2u * AJK_PAGE_SIZE
      && v->known_bytes % AJK_PAGE_SIZE == 0
      && v->known_bytes / AJK_PAGE_SIZE <= AJK_MAX_PAGES
      && v->current_prefix_pages <= v->known_bytes / AJK_PAGE_SIZE
      && b->page_tests_left <= AJK_MAX_PAGE_TESTS
      && b->reference_tests_left <= AJK_MAX_REFERENCE_TESTS;
}
static inline bool ajk_map_ok(const AJKView *v) {
  return v->allocated_pages && v->allocation_complete
      && v->allocation_pages >= 2 && v->allocation_pages <= AJK_MAX_PAGES
      && v->allocation_pages <= v->allocation_capacity
      && v->known_bytes / AJK_PAGE_SIZE <= v->allocation_pages;
}
static inline const uint8_t *ajk_page(const AJKView *v, uint32_t page,
                                     AJKBudget *b, uint32_t *reason) {
  if (page < 2 || page >= v->allocation_pages
      || page >= v->known_bytes / AJK_PAGE_SIZE) {
    *reason |= AJK_U_DESTINATION;
    return NULL;
  }
  if (!b->page_tests_left) { *reason |= AJK_U_BUDGET; return NULL; }
  --b->page_tests_left;
  if (!v->allocated_pages[page]) { *reason |= AJK_U_FREE; return NULL; }
  return v->data + (size_t)page * AJK_PAGE_SIZE;
}

typedef struct {
  uint16_t number, fixed_offset, variable_index, length;
  uint8_t type, flags, extended_flags;
} AJKColumn;
typedef struct {
  uint16_t max_columns, variable_columns, fixed_extent, indexed_count;
  AJKColumn indexed[AJK_MAX_INDEX_COLUMNS];
  bool descending[AJK_MAX_INDEX_COLUMNS];
} AJKSchema;


static inline bool ajk_schema(const uint8_t *p, uint32_t leaf, AJKSchema *s);
static inline bool ajk_append(uint8_t *key, size_t *length, uint8_t byte);
static inline bool ajk_long_payload(const uint8_t *value, uint8_t direction_mask,
                                    uint8_t *key, size_t *length);
static inline bool ajk_row_key(const uint8_t *page, uint32_t owner, uint8_t row,
                               const AJKSchema *s, uint8_t *key, size_t *length);
static inline AJKCounts *ajk_direction(AJKResult *r, const AJKView *v,
                                      uint32_t leaf, uint32_t target);
static inline AJKResult access_jet4_key_leaf(const AJKView *v, uint32_t number,
                                            AJKBudget *b);
static inline void ajk_add_counts(AJKCounts *to, const AJKCounts *from);
static inline AJKResult access_jet4_key_scan(const AJKView *v, AJKBudget *b,
                                            AJKObserver observe, void *context);


/* Jet4/ACE metadata adapter. Names only locate descriptors; never select them. */
static inline bool ajk_schema(const uint8_t *p, uint32_t leaf, AJKSchema *s) {
  memset(s, 0, sizeof(*s));
  if (p[0] != 2 || p[1] != 1 || ajk_le32(p + 4)) { return false; }
  const uint32_t maximum = ajk_le16(p + 41), variables = ajk_le16(p + 43);
  const uint32_t count = ajk_le16(p + 45), logical = ajk_le32(p + 47);
  const uint32_t physical = ajk_le32(p + 51);
  if (!count || maximum > AJK_MAX_COLUMNS || count > maximum || variables > maximum
      || !physical || physical > 32 || logical > 32 || physical > logical) { return false; }
  size_t pos = 63 + 12 * physical;
  if (!ajk_span(AJK_PAGE_SIZE, pos, 25 * count)) { return false; }
  AJKColumn columns[AJK_MAX_COLUMNS];
  bool seen[AJK_MAX_COLUMNS] = {false}, seen_variable[AJK_MAX_COLUMNS] = {false};
  s->max_columns = (uint16_t)maximum; s->variable_columns = (uint16_t)variables;
  for (uint32_t i = 0; i < count; ++i, pos += 25) {
    const uint8_t *c = p + pos;
    AJKColumn col = {ajk_le16(c + 5), ajk_le16(c + 21), ajk_le16(c + 7),
                     ajk_le16(c + 23), c[0], c[15], c[16]};
    if (col.number >= maximum || seen[col.number] || (col.extended_flags & 0xc0)
        || col.type == 0x12) { return false; }
    seen[col.number] = true; columns[col.number] = col;
    if (!(col.flags & 1)) {
      if (col.variable_index >= variables || seen_variable[col.variable_index]) { return false; }
      seen_variable[col.variable_index] = true;
    } else if (col.type != 1) {
      const uint32_t end = (uint32_t)col.fixed_offset + col.length;
      if (end > AJK_PAGE_SIZE - 2) { return false; }
      if (end > s->fixed_extent) { s->fixed_extent = (uint16_t)end; }
    }
  }
  for (uint32_t i = 0; i < count; ++i) {
    if (!ajk_span(AJK_PAGE_SIZE, pos, 2)) { return false; }
    uint16_t n = ajk_le16(p + pos); pos += 2;
    if ((n & 1) || !ajk_span(AJK_PAGE_SIZE, pos, n)) { return false; }
    pos += n;
  }
  if (!ajk_span(AJK_PAGE_SIZE, pos, 52 * physical)) { return false; }
  const uint8_t *selected = NULL;
  for (uint32_t i = 0; i < physical; ++i) {
    const uint8_t *d = p + pos + 52 * i;
    if (ajk_le32(d + 38) == leaf) {
      if (selected) { return false; }
      selected = d;
    }
  }
  if (!selected) { return false; }
  bool indexed[AJK_MAX_COLUMNS] = {false}, unused = false;
  for (uint32_t i = 0; i < AJK_MAX_INDEX_COLUMNS; ++i) {
    uint16_t id = ajk_le16(selected + 4 + 3 * i);
    uint8_t direction = selected[6 + 3 * i];
    if (id == UINT16_MAX) { unused = true; continue; }
    if (unused || direction > 1 || id >= maximum || !seen[id] || indexed[id]) { return false; }
    indexed[id] = true;
    AJKColumn col = columns[id];
    if (col.type != 4 || col.length != 4 || (col.flags & ~0x17u) || col.extended_flags) { return false; }
    if ((col.flags & 1) && col.fixed_offset > AJK_PAGE_SIZE - 2 - 4) { return false; }
    s->descending[s->indexed_count] = direction == 0;
    s->indexed[s->indexed_count++] = col;
  }
  return s->indexed_count != 0;
}

static inline bool ajk_append(uint8_t *key, size_t *length, uint8_t byte) {
  if (*length >= AJK_MAX_KEY_BYTES) { return false; }
  key[(*length)++] = byte;
  return true;
}

/* This LONG payload transform matches the Jet3 numeric-key transform.
 * Only its row/schema adapter differs. No collation resources are used. */
static inline bool ajk_long_payload(const uint8_t *value, uint8_t direction_mask,
                                    uint8_t *key, size_t *length) {
  return ajk_append(key, length, (uint8_t)(value[3] ^ 0x80 ^ direction_mask))
      && ajk_append(key, length, (uint8_t)(value[2] ^ direction_mask))
      && ajk_append(key, length, (uint8_t)(value[1] ^ direction_mask))
      && ajk_append(key, length, (uint8_t)(value[0] ^ direction_mask));
}

/* Jet4 row adapter: LE16 count and reversed LE16 variable offsets, no Jet3
 * jump table. Validate the complete footer even for fixed-only/all-null keys. */
static inline bool ajk_row_key(const uint8_t *page, uint32_t owner, uint8_t row,
                               const AJKSchema *s, uint8_t *key, size_t *length) {
  *length = 0;
  if (page[0] != 1 || page[1] != 1 || ajk_le16(page + 2) > AJK_PAGE_SIZE
      || ajk_le32(page + 4) != owner) { return false; }
  uint32_t count = ajk_le16(page + 12);
  size_t directory_end = 14 + (size_t)count * 2;
  if (count > 255 || row >= count || directory_end > AJK_PAGE_SIZE) { return false; }
  size_t start = 0, stop = 0, previous = AJK_PAGE_SIZE;
  for (uint32_t i = 0; i < count; ++i) {
    uint16_t word = ajk_le16(page + 14 + 2 * i);
    size_t offset = word & 0x1fff;
    if (offset < directory_end || offset > previous
        || (offset == previous && (i == row || (word & 0xe000) != 0xc000))) {
      return false;
    }
    if (i == row) {
      if (word & 0xe000) { return false; }
      start = offset; stop = previous;
    }
    previous = offset;
  }
  const uint8_t *r = page + start;
  const size_t row_length = stop - start;
  if (row_length < 2) { return false; }
  uint32_t columns = ajk_le16(r);
  if (columns > s->max_columns) { return false; }
  size_t null_bytes = (columns + 7) / 8;
  if (null_bytes > row_length - 2) { return false; }
  size_t null_start = row_length - null_bytes, fixed_limit = null_start;
  uint16_t offsets[AJK_MAX_COLUMNS + 1];
  uint32_t variable_count = 0;
  if (s->variable_columns) {
    if (null_start < 4) { return false; }
    variable_count = ajk_le16(r + null_start - 2);
    if (variable_count > s->variable_columns || variable_count > AJK_MAX_COLUMNS
        || null_start < 4 + 2 * (size_t)variable_count) { return false; }
    size_t top = null_start - 4, bottom = top - 2 * variable_count;
    if (!ajk_span(bottom, 2, s->fixed_extent)) { return false; }
    for (uint32_t i = 0; i <= variable_count; ++i) {
      offsets[i] = ajk_le16(r + top - 2 * i);
      if (offsets[i] < 2 + s->fixed_extent || offsets[i] > bottom
          || (i && offsets[i] < offsets[i - 1])) { return false; }
    }
    fixed_limit = offsets[0];
  }
  if (!ajk_span(fixed_limit, 2, s->fixed_extent)) { return false; }
  for (uint32_t i = 0; i < s->indexed_count; ++i) {
    const AJKColumn *c = &s->indexed[i];
    const uint8_t direction_mask = s->descending[i] ? 0xff : 0;
    bool is_null = c->number >= columns
        || !(r[null_start + c->number / 8] & (1u << (c->number % 8)));
    if (is_null) {
      if (!ajk_append(key, length, direction_mask)) { return false; }
      continue;
    }
    if (!ajk_append(key, length, (uint8_t)(0x7f ^ direction_mask))) { return false; }
    size_t value;
    if (c->flags & 1) {
      value = 2 + c->fixed_offset;
      if (!ajk_span(fixed_limit, value, 4)) { return false; }
    } else {
      if (c->variable_index >= variable_count
          || offsets[c->variable_index + 1] - offsets[c->variable_index] != 4) { return false; }
      value = offsets[c->variable_index];
    }
    if (!ajk_long_payload(r + value, direction_mask, key, length)) { return false; }
  }
  return true;
}

static inline AJKCounts *ajk_direction(AJKResult *r, const AJKView *v,
                                       uint32_t leaf, uint32_t target) {
  bool old_leaf = leaf < v->current_prefix_pages;
  bool old_target = target < v->current_prefix_pages;
  if (old_leaf && !old_target) { return &r->old_to_new; }
  if (!old_leaf && old_target) { return &r->new_to_old; }
  return old_leaf ? &r->old_internal : &r->new_internal;
}

static inline AJKResult access_jet4_key_leaf(const AJKView *v, uint32_t number,
                                            AJKBudget *b) {
  AJKResult r = {0}; r.unknown_indexes = 1;
  if (!ajk_view_ok(v, b)) { r.unknown_reasons = AJK_U_VIEW; return r; }
  if (!ajk_map_ok(v)) { r.unknown_reasons = AJK_U_ALLOCATION; return r; }
  const uint8_t *leaf = ajk_page(v, number, b, &r.unknown_reasons);
  if (!leaf) { r.free_leaf_skips = !!(r.unknown_reasons & AJK_U_FREE); return r; }
  if (leaf[0] != 4 || leaf[1] != 1 || ajk_le16(leaf + 2) > AJK_PAGE_SIZE
      || ajk_le32(leaf + 12) || ajk_le32(leaf + 16) || ajk_le32(leaf + 20)
      || ajk_le16(leaf + 24)) { r.unknown_reasons |= AJK_U_LEAF; return r; }
  uint32_t owner = ajk_le32(leaf + 4);
  const uint8_t *tdef = ajk_page(v, owner, b, &r.unknown_reasons);
  AJKSchema schema;
  if (!tdef || !ajk_schema(tdef, number, &schema)) {
    r.free_owner_skips = !!(r.unknown_reasons & AJK_U_FREE);
    r.unknown_reasons |= AJK_U_SCHEMA; return r;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
  uint32_t required_page = number > owner ? number : owner;
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
/* ACCESS_PENDING_EXTENT_BEGIN */
  uint32_t pending_page = number > owner ? number : owner;
  bool pending_ok = v->pending_checks_left && number < v->current_prefix_pages;
  bool pending_future = false;
/* ACCESS_PENDING_EXTENT_END */
  uint16_t ends[AJK_MAX_ENTRIES]; uint32_t entries = 0;
  for (uint32_t end = 0; end < 453 * 8; ++end) {
    if (!(leaf[27 + end / 8] & (1u << (end % 8)))) { continue; }
    if (entries == AJK_MAX_ENTRIES) { r.unknown_reasons |= AJK_U_ENTRY_CAP; return r; }
    if (end > AJK_PAGE_SIZE - 480 || end < (entries ? ends[entries - 1] : 0) + 5u) {
      r.unknown_reasons |= AJK_U_LEAF; return r;
    }
    ends[entries++] = (uint16_t)end;
  }
  if (!entries) { r.unknown_reasons |= AJK_U_EMPTY; return r; }
  size_t start = 480;
  for (uint32_t i = 0; i < entries; ++i) {
    if (!b->reference_tests_left) {
      r.unknown_reasons |= AJK_U_BUDGET;
      r.unvisited_references = entries - i;
      break;
    }
    --b->reference_tests_left;
    ++r.references;
    size_t end = 480 + ends[i];
    uint32_t target = ((uint32_t)leaf[end - 4] << 16)
        | ((uint32_t)leaf[end - 3] << 8) | leaf[end - 2];
    uint8_t row = leaf[end - 1];
/* ACCESS_PENDING_EXTENT_BEGIN */
    if (v->pending_checks_left && number < v->current_prefix_pages) {
      if (!*v->pending_checks_left) {
        pending_ok = false; r.pending_capped = true;
      } else {
        --*v->pending_checks_left; ++r.pending_checks;
        if (target < 2 || target >= v->allocation_pages || !v->allocated_pages[target]) {
          pending_ok = false;
        }
        if (target > pending_page) { pending_page = target; }
        pending_future |= target >= v->known_bytes / AJK_PAGE_SIZE;
      }
    }
/* ACCESS_PENDING_EXTENT_END */
    AJKCounts *direction = ajk_direction(&r, v, number, target);
    uint32_t reason = 0; bool supported = false;
    uint8_t key[AJK_MAX_KEY_BYTES]; size_t key_length = 0;
    const uint8_t *page = ajk_page(v, target, b, &reason);
    if (page) {
      supported = ajk_row_key(page, owner, row, &schema, key, &key_length);
      if (!supported) { reason |= AJK_U_ROW; }
    }
    if (!supported) {
      ++r.unknowns; ++direction->unknowns; r.unknown_reasons |= reason;
      r.free_target_skips += !!(reason & AJK_U_FREE);
    } else if (key_length != end - start - 4 || memcmp(key, leaf + start, key_length)) {
      ++r.conflicts; ++direction->conflicts;
    } else {
      ++r.matches; ++direction->matches;
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
      if (target > required_page) { required_page = target; }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
    }
    start = end;
  }
  if (r.conflicts) {
    r.state = AJK_KNOWN_CONFLICT; r.conflicting_indexes = 1; r.unknown_indexes = 0;
  } else if (!r.unknowns && !r.unvisited_references) {
    r.state = AJK_COMPLETE_SUPPORTED; r.complete_indexes = 1; r.unknown_indexes = 0;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
  if (r.state == AJK_COMPLETE_SUPPORTED && (r.old_to_new.matches || r.new_to_old.matches)) {
    r.required_known_pages = required_page + 1;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
/* ACCESS_PENDING_EXTENT_BEGIN */
  if (pending_ok && pending_future && r.state == AJK_UNKNOWN
      && r.unknown_reasons == AJK_U_DESTINATION && !r.unvisited_references
      && !r.conflicts && !r.pending_capped) {
    r.pending_extent = pending_page + 1;
  }
/* ACCESS_PENDING_EXTENT_END */
  return r;
}

static inline void ajk_add_counts(AJKCounts *to, const AJKCounts *from) {
  to->matches += from->matches; to->conflicts += from->conflicts; to->unknowns += from->unknowns;
}
static inline AJKResult access_jet4_key_scan(const AJKView *v, AJKBudget *b,
                                            AJKObserver observe, void *context) {
  AJKResult total = {0};
  if (!ajk_view_ok(v, b)) { total.unknown_reasons = AJK_U_VIEW; return total; }
  if (!ajk_map_ok(v)) { total.unknown_reasons = AJK_U_ALLOCATION; return total; }
  for (uint32_t page = 2; page < v->known_bytes / AJK_PAGE_SIZE; ++page) {
    if (!b->page_tests_left) { total.unknown_reasons |= AJK_U_BUDGET; ++total.unknown_indexes; break; }
    --b->page_tests_left;
    if (!v->allocated_pages[page]) { ++total.free_pages_skipped; continue; }
    const uint8_t *p = v->data + (size_t)page * AJK_PAGE_SIZE;
    if ((p[0] & 7) != 4) { continue; }
    AJKResult one = access_jet4_key_leaf(v, page, b);
    if (observe) { observe(page, &one, context); }
    total.unknown_reasons |= one.unknown_reasons;
#define AJK_SUM(field) total.field += one.field
    AJK_SUM(references); AJK_SUM(matches); AJK_SUM(conflicts); AJK_SUM(unknowns);
    AJK_SUM(unvisited_references);
    AJK_SUM(complete_indexes); AJK_SUM(conflicting_indexes); AJK_SUM(unknown_indexes);
    AJK_SUM(free_leaf_skips); AJK_SUM(free_owner_skips); AJK_SUM(free_target_skips);
/* ACCESS_PENDING_EXTENT_BEGIN */
    AJK_SUM(pending_checks); total.pending_capped |= one.pending_capped;
/* ACCESS_PENDING_EXTENT_END */
#undef AJK_SUM
    ajk_add_counts(&total.old_to_new, &one.old_to_new);
    ajk_add_counts(&total.new_to_old, &one.new_to_old);
    ajk_add_counts(&total.old_internal, &one.old_internal);
    ajk_add_counts(&total.new_internal, &one.new_internal);
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
    if (one.required_known_pages > total.required_known_pages) {
      total.required_known_pages = one.required_known_pages;
    }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
  }
  if (total.conflicts) { total.state = AJK_KNOWN_CONFLICT; }
  else if (total.complete_indexes && !total.unknown_indexes && !total.unknown_reasons) {
    total.state = AJK_COMPLETE_SUPPORTED;
  } else if (!total.complete_indexes && !total.unknown_indexes) {
    total.unknown_reasons |= AJK_U_EMPTY;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
  /* Earlier callbacks are local evidence; only the final scan can clear vetoes. */
  if (total.conflicts || (total.unknown_reasons & (AJK_U_BUDGET | AJK_U_ENTRY_CAP))
      || total.unvisited_references) {
    total.required_known_pages = 0;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
  return total;
}
#endif



// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2005-2026 Golden G. Richard III and contributors.
// Modern-only structural evidence derived from the Scalpel3 Access checks.
#ifndef ACCESS_MODERN_STRUCTURE_H
#define ACCESS_MODERN_STRUCTURE_H
/* Optional structural evidence using AccessLayout and the
 * existing access_copy_page/access_page_valid/access_read_* definitions.
 * No file acceptance, allocation-map parsing, search, or typed-key evidence. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ACCESS_MODERN_PENDING_MAX_PAGE_VISITS UINT32_C(4096)
#define ACCESS_MODERN_PENDING_MAX_REFERENCE_VISITS UINT32_C(16384)

typedef enum {
  ACCESS_MODERN_PENDING_INCOMPLETE = 0,
  ACCESS_MODERN_PENDING_COMPATIBLE,
  ACCESS_MODERN_PENDING_CONFLICTING
} AccessModernPendingStructureState;

enum {
  ACCESS_MODERN_PENDING_INPUT = 1u << 0,
  ACCESS_MODERN_PENDING_UNSUPPORTED = 1u << 1,
  ACCESS_MODERN_PENDING_MAP = 1u << 2,
  ACCESS_MODERN_PENDING_UNKNOWN_BYTES = 1u << 3,
  ACCESS_MODERN_PENDING_PAGE_CAP = 1u << 4,
  ACCESS_MODERN_PENDING_REFERENCE_CAP = 1u << 5
};

typedef struct {
  const uint8_t *data;
  uint64_t known_bytes;
  uint64_t prefix_bytes;
  const AccessLayout *layout;
  /* Actual readable used_pages storage, not an enlarged available_pages.
   * Caller authenticates a complete supported map for this candidate. */
  size_t map_capacity;
  bool map_complete;
} AccessModernPendingStructureView;

typedef struct {
  uint32_t page_visits_left;
  uint32_t reference_visits_left;
} AccessModernPendingStructureBudget;

typedef struct {
  AccessModernPendingStructureState state;
  uint32_t reasons;
  bool complete_known_scan;
  uint32_t page_visits;
  uint32_t page_copies;
  uint32_t reference_visits;
  uint32_t origin_slots;
  uint32_t free_origins;
  uint32_t local_pages;
  uint32_t local_bad;
  uint32_t relationship_origins;
  uint32_t known_endpoints;
  uint32_t matched_references;
  uint32_t deferred_references;
  uint32_t bad_references;
  uint32_t capped_references;
  uint32_t bad_after_deferred;
  uint32_t owner_bad;
  uint32_t known_free_targets;
  uint32_t matched_free_targets;
  /* These count allocated-endpoint structural matches, never typed keys,
   * independent edges, uniqueness, or support for a live-state commit. */
  uint32_t cross_owner;
  uint32_t cross_reciprocal;
  uint32_t cross_child;
  uint32_t cross_leaf;
  uint32_t old_internal;
  uint32_t new_internal;
} AccessModernPendingStructureResult;

typedef enum {
  ACCESS_MODERN_PENDING_OWNER,
  ACCESS_MODERN_PENDING_PREVIOUS,
  ACCESS_MODERN_PENDING_NEXT,
  ACCESS_MODERN_PENDING_CHILD,
  ACCESS_MODERN_PENDING_LEAF
} AccessModernPendingStructureEdge;

// Private helper declarations; definition order is unchanged.
static inline bool access_modern_pending_take_page(AccessModernPendingStructureBudget *b,
                                            AccessModernPendingStructureResult *r);
static inline bool access_modern_pending_take_reference(AccessModernPendingStructureBudget *b,
                                                 AccessModernPendingStructureResult *r);
static inline void access_modern_pending_bad(AccessModernPendingStructureResult *r,
                                      bool local, bool owner);
static inline bool access_modern_pending_edge(const AccessModernPendingStructureView *v,
                                       AccessModernPendingStructureBudget *b,
                                       AccessModernPendingStructureResult *r,
                                       uint32_t from, uint32_t to, uint32_t owner,
                                       uint32_t row, AccessModernPendingStructureEdge edge);
static inline bool access_modern_pending_relationships(const AccessModernPendingStructureView *v,
                                                AccessModernPendingStructureBudget *b,
                                                AccessModernPendingStructureResult *r,
                                                uint32_t number, const uint8_t *page);
static inline AccessModernPendingStructureResult access_modern_pending_structure_inspect(
    const AccessModernPendingStructureView *v, AccessModernPendingStructureBudget *b);

static inline bool access_modern_pending_take_page(AccessModernPendingStructureBudget *b,
                                            AccessModernPendingStructureResult *r) {
  if (b->page_visits_left == 0) {
    r->reasons |= ACCESS_MODERN_PENDING_PAGE_CAP;
    return false;
  }
  b->page_visits_left--;
  r->page_visits++;
  return true;
}

static inline bool access_modern_pending_take_reference(AccessModernPendingStructureBudget *b,
                                                 AccessModernPendingStructureResult *r) {
  if (b->reference_visits_left == 0) {
    r->reasons |= ACCESS_MODERN_PENDING_REFERENCE_CAP;
    return false;
  }
  b->reference_visits_left--;
  r->reference_visits++;
  return true;
}

static inline void access_modern_pending_bad(AccessModernPendingStructureResult *r,
                                      bool local, bool owner) {
  if (local) {
    r->local_bad++;
  }
  else {
    r->bad_references++;
  }
  r->owner_bad += owner ? 1u : 0u;
  r->bad_after_deferred += r->deferred_references != 0 ? 1u : 0u;
}

/* Preserve the production relationship predicates, including checks against
 * known free targets. Only unknown bytes defer; out-of-domain targets are bad.
 * False means budget exhaustion, NOT a relationship contradiction. */
static inline bool access_modern_pending_edge(const AccessModernPendingStructureView *v,
                                       AccessModernPendingStructureBudget *b,
                                       AccessModernPendingStructureResult *r,
                                       uint32_t from, uint32_t to, uint32_t owner,
                                       uint32_t row, AccessModernPendingStructureEdge edge) {
  if (!access_modern_pending_take_reference(b, r)) {
    return false;
  }
  const AccessLayout *layout = v->layout;
  if (to >= layout->available_pages) {
    access_modern_pending_bad(r, false, edge == ACCESS_MODERN_PENDING_OWNER);
    return true;
  }
  const uint64_t end = ((uint64_t)to + 1) * layout->page_size;
  if (end > v->known_bytes) {
    r->deferred_references++;
    return true;
  }
  if (!access_modern_pending_take_page(b, r)) {
    r->capped_references++;
    return false;
  }
  uint8_t target[ACCESS_JET4_PAGE_SIZE];
  r->page_copies++;
  if (!access_copy_page(v->data, v->known_bytes, layout, to, target)) {
    access_modern_pending_bad(r, false, edge == ACCESS_MODERN_PENDING_OWNER);
    return true;
  }
  r->known_endpoints++;
  const bool allocated = layout->used_pages[to] != 0;
  r->known_free_targets += allocated ? 0u : 1u;
  const uint8_t type = target[0] & UINT8_C(7);
  bool valid;
  if (edge == ACCESS_MODERN_PENDING_OWNER) {
    valid = type == ACCESS_PAGE_TABLE_DEFINITION;
  }
  else if (edge == ACCESS_MODERN_PENDING_LEAF) {
    valid = type == ACCESS_PAGE_DATA && access_read_le32(target + 4) == owner
        && row < access_read_le16(target + 12);
  }
  else {
    valid = type == ACCESS_PAGE_INDEX_NODE || type == ACCESS_PAGE_INDEX_LEAF;
    if (edge == ACCESS_MODERN_PENDING_PREVIOUS) {
      valid = valid && access_read_le32(target + 16) == from;
    }
    else if (edge == ACCESS_MODERN_PENDING_NEXT) {
      valid = valid && access_read_le32(target + 12) == from;
    }
  }
  if (!valid) {
    access_modern_pending_bad(r, false, edge == ACCESS_MODERN_PENDING_OWNER);
    return true;
  }
  r->matched_references++;
  if (!allocated) {
    r->matched_free_targets++;
    return true;
  }
  const bool old_from = ((uint64_t)from + 1) * layout->page_size <= v->prefix_bytes;
  const bool old_to = end <= v->prefix_bytes;
  if (old_from == old_to) {
    r->old_internal += old_from ? 1u : 0u;
    r->new_internal += old_from ? 0u : 1u;
  }
  else if (edge == ACCESS_MODERN_PENDING_OWNER) {
    r->cross_owner++;
  }
  else if (edge == ACCESS_MODERN_PENDING_LEAF) {
    r->cross_leaf++;
  }
  else if (edge == ACCESS_MODERN_PENDING_CHILD) {
    r->cross_child++;
  }
  else {
    r->cross_reciprocal++;
  }
  return true;
}

static inline bool access_modern_pending_relationships(const AccessModernPendingStructureView *v,
                                                AccessModernPendingStructureBudget *b,
                                                AccessModernPendingStructureResult *r,
                                                uint32_t number, const uint8_t *page) {
  const uint8_t type = page[0] & UINT8_C(7);
  const uint32_t owner = access_read_le32(page + 4);
  const bool index = type == ACCESS_PAGE_INDEX_NODE || type == ACCESS_PAGE_INDEX_LEAF;
  if (index || (type == ACCESS_PAGE_TABLE_DEFINITION && owner != 0)
      || (type == ACCESS_PAGE_DATA && owner != 0 && owner != ACCESS_LONG_VALUE_PAGE_MARKER)) {
    if (!access_modern_pending_edge(v, b, r, number, owner, owner, 0, ACCESS_MODERN_PENDING_OWNER)) {
      return false;
    }
  }
  if (!index) {
    return true;
  }
  const uint32_t previous = access_read_le32(page + 12);
  const uint32_t next = access_read_le32(page + 16);
  const uint32_t child = access_read_le32(page + 20);
  if (previous != 0
      && !access_modern_pending_edge(v, b, r, number, previous, owner, 0, ACCESS_MODERN_PENDING_PREVIOUS)) {
    return false;
  }
  if (next != 0
      && !access_modern_pending_edge(v, b, r, number, next, owner, 0, ACCESS_MODERN_PENDING_NEXT)) {
    return false;
  }
  if (child != 0
      && !access_modern_pending_edge(v, b, r, number, child, owner, 0, ACCESS_MODERN_PENDING_CHILD)) {
    return false;
  }
  if (type != ACCESS_PAGE_INDEX_LEAF) {
    return true;
  }
  const uint32_t mask_start = UINT32_C(0x1b);
  const uint32_t entry_base = UINT32_C(0x1e0);
  uint32_t entry_start = entry_base;
  for (uint32_t relative = 1; relative <= ACCESS_JET4_PAGE_SIZE - entry_base; relative++) {
    const uint32_t mask_byte = mask_start + relative / 8;
    if (mask_byte >= entry_base || (page[mask_byte] & (UINT8_C(1) << (relative & 7))) == 0) {
      continue;
    }
    const uint32_t end = entry_base + relative;
    if (end < entry_start + 4) {
      if (!access_modern_pending_take_reference(b, r)) {
        return false;
      }
      access_modern_pending_bad(r, false, false);
    }
    else if (!access_modern_pending_edge(v, b, r, number, access_read_be24(page + end - 4),
                                  owner, page[end - 1], ACCESS_MODERN_PENDING_LEAF)) {
      return false;
    }
    entry_start = end;
  }
  return true;
}

/* Full-known, uncapped result is equivalent to access_page_valid at allocated
 * origins >=1 AND access_page_relationship_valid at allocated origins >=2.
 * Layout/map/data stay unchanged. A compatible result is not access_parse. */
static inline AccessModernPendingStructureResult access_modern_pending_structure_inspect(
    const AccessModernPendingStructureView *v, AccessModernPendingStructureBudget *b) {
  AccessModernPendingStructureResult r = {0};
  if (!v || !b || !v->data || !v->layout || v->known_bytes > SIZE_MAX
      || v->prefix_bytes > v->known_bytes
      || v->known_bytes < 2 * ACCESS_JET4_PAGE_SIZE
      || v->known_bytes % ACCESS_JET4_PAGE_SIZE != 0
      || v->prefix_bytes % ACCESS_JET4_PAGE_SIZE != 0
      || b->page_visits_left > ACCESS_MODERN_PENDING_MAX_PAGE_VISITS
      || b->reference_visits_left > ACCESS_MODERN_PENDING_MAX_REFERENCE_VISITS) {
    r.reasons = ACCESS_MODERN_PENDING_INPUT;
    return r;
  }
  const AccessLayout *layout = v->layout;
  if (layout->page_size != ACCESS_JET4_PAGE_SIZE
      || !((layout->version == 1 && !layout->ace)
           || (layout->ace && (layout->version == 2 || layout->version == 3
                               || layout->version == 5 || layout->version == 6)))
      || layout->encoding_key != 0 || layout->encoded || layout->unsupported_encoding) {
    r.reasons = ACCESS_MODERN_PENDING_UNSUPPORTED;
    return r;
  }
  if (!v->map_complete || !layout->used_pages || layout->available_pages < 2
      || layout->available_pages > UINT32_C(4096)
      || layout->available_pages > v->map_capacity) {
    r.reasons = ACCESS_MODERN_PENDING_MAP;
    return r;
  }
  const uint64_t extent = (uint64_t)layout->available_pages * layout->page_size;
  if (v->known_bytes > extent) {
    r.reasons = ACCESS_MODERN_PENDING_INPUT;
    return r;
  }
  if (v->known_bytes < extent) {
    r.reasons |= ACCESS_MODERN_PENDING_UNKNOWN_BYTES;
  }
  const uint32_t known_pages = (uint32_t)(v->known_bytes / layout->page_size);
  r.complete_known_scan = true;
  for (uint32_t number = 1; number < known_pages; number++) {
    if (!access_modern_pending_take_page(b, &r)) {
      r.complete_known_scan = false;
      break;
    }
    r.origin_slots++;
    if (layout->used_pages[number] == 0) {
      r.free_origins++;
      continue;
    }
    uint8_t page[ACCESS_JET4_PAGE_SIZE];
    r.local_pages++;
    r.page_copies++;
    if (!access_copy_page(v->data, v->known_bytes, layout, number, page)) {
      access_modern_pending_bad(&r, true, false);
      continue;
    }
    if (!access_page_valid(page, layout)) {
      access_modern_pending_bad(&r, true, false);
    }
    if (number >= 2) {
      r.relationship_origins++;
      if (!access_modern_pending_relationships(v, b, &r, number, page)) {
        r.complete_known_scan = false;
        break;
      }
    }
  }
  if (r.local_bad != 0 || r.bad_references != 0) {
    r.state = ACCESS_MODERN_PENDING_CONFLICTING;
  }
  else if (r.complete_known_scan && r.reasons == 0 && r.deferred_references == 0) {
    r.state = ACCESS_MODERN_PENDING_COMPATIBLE;
  }
  return r;
}
#endif



// Complete inline-map adapter for the modern optional search. The caller owns
// configured MAXIMUMSIZE/backing checks and must charge setup before this call.
// layout must be an empty destination; on success it owns used_pages and must
// be released with access_layout_clear. No unknown suffix is inspected.
//
static inline bool access_modern_pending_usage(const uint8_t *data,
                                                uint64_t known,
                                                uint64_t target,
                                                AccessLayout *layout);

static inline bool access_modern_pending_usage(const uint8_t *data,
                                                uint64_t known,
                                                uint64_t target,
                                                AccessLayout *layout) {
  if (!layout) {
    return false;
  }
  memset(layout, 0, sizeof(*layout));
  if (!data || known > SIZE_MAX || known < 2 * ACCESS_JET4_PAGE_SIZE
      || known > target || known % ACCESS_JET4_PAGE_SIZE != 0
      || target % ACCESS_JET4_PAGE_SIZE != 0
      || target > ACCESS_MAXIMUM_DATABASE_SIZE
      || target / ACCESS_JET4_PAGE_SIZE > AJK_MAX_PAGES
      || !access_header_parse(data, known, layout)
      || layout->page_size != ACCESS_JET4_PAGE_SIZE
      || !((layout->version == 1 && !layout->ace)
           || (layout->ace && (layout->version == 2 || layout->version == 3
                               || layout->version == 5 || layout->version == 6)))
      || layout->encoding_key != 0 || layout->encoded
      || layout->unsupported_encoding) {
    return false;
  }

  const uint8_t *page = data + ACCESS_JET4_PAGE_SIZE;
  const uint32_t count = access_read_le16(page + 12);
  const uint16_t row_word = access_read_le16(page + 14);
  const uint32_t start = row_word & ACCESS_ROW_OFFSET_MASK;
  if (page[0] != ACCESS_PAGE_DATA || page[1] != 1
      || count == 0 || count > ACCESS_MAXIMUM_ROWS_PER_PAGE
      || (row_word & UINT16_C(0xe000)) != 0
      || start < 14 + count * 2 || start > ACCESS_JET4_PAGE_SIZE - 6
      || page[start] != ACCESS_MAP_INLINE) {
    return false;
  }
  const uint32_t first = access_read_le32(page + start + 1);
  const uint64_t covered =
      (ACCESS_JET4_PAGE_SIZE - start - 5) * UINT64_C(8);
  const uint64_t total = target / ACCESS_JET4_PAGE_SIZE;
  if (first > 2 || (uint64_t)first + covered < total) {
    return false;
  }

  layout->available_pages = (uint32_t)total;
  layout->required_pages = 2;
  layout->highest_used_page = 1;
  layout->used_pages = (uint8_t *)calloc((size_t)total, 1);
  check_memory_allocation(layout->used_pages, __LINE__, __FILE__,
                          "Access modern optional usage map");
  layout->used_pages[0] = 1;
  layout->used_pages[1] = 1;
  uint8_t scratch[ACCESS_JET4_PAGE_SIZE];
  if (!access_parse_global_map(data, known, layout, scratch)
      || layout->required_pages != total) {
    access_layout_clear(layout);
    return false;
  }
  return true;
}


// Optional modern-only directed search using prefix-derived run lengths.
// No parser authority, candidate mutation, publication or backend policy here.

#define ACCESS_DIRECTED_CERTIFICATE_FIELDS 27u

typedef struct {
  uint32_t leaf;
  uint32_t fields[ACCESS_DIRECTED_CERTIFICATE_FIELDS];
} AccessDirectedCertificate;

typedef struct {
  AccessDirectedCertificate *records;
  size_t count;
  size_t compared;
  bool comparing;
  bool compatible;
} AccessDirectedCertificates;

typedef struct {
  AccessDirectedProgress *draft;
  bool valid;
} AccessDirectedDiscovery;

static inline int access_directed_compare_actual(const void *left,
                                                 const void *right);
static inline bool access_directed_prefix_available(const CarveInfo *candidate,
                                                    uint64_t blocks);
static inline bool access_directed_source_available(const CarveInfo *candidate,
                                                    uint64_t source,
                                                    uint64_t run);
static inline bool access_directed_charge(AccessPendingProgress *p,
    uint64_t pairs, uint64_t copies, uint64_t pages, uint64_t references);
static inline void access_directed_certificate_fields(const AJKResult *r,
                                                       uint32_t *fields);
static inline void access_directed_observe_certificate(uint32_t leaf,
    const AJKResult *r, void *context);
static inline void access_directed_observe_extent(uint32_t leaf,
    const AJKResult *r, void *context);
static inline AJKResult access_directed_keys(const uint8_t *data,
    uint64_t known, uint64_t prefix, const AccessLayout *layout,
    AccessPendingProgress *lifetime, bool discovery,
    AJKObserver observer, void *context);
static inline bool access_directed_evaluate(const uint8_t *data,
    uint64_t known, uint64_t prefix, const AccessLayout *layout,
    AccessPendingProgress *lifetime, AccessDirectedCertificates *certificates,
    uint64_t *required, bool *capped);
static inline bool access_directed_copy(const CarveInfo *candidate,
    uint8_t *trial, uint64_t blocks, uint64_t source, uint64_t run);
static inline bool access_directed_pairs_fit(const AccessDirectedProgress *p,
                                             const AccessPendingProgress *lifetime);
static inline AccessRecoveryResult access_directed_select(CarveInfo *candidate,
    AccessCarveState *state, uint64_t *source, uint64_t *run);
static inline AccessRecoveryResult access_directed_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, uint64_t *selected_source, uint64_t *selected_run);

static inline int access_directed_compare_actual(const void *left,
                                                 const void *right) {
  const int64_t a = *(const int64_t *)left;
  const int64_t b = *(const int64_t *)right;
  return (a > b) - (a < b);
}

// Validate the immutable live prefix once per entry, not once per source trial.
static inline bool access_directed_prefix_available(const CarveInfo *candidate,
                                                    uint64_t blocks) {
  if (!candidate || !candidate->b || blocks < 2
      || blocks > ACCESS_DIRECTED_MAX_PAGES
      || blockvector_get_num_blocks(candidate->b) != blocks
      || blockvector_get_data_length(candidate->b) != blocks * AJK_PAGE_SIZE) {
    return false;
  }
  int64_t actual[AJK_MAX_PAGES];
  for (uint64_t slot = 0; slot < blocks; slot++) {
    actual[slot] = blockvector_get_actual_blocknumber(candidate->b, slot);
    uint64_t available = 0;
    if (actual[slot] < 0 || !filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, actual[slot], &available)
        || available < AJK_PAGE_SIZE) {
      return false;
    }
  }
  qsort(actual, (size_t)blocks, sizeof(actual[0]), access_directed_compare_actual);
  for (uint64_t slot = 1; slot < blocks; slot++) {
    if (actual[slot] == actual[slot - 1]) {
      return false;
    }
  }
  return true;
}

// Public to the immediate adoption site. The live prefix must already have
// passed prefix_available and must not change between selection and adoption.
// A consecutive apparent interval must also be one consecutive physical run.
static inline bool access_directed_source_available(const CarveInfo *candidate,
                                                    uint64_t source,
                                                    uint64_t run) {
  if (!candidate || !candidate->b || scalpel_state.blocksize != AJK_PAGE_SIZE) {
    return false;
  }
  const uint64_t blocks = blockvector_get_num_blocks(candidate->b);
  const uint64_t image = filemirror_apparent_blocks(scalpel_state.filemirror);
  if (blocks < 2 || blocks >= ACCESS_DIRECTED_MAX_PAGES || run == 0
      || run > ACCESS_DIRECTED_MAX_PAGES - blocks || image > INT64_MAX
      || source >= image || run > image - source
      || blockvector_get_data_length(candidate->b) != blocks * AJK_PAGE_SIZE) {
    return false;
  }
  const int64_t first = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                     (int64_t)source);
  if (first < 0 || run - 1 > (uint64_t)(INT64_MAX - first)) {
    return false;
  }
  const int64_t last = first + (int64_t)(run - 1);
  for (uint64_t offset = 0; offset < run; offset++) {
    const int64_t actual = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                        (int64_t)(source + offset));
    uint64_t available = 0;
    if (actual != first + (int64_t)offset
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)
        || !filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                                 actual, &available)
        || available < AJK_PAGE_SIZE) {
      return false;
    }
  }
  for (uint64_t slot = 0; slot < blocks; slot++) {
    const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, slot);
    uint64_t available = 0;
    if (actual < 0 || (actual >= first && actual <= last)
        || !filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                                 actual, &available)
        || available < AJK_PAGE_SIZE) {
      return false;
    }
  }
  return true;
}

static inline bool access_directed_charge(AccessPendingProgress *p,
    uint64_t pairs, uint64_t copies, uint64_t pages, uint64_t references) {
  if (p->pairs > ACCESS_PENDING_PAIR_LIMIT
      || p->copies > ACCESS_PENDING_COPY_LIMIT
      || p->pages > ACCESS_PENDING_PAGE_LIMIT
      || p->references > ACCESS_PENDING_REFERENCE_LIMIT
      || pairs > ACCESS_PENDING_PAIR_LIMIT - p->pairs
      || copies > ACCESS_PENDING_COPY_LIMIT - p->copies
      || pages > ACCESS_PENDING_PAGE_LIMIT - p->pages
      || references > ACCESS_PENDING_REFERENCE_LIMIT - p->references) {
    return false;
  }
  p->pairs += pairs;
  p->copies += copies;
  p->pages += pages;
  p->references += references;
  return true;
}

// Compare explicit fields, not struct padding or only aggregate match counts.
static inline void access_directed_certificate_fields(const AJKResult *r,
                                                       uint32_t *fields) {
  size_t n = 0;
#define ACCESS_DIRECTED_FIELD(field) fields[n++] = (uint32_t)r->field
  ACCESS_DIRECTED_FIELD(state);
  ACCESS_DIRECTED_FIELD(unknown_reasons);
  ACCESS_DIRECTED_FIELD(references);
  ACCESS_DIRECTED_FIELD(matches);
  ACCESS_DIRECTED_FIELD(conflicts);
  ACCESS_DIRECTED_FIELD(unknowns);
  ACCESS_DIRECTED_FIELD(unvisited_references);
  ACCESS_DIRECTED_FIELD(complete_indexes);
  ACCESS_DIRECTED_FIELD(conflicting_indexes);
  ACCESS_DIRECTED_FIELD(unknown_indexes);
  ACCESS_DIRECTED_FIELD(free_pages_skipped);
  ACCESS_DIRECTED_FIELD(free_leaf_skips);
  ACCESS_DIRECTED_FIELD(free_owner_skips);
  ACCESS_DIRECTED_FIELD(free_target_skips);
  ACCESS_DIRECTED_FIELD(old_to_new.matches);
  ACCESS_DIRECTED_FIELD(old_to_new.conflicts);
  ACCESS_DIRECTED_FIELD(old_to_new.unknowns);
  ACCESS_DIRECTED_FIELD(new_to_old.matches);
  ACCESS_DIRECTED_FIELD(new_to_old.conflicts);
  ACCESS_DIRECTED_FIELD(new_to_old.unknowns);
  ACCESS_DIRECTED_FIELD(old_internal.matches);
  ACCESS_DIRECTED_FIELD(old_internal.conflicts);
  ACCESS_DIRECTED_FIELD(old_internal.unknowns);
  ACCESS_DIRECTED_FIELD(new_internal.matches);
  ACCESS_DIRECTED_FIELD(new_internal.conflicts);
  ACCESS_DIRECTED_FIELD(new_internal.unknowns);
  ACCESS_DIRECTED_FIELD(required_known_pages);
#undef ACCESS_DIRECTED_FIELD
}

static inline void access_directed_observe_certificate(uint32_t leaf,
    const AJKResult *r, void *context) {
  AccessDirectedCertificates *c = (AccessDirectedCertificates *)context;
  if (r->state != AJK_COMPLETE_SUPPORTED
      || (!r->old_to_new.matches && !r->new_to_old.matches)) {
    return;
  }
  if (!c->comparing) {
    if (c->count >= AJK_MAX_PAGES) {
      c->compatible = false;
      return;
    }
    AccessDirectedCertificate *saved = &c->records[c->count++];
    saved->leaf = leaf;
    access_directed_certificate_fields(r, saved->fields);
  }
  else {
    uint32_t fields[ACCESS_DIRECTED_CERTIFICATE_FIELDS];
    access_directed_certificate_fields(r, fields);
    if (c->compared >= c->count || c->records[c->compared].leaf != leaf
        || memcmp(c->records[c->compared].fields, fields, sizeof(fields)) != 0) {
      c->compatible = false;
    }
    c->compared++;
  }
}

static inline void access_directed_observe_extent(uint32_t leaf,
    const AJKResult *r, void *context) {
  AccessDirectedDiscovery *d = (AccessDirectedDiscovery *)context;
  if (!r->pending_extent) {
    return;
  }
  if (leaf >= d->draft->prefix_blocks
      || r->state != AJK_UNKNOWN || r->unknown_reasons != AJK_U_DESTINATION
      || r->conflicts || r->unvisited_references || r->pending_capped
      || r->pending_extent <= d->draft->prefix_blocks
      || r->pending_extent > d->draft->total_blocks
      || !access_directed_set_run(d->draft,
          r->pending_extent - d->draft->prefix_blocks)) {
    d->valid = false;
  }
}

static inline AJKResult access_directed_keys(const uint8_t *data,
    uint64_t known, uint64_t prefix, const AccessLayout *layout,
    AccessPendingProgress *lifetime, bool discovery,
    AJKObserver observer, void *context) {
  const uint64_t references_left = ACCESS_PENDING_REFERENCE_LIMIT - lifetime->references;
  const uint32_t pages = access_pending_allowance(ACCESS_PENDING_PAGE_LIMIT,
      lifetime->pages, AJK_MAX_PAGE_TESTS);
  const uint64_t key_references = discovery ? references_left / 2 : references_left;
  const uint32_t references = key_references < AJK_MAX_REFERENCE_TESTS
      ? (uint32_t)key_references : AJK_MAX_REFERENCE_TESTS;
  if (pages == 0 || references == 0) {
    const AJKResult capped = {.unknown_reasons = AJK_U_BUDGET};
    return capped;
  }
  uint32_t checks_left = discovery ? references : 0;
  AJKBudget budget = {pages, references};
  const AJKView view = {
    .data = data, .known_bytes = (size_t)known * AJK_PAGE_SIZE,
    .current_prefix_pages = (size_t)prefix,
    .page_size = layout->page_size, .version = layout->version,
    .encoding_key = layout->encoding_key, .ace = layout->ace,
    .encoded = layout->encoded, .unsupported_encoding = layout->unsupported_encoding,
    .allocated_pages = layout->used_pages,
    .allocation_pages = layout->available_pages,
    .allocation_capacity = layout->available_pages, .allocation_complete = true,
    .pending_checks_left = discovery ? &checks_left : NULL
  };
  AJKResult result = access_jet4_key_scan(&view, &budget, observer, context);
  const uint64_t checked = discovery ? references - checks_left : 0;
  if (!access_directed_charge(lifetime, 0, 0, pages - budget.page_tests_left,
                              references - budget.reference_tests_left + checked)) {
    result.unknown_reasons |= AJK_U_BUDGET;
    result.required_known_pages = 0;
  }
  return result;
}

// Match the full-known local/structural/numeric ordering. An unknown
// suffix is not a contradiction; unsupported/capped scans cannot support MATCH.
static inline bool access_directed_evaluate(const uint8_t *data,
    uint64_t known, uint64_t prefix, const AccessLayout *layout,
    AccessPendingProgress *lifetime, AccessDirectedCertificates *certificates,
    uint64_t *required, bool *capped) {
  *required = 0;
  for (uint64_t page = 1; page < known; page++) {
    if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
      *capped = true;
      return false;
    }
    if (layout->used_pages[page]
        && !access_page_valid(data + (size_t)page * AJK_PAGE_SIZE, layout)) {
      return false;
    }
  }
  const uint64_t pages_left = (ACCESS_PENDING_PAGE_LIMIT - lifetime->pages) / 2;
  const uint32_t pages = pages_left < ACCESS_MODERN_PENDING_MAX_PAGE_VISITS
      ? (uint32_t)pages_left : ACCESS_MODERN_PENDING_MAX_PAGE_VISITS;
  const uint32_t references = access_pending_allowance(ACCESS_PENDING_REFERENCE_LIMIT,
      lifetime->references, ACCESS_MODERN_PENDING_MAX_REFERENCE_VISITS);
  AccessModernPendingStructureBudget budget = {pages, references};
  const AccessModernPendingStructureView view = {
    .data = data, .known_bytes = known * AJK_PAGE_SIZE,
    .prefix_bytes = prefix * AJK_PAGE_SIZE, .layout = layout,
    .map_capacity = layout->available_pages, .map_complete = true
  };
  const AccessModernPendingStructureResult structure =
      access_modern_pending_structure_inspect(&view, &budget);
  if (!access_directed_charge(lifetime, 0, 0,
          (uint64_t)structure.page_visits + structure.page_copies,
          structure.reference_visits)
      || (structure.reasons & (ACCESS_MODERN_PENDING_PAGE_CAP
                               | ACCESS_MODERN_PENDING_REFERENCE_CAP))) {
    *capped = true;
    return false;
  }
  if (!structure.complete_known_scan
      || structure.state == ACCESS_MODERN_PENDING_CONFLICTING
      || structure.bad_references
      || (structure.reasons & ~ACCESS_MODERN_PENDING_UNKNOWN_BYTES)) {
    return false;
  }
  const AJKResult keys = access_directed_keys(data, known, prefix, layout,
      lifetime, false, access_directed_observe_certificate, certificates);
  if ((keys.unknown_reasons & (AJK_U_BUDGET | AJK_U_ENTRY_CAP))
      || keys.unvisited_references) {
    *capped = true;
    return false;
  }
  if (keys.conflicts || !certificates->compatible || certificates->count == 0
      || keys.required_known_pages <= prefix || keys.required_known_pages > known) {
    return false;
  }
  *required = keys.required_known_pages;
  return true;
}

// Copy real bytes only, including a fresh prefix for each full or clipped view.
static inline bool access_directed_copy(const CarveInfo *candidate,
    uint8_t *trial, uint64_t blocks, uint64_t source, uint64_t run) {
  if (!access_directed_source_available(candidate, source, run)) {
    return false;
  }
  memcpy(trial, blockvector_get_data_pointer(candidate->b), (size_t)blocks * AJK_PAGE_SIZE);
  for (uint64_t offset = 0; offset < run; offset++) {
    const int64_t actual = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                        (int64_t)(source + offset));
    uint64_t available = 0;
    const void *data = filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                                           actual, &available);
    if (!data || available < AJK_PAGE_SIZE) {
      return false;
    }
    memcpy(trial + (size_t)(blocks + offset) * AJK_PAGE_SIZE, data, AJK_PAGE_SIZE);
  }
  return true;
}

// Necessary only: reserve one pair per entered source, not two per candidate.
// Only positive full trials request a second pair for their fresh clipped view.
static inline bool access_directed_pairs_fit(const AccessDirectedProgress *p,
                                             const AccessPendingProgress *lifetime) {
  uint64_t left = ACCESS_PENDING_PAIR_LIMIT - lifetime->pairs;
  const uint64_t remaining = p->total_blocks - p->prefix_blocks;
  for (uint64_t run = p->next_run; run <= remaining; run++) {
    if (!access_directed_has_run(p, run)) {
      continue;
    }
    const uint64_t first = run == p->next_run ? p->next_source : 0;
    const uint64_t count = p->image_blocks - run + 1 - first;
    if (count > left) {
      return false;
    }
    left -= count;
  }
  return true;
}

static inline AccessRecoveryResult access_directed_select(CarveInfo *candidate,
    AccessCarveState *state, uint64_t *source, uint64_t *run) {
  AccessDirectedProgress *p = &state->directed;
  if (!access_directed_state_valid(p, &state->pending, scalpel_state.blocksize)
      || !XXH128_isEqual(p->view, validator_search_view(candidate))) {
    access_directed_reset(p);
    access_lookahead_reset(&state->lookahead);
    access_reverse_reset(&state->reverse);
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if ((p->flags & (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_FINISHED
                   | ACCESS_DIRECTED_BEST | ACCESS_DIRECTED_CAPPED
                   | ACCESS_DIRECTED_AMBIGUOUS | ACCESS_DIRECTED_INELIGIBLE))
          != (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_FINISHED | ACCESS_DIRECTED_BEST)
      || !access_directed_source_available(candidate, p->best_source, p->best_trial_run)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  *source = p->best_source;
  *run = p->best_run;
  return ACCESS_RECOVERY_MATCH;
}

static inline AccessRecoveryResult access_directed_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, uint64_t *selected_source, uint64_t *selected_run) {
  if (!work || !candidate || !*candidate || !(*candidate)->b || !state
      || !iterations || !selected_source || !selected_run
      || scalpel_state.blocksize != AJK_PAGE_SIZE || blocks < 2
      || total <= blocks || total > ACCESS_DIRECTED_MAX_PAGES
      || target > SIZE_MAX || target > ACCESS_MAXIMUM_DATABASE_SIZE
      || target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || target / AJK_PAGE_SIZE != total || target % AJK_PAGE_SIZE != 0
      || !access_pending_state_valid(&state->pending, scalpel_state.blocksize)
      || state->pending.flags != 0) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t image = filemirror_apparent_blocks(scalpel_state.filemirror);
  if (image > INT64_MAX || total > image
      || !access_directed_prefix_available(*candidate, blocks)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint8_t *prefix_data = (const uint8_t *)blockvector_get_data_pointer((*candidate)->b);
  AccessLayout header = {0};
  if (!access_header_parse(prefix_data, blocks * AJK_PAGE_SIZE, &header)
      || header.page_size != AJK_PAGE_SIZE || header.encoded
      || header.encoding_key || header.unsupported_encoding) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  AccessDirectedProgress *p = &state->directed;
  AccessPendingProgress *lifetime = &state->pending;
  const XXH128_hash_t view = validator_search_view(*candidate);
  if ((p->flags & ACCESS_DIRECTED_STARTED)
      && (p->image_blocks != image || p->prefix_blocks != blocks
          || p->total_blocks != total || p->target_length != target
          || !XXH128_isEqual(p->view, view))) {
    access_directed_reset(p);
    access_lookahead_reset(&state->lookahead);
    access_reverse_reset(&state->reverse);
  }
  if (!access_directed_state_valid(p, lifetime, scalpel_state.blocksize)) {
    access_directed_reset(p);
    access_lookahead_reset(&state->lookahead);
    access_reverse_reset(&state->reverse);
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (p->flags & (ACCESS_DIRECTED_CAPPED | ACCESS_DIRECTED_INELIGIBLE)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (p->flags & ACCESS_DIRECTED_FINISHED) {
    return access_directed_select(*candidate, state, selected_source, selected_run);
  }
  const bool starting = (p->flags & ACCESS_DIRECTED_STARTED) == 0;
  AccessDirectedProgress draft = {0};
  if (starting) {
    draft.image_blocks = image;
    draft.prefix_blocks = blocks;
    draft.total_blocks = total;
    draft.target_length = target;
    draft.view = view;
    draft.flags = ACCESS_DIRECTED_STARTED;
    if (!access_directed_charge(lifetime, 0, 2 * blocks, 3 * blocks, 0)) {
      draft.flags |= ACCESS_DIRECTED_CAPPED;
      *p = draft;
      return ACCESS_RECOVERY_NO_MATCH;
    }
  }
  // Setup is billed once per scope. Restores reconstruct only this inexpensive
  // inline map/prefix scratch, never rediscover the eligible set or redo trials.
  uint8_t *trial = (uint8_t *)malloc((size_t)target);
  AccessDirectedCertificate *records = (AccessDirectedCertificate *)malloc(
      AJK_MAX_PAGES * sizeof(*records));
  check_memory_allocation(trial, __LINE__, __FILE__, "Access directed trial");
  check_memory_allocation(records, __LINE__, __FILE__, "Access directed certificates");
  memcpy(trial, prefix_data, (size_t)blocks * AJK_PAGE_SIZE);
  AccessLayout layout = {0};
  if (!access_modern_pending_usage(trial, blocks * AJK_PAGE_SIZE, target, &layout)) {
    if (starting) {
      draft.flags |= ACCESS_DIRECTED_INELIGIBLE;
      *p = draft;
    }
    else {
      access_directed_reset(p);
      access_lookahead_reset(&state->lookahead);
      access_reverse_reset(&state->reverse);
    }
    access_layout_clear(&layout);
    free(records);
    free(trial);
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (starting) {
    AccessDirectedDiscovery discovery = {&draft, true};
    const AJKResult eligibility = access_directed_keys(trial, blocks, blocks,
        &layout, lifetime, true, access_directed_observe_extent, &discovery);
    if ((eligibility.unknown_reasons & (AJK_U_BUDGET | AJK_U_ENTRY_CAP))
        || eligibility.unvisited_references || eligibility.pending_capped) {
      memset(draft.eligible, 0, sizeof(draft.eligible));
      draft.flags |= ACCESS_DIRECTED_CAPPED;
    }
    else if (eligibility.conflicts || !discovery.valid
             || access_directed_next_run(&draft, 0) > total - blocks) {
      memset(draft.eligible, 0, sizeof(draft.eligible));
      draft.flags |= ACCESS_DIRECTED_INELIGIBLE;
    }
    else {
      draft.next_run = access_directed_next_run(&draft, 0);
    }
    // No poll or live state publication occurs with a partial discovery list.
    *p = draft;
  }
  if (!access_directed_state_valid(p, lifetime, scalpel_state.blocksize)) {
    access_directed_reset(p);
    access_lookahead_reset(&state->lookahead);
    access_reverse_reset(&state->reverse);
  }
  if ((p->flags & (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_FINISHED
                   | ACCESS_DIRECTED_CAPPED | ACCESS_DIRECTED_INELIGIBLE))
          == ACCESS_DIRECTED_STARTED
      && !access_directed_pairs_fit(p, lifetime)) {
    p->flags |= ACCESS_DIRECTED_CAPPED;
  }
  while ((p->flags & ACCESS_DIRECTED_STARTED)
      && !(p->flags & (ACCESS_DIRECTED_FINISHED | ACCESS_DIRECTED_CAPPED
                       | ACCESS_DIRECTED_INELIGIBLE))) {
    const uint64_t source = p->next_source;
    const uint64_t run = p->next_run;
    const uint64_t known = blocks + run;
    if (!access_directed_charge(lifetime, 1, known, known, 0)) {
      p->flags |= ACCESS_DIRECTED_CAPPED;
      break;
    }
    bool capped = false;
    bool positive = false;
    uint64_t required = 0;
    AccessDirectedCertificates certificates = {records, 0, 0, false, true};
    const bool available = access_directed_source_available(*candidate, source, run);
    const bool copied = available
        && access_directed_copy(*candidate, trial, blocks, source, run);
    if (available && !copied) {
      capped = true;
    }
    if (copied && access_directed_evaluate(trial, known, blocks, &layout, lifetime,
                                          &certificates, &required, &capped)) {
      // Only a positive full trial spends another pair. If a fresh clip cannot
      // finish, even a previously supported BEST is not eligible for selection.
      if (!access_directed_charge(lifetime, 1, required, required, 0)) {
        capped = true;
      }
      else {
        uint64_t clipped_required = 0;
        certificates.comparing = true;
        const bool clipped_copy = access_directed_copy(
            *candidate, trial, blocks, source, required - blocks);
        if (!clipped_copy) {
          capped = true;
        }
        if (clipped_copy && access_directed_evaluate(trial, required, blocks, &layout, lifetime,
                &certificates, &clipped_required, &capped)
            && clipped_required == required && certificates.compatible
            && certificates.compared == certificates.count) {
          positive = true;
        }
      }
    }
    if (capped) {
      p->flags |= ACCESS_DIRECTED_CAPPED;
    }
    if (positive) {
      if (!(p->flags & ACCESS_DIRECTED_BEST)) {
        p->flags |= ACCESS_DIRECTED_BEST;
        p->best_source = source;
        p->best_trial_run = run;
        p->best_run = required - blocks;
      }
      else if (p->best_source != source) {
        p->flags |= ACCESS_DIRECTED_AMBIGUOUS;
      }
      else if (required - blocks > p->best_run) {
        p->best_trial_run = run;
        p->best_run = required - blocks;
      }
    }
    // Commit the entire full/clip transaction, including rejection and cap,
    // before the existing poll can serialize or destroy the live candidate.
    p->scope_trials++;
    if (source == image - run) {
      p->next_source = 0;
      p->next_run = access_directed_next_run(p, run);
      if (p->next_run > total - blocks && !(p->flags & ACCESS_DIRECTED_CAPPED)) {
        p->flags |= ACCESS_DIRECTED_FINISHED;
      }
    }
    else {
      p->next_source++;
    }
    if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)
        || !*candidate) {
      access_layout_clear(&layout);
      free(records);
      free(trial);
      return ACCESS_RECOVERY_INTERRUPTED;
    }
  }
  access_layout_clear(&layout);
  free(records);
  free(trial);
  return access_directed_select(*candidate, state, selected_source, selected_run);
}

// One provisional seam, derived from a failed contiguous extent. Neither span
// becomes candidate content until the combined original-prefix proof closes.
typedef struct {
  uint64_t source;
  uint64_t split;
  uint64_t second;
  uint64_t run;
} AccessLookaheadChoice;

typedef struct {
  uint64_t prefix;
  uint64_t extent;
  bool supported;
} AccessLookaheadSeed;

static inline void access_lookahead_observe_seed(uint32_t leaf,
    const AJKResult *r, void *context);
static inline uint64_t access_lookahead_boundary(const uint8_t *data,
    uint64_t known, const AccessLayout *layout,
    AccessPendingProgress *lifetime, bool *capped);
static inline bool access_lookahead_seed(const uint8_t *data,
    uint64_t known, uint64_t prefix, uint64_t extent, const AccessLayout *layout,
    AccessPendingProgress *lifetime, bool *capped);
static inline bool access_lookahead_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice);
static inline bool access_lookahead_copy(const CarveInfo *candidate,
    uint8_t *trial, uint64_t blocks, const AccessLookaheadChoice *choice);
static inline uint64_t access_lookahead_slot(const AccessLookaheadChoice *choice,
    uint64_t offset);
static inline bool access_lookahead_agrees(const AccessLookaheadChoice *left,
    const AccessLookaheadChoice *right);
static inline AccessRecoveryResult access_lookahead_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t *iterations, AccessLookaheadChoice *choice);
static inline bool access_modern_choice_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice);
static inline AccessRecoveryResult access_optional_modern_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice);

static inline void access_lookahead_observe_seed(uint32_t leaf,
    const AJKResult *r, void *context) {
  AccessLookaheadSeed *seed = (AccessLookaheadSeed *)context;
  if (leaf < seed->prefix && r->state == AJK_UNKNOWN
      && r->unknown_reasons == AJK_U_DESTINATION
      && r->pending_extent == seed->extent && r->old_to_new.matches
      && !r->conflicts && !r->unvisited_references && !r->pending_capped) {
    seed->supported = true;
  }
}

static inline uint64_t access_lookahead_boundary(const uint8_t *data,
    uint64_t known, const AccessLayout *layout,
    AccessPendingProgress *lifetime, bool *capped) {
  for (uint64_t page = 1; page < known; page++) {
    if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
      *capped = true;
      return 0;
    }
    if (layout->used_pages[page]
        && !access_page_valid(data + (size_t)page * AJK_PAGE_SIZE, layout)) {
      return page;
    }
  }
  return 0;
}

static inline bool access_lookahead_seed(const uint8_t *data,
    uint64_t known, uint64_t prefix, uint64_t extent, const AccessLayout *layout,
    AccessPendingProgress *lifetime, bool *capped) {
  if (access_lookahead_boundary(data, known, layout, lifetime, capped) || *capped) {
    return false;
  }
  const uint64_t pages_left = (ACCESS_PENDING_PAGE_LIMIT - lifetime->pages) / 2;
  const uint32_t pages = pages_left < ACCESS_MODERN_PENDING_MAX_PAGE_VISITS
      ? (uint32_t)pages_left : ACCESS_MODERN_PENDING_MAX_PAGE_VISITS;
  const uint32_t references = access_pending_allowance(ACCESS_PENDING_REFERENCE_LIMIT,
      lifetime->references, ACCESS_MODERN_PENDING_MAX_REFERENCE_VISITS);
  AccessModernPendingStructureBudget budget = {pages, references};
  const AccessModernPendingStructureView view = {
    .data = data, .known_bytes = known * AJK_PAGE_SIZE,
    .prefix_bytes = prefix * AJK_PAGE_SIZE, .layout = layout,
    .map_capacity = layout->available_pages, .map_complete = true
  };
  const AccessModernPendingStructureResult structure =
      access_modern_pending_structure_inspect(&view, &budget);
  if (!access_directed_charge(lifetime, 0, 0,
          (uint64_t)structure.page_visits + structure.page_copies,
          structure.reference_visits)
      || (structure.reasons & (ACCESS_MODERN_PENDING_PAGE_CAP
                               | ACCESS_MODERN_PENDING_REFERENCE_CAP))) {
    *capped = true;
    return false;
  }
  if (!structure.complete_known_scan
      || structure.state == ACCESS_MODERN_PENDING_CONFLICTING
      || structure.bad_references
      || (structure.reasons & ~ACCESS_MODERN_PENDING_UNKNOWN_BYTES)) {
    return false;
  }
  AccessLookaheadSeed seed = {prefix, extent, false};
  const AJKResult keys = access_directed_keys(data, known, prefix, layout,
      lifetime, true, access_lookahead_observe_seed, &seed);
  if ((keys.unknown_reasons & (AJK_U_BUDGET | AJK_U_ENTRY_CAP))
      || keys.unvisited_references || keys.pending_capped) {
    *capped = true;
    return false;
  }
  return !keys.conflicts && seed.supported;
}

static inline bool access_lookahead_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice) {
  if (choice->split == 0 || choice->split >= choice->run
      || !access_directed_source_available(candidate, choice->source, choice->split)
      || !access_directed_source_available(candidate, choice->second,
                                           choice->run - choice->split)) {
    return false;
  }
  const int64_t first = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                      (int64_t)choice->source);
  const int64_t second = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                       (int64_t)choice->second);
  return first + (int64_t)(choice->split - 1) < second
      || second + (int64_t)(choice->run - choice->split - 1) < first;
}

static inline bool access_lookahead_copy(const CarveInfo *candidate,
    uint8_t *trial, uint64_t blocks, const AccessLookaheadChoice *choice) {
  if (!access_lookahead_available(candidate, choice)
      || !access_directed_copy(candidate, trial, blocks, choice->source, choice->split)) {
    return false;
  }
  for (uint64_t offset = choice->split; offset < choice->run; offset++) {
    const int64_t actual = filemirror_actual_blocknumber(scalpel_state.filemirror,
        (int64_t)(choice->second + offset - choice->split));
    uint64_t available = 0;
    const void *data = filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                                           actual, &available);
    if (!data || available < AJK_PAGE_SIZE) {
      return false;
    }
    memcpy(trial + (size_t)(blocks + offset) * AJK_PAGE_SIZE, data, AJK_PAGE_SIZE);
  }
  return true;
}

static inline uint64_t access_lookahead_slot(const AccessLookaheadChoice *choice,
    uint64_t offset) {
  return offset < choice->split ? choice->source + offset
                               : choice->second + offset - choice->split;
}

// Only identical complete clipped maps collapse to one alternative.
static inline bool access_lookahead_agrees(const AccessLookaheadChoice *left,
    const AccessLookaheadChoice *right) {
  if (left->run != right->run) {
    return false;
  }
  for (uint64_t offset = 0; offset < left->run; offset++) {
    const int64_t a = filemirror_actual_blocknumber(scalpel_state.filemirror,
        (int64_t)access_lookahead_slot(left, offset));
    const int64_t b = filemirror_actual_blocknumber(scalpel_state.filemirror,
        (int64_t)access_lookahead_slot(right, offset));
    if (a < 0 || b < 0 || a != b) {
      return false;
    }
  }
  return true;
}

static inline AccessRecoveryResult access_lookahead_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t *iterations, AccessLookaheadChoice *choice) {
  if (!work || !candidate || !*candidate || !(*candidate)->b || !state
      || !iterations || !choice) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  AccessDirectedProgress *directed = &state->directed;
  AccessPendingProgress *lifetime = &state->pending;
  AccessLookaheadProgress *p = &state->lookahead;
  if (!access_directed_state_valid(directed, lifetime, scalpel_state.blocksize)
      || directed->flags != (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_FINISHED)
      || !XXH128_isEqual(directed->view, validator_search_view(*candidate))
      || !access_directed_prefix_available(*candidate, directed->prefix_blocks)
      || !access_lookahead_state_valid(p, directed, lifetime, scalpel_state.blocksize)) {
    access_lookahead_reset(p);
    access_reverse_reset(&state->reverse);
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t blocks = directed->prefix_blocks;
  const uint64_t total = directed->total_blocks;
  const uint64_t target = directed->target_length;
  const uint64_t image = directed->image_blocks;
  if (target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || image != filemirror_apparent_blocks(scalpel_state.filemirror)
      || target > SIZE_MAX) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (!p->flags) {
    p->flags = ACCESS_LOOKAHEAD_STARTED;
    p->next_run = access_directed_next_run(directed, 0);
    if (!access_directed_charge(lifetime, 0, 2 * blocks, 3 * blocks, 0)) {
      p->flags |= ACCESS_LOOKAHEAD_CAPPED;
    }
  }
  if (p->flags & ACCESS_LOOKAHEAD_CAPPED) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (!(p->flags & ACCESS_LOOKAHEAD_FINISHED)) {
    uint8_t *trial = (uint8_t *)malloc((size_t)target);
    AccessDirectedCertificate *records = (AccessDirectedCertificate *)malloc(
        AJK_MAX_PAGES * sizeof(*records));
    check_memory_allocation(trial, __LINE__, __FILE__, "Access lookahead trial");
    check_memory_allocation(records, __LINE__, __FILE__, "Access lookahead certificates");
    memcpy(trial, blockvector_get_data_pointer((*candidate)->b),
           (size_t)blocks * AJK_PAGE_SIZE);
    AccessLayout layout = {0};
    if (!access_modern_pending_usage(trial, blocks * AJK_PAGE_SIZE, target, &layout)) {
      p->flags |= ACCESS_LOOKAHEAD_CAPPED;
    }
    while ((p->flags & ACCESS_LOOKAHEAD_STARTED)
        && !(p->flags & (ACCESS_LOOKAHEAD_FINISHED | ACCESS_LOOKAHEAD_CAPPED))) {
      const uint64_t source = p->next_source;
      const uint64_t run = p->next_run;
      const uint64_t known = blocks + run;
      bool capped = false;
      if (!(p->flags & ACCESS_LOOKAHEAD_ACTIVE)) {
        if (!access_directed_charge(lifetime, 1, known, known, 0)) {
          p->flags |= ACCESS_LOOKAHEAD_CAPPED;
          break;
        }
        uint64_t boundary = 0;
        if (access_directed_source_available(*candidate, source, run)) {
          if (!access_directed_copy(*candidate, trial, blocks, source, run)) {
            capped = true;
          }
          else {
            boundary = access_lookahead_boundary(trial, known, &layout, lifetime, &capped);
          }
        }
        if (!capped && boundary > blocks && boundary < known) {
          if (!access_directed_charge(lifetime, 1, boundary, boundary, 0)
              || !access_directed_copy(*candidate, trial, blocks, source, boundary - blocks)) {
            capped = true;
          }
          else if (access_lookahead_seed(trial, boundary, blocks, known,
                                         &layout, lifetime, &capped)) {
            p->split_run = boundary - blocks;
            p->second_source = 0;
            p->flags |= ACCESS_LOOKAHEAD_ACTIVE;
          }
        }
        p->scope_trials++;
      }
      else {
        const AccessLookaheadChoice full = {source, p->split_run, p->second_source, run};
        bool positive = false;
        uint64_t required = 0;
        AccessDirectedCertificates certificates = {records, 0, 0, false, true};
        if (!access_directed_charge(lifetime, 1, known, known, 0)) {
          p->flags |= ACCESS_LOOKAHEAD_CAPPED;
          break;
        }
        if (access_lookahead_available(*candidate, &full)) {
          if (!access_lookahead_copy(*candidate, trial, blocks, &full)) {
            capped = true;
          }
          else if (access_directed_evaluate(trial, known, blocks, &layout, lifetime,
                    &certificates, &required, &capped) && required > blocks + p->split_run) {
            const AccessLookaheadChoice clipped = {source, p->split_run,
                                                   p->second_source, required - blocks};
            if (!access_directed_charge(lifetime, 1, required, required, 0)
                || !access_lookahead_copy(*candidate, trial, blocks, &clipped)) {
              capped = true;
            }
            else {
              uint64_t clipped_required = 0;
              certificates.comparing = true;
              positive = access_directed_evaluate(trial, required, blocks, &layout, lifetime,
                  &certificates, &clipped_required, &capped)
                  && clipped_required == required && certificates.compatible
                  && certificates.compared == certificates.count;
            }
          }
        }
        if (positive) {
          const AccessLookaheadChoice best = {p->best_source, p->best_split_run,
                                              p->best_second_source, p->best_run};
          const AccessLookaheadChoice found = {source, p->split_run,
                                               p->second_source, required - blocks};
          if ((p->flags & ACCESS_LOOKAHEAD_BEST) && !access_lookahead_agrees(&best, &found)) {
            p->flags |= ACCESS_LOOKAHEAD_AMBIGUOUS;
          }
          if (!(p->flags & ACCESS_LOOKAHEAD_BEST) || found.run > best.run) {
            p->flags |= ACCESS_LOOKAHEAD_BEST;
            p->best_source = found.source;
            p->best_split_run = found.split;
            p->best_second_source = found.second;
            p->best_run = found.run;
            p->best_trial_run = run;
          }
        }
        p->scope_trials++;
        if (p->second_source == image - (run - p->split_run)) {
          p->flags &= ~ACCESS_LOOKAHEAD_ACTIVE;
          p->second_source = 0;
          p->split_run = 0;
        }
        else {
          p->second_source++;
        }
      }
      if (capped) {
        p->flags |= ACCESS_LOOKAHEAD_CAPPED;
      }
      if (!(p->flags & ACCESS_LOOKAHEAD_ACTIVE)) {
        if (source == image - run) {
          p->next_source = 0;
          p->next_run = access_directed_next_run(directed, run);
          if (p->next_run > total - blocks && !capped) {
            p->flags |= ACCESS_LOOKAHEAD_FINISHED;
          }
        }
        else {
          p->next_source++;
        }
      }
      // Saved cursors describe completed transactions; a restore never repeats
      // a first-span proof or a completed child/full-clip evaluation.
      if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)
          || !*candidate) {
        access_layout_clear(&layout);
        free(records);
        free(trial);
        return ACCESS_RECOVERY_INTERRUPTED;
      }
    }
    access_layout_clear(&layout);
    free(records);
    free(trial);
  }
  if (p->flags != (ACCESS_LOOKAHEAD_STARTED | ACCESS_LOOKAHEAD_FINISHED | ACCESS_LOOKAHEAD_BEST)
      || !access_lookahead_state_valid(p, directed, lifetime, scalpel_state.blocksize)
      || !XXH128_isEqual(directed->view, validator_search_view(*candidate))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const AccessLookaheadChoice result = {p->best_source, p->best_split_run,
                                       p->best_second_source, p->best_run};
  AccessLookaheadChoice full = result;
  full.run = p->best_trial_run;
  if (!access_lookahead_available(*candidate, &full)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  *choice = result;
  return ACCESS_RECOVERY_MATCH;
}

// Reverse-anchor fallback. Only complete two-span original-prefix proofs can
// become choices; endpoint support never makes intervening bytes known.
typedef struct {
  uint32_t target;
  uint16_t start;
  uint16_t length;
  uint8_t row;
} AccessReverseEntry;

typedef struct {
  AJKSchema schema;
  const uint8_t *leaf;
  uint32_t owner;
  uint32_t count;
  uint32_t anchor;
  uint32_t extent;
  AccessReverseEntry entries[AJK_MAX_ENTRIES];
} AccessReverseLeaf;

typedef enum {
  ACCESS_REVERSE_UNSUPPORTED = 0,
  ACCESS_REVERSE_SUPPORTED,
  ACCESS_REVERSE_CONFLICT
} AccessReverseEvidence;

static inline bool access_reverse_actual(const CarveInfo *candidate,
    int64_t actual, uint64_t *apparent, const uint8_t **data);
static inline bool access_reverse_project(int64_t anchor, uint64_t target,
    uint64_t logical, int64_t *actual);
static inline bool access_reverse_roster(const uint8_t *data, uint64_t blocks,
    const AccessLayout *layout, uint64_t leaf, AccessReverseLeaf *roster);
static inline bool access_reverse_prepare(const uint8_t *data, uint64_t blocks,
    const AccessLayout *layout, uint64_t leaf, AccessPendingProgress *lifetime,
    AccessReverseLeaf *roster, bool *capped);
static inline AccessReverseEvidence access_reverse_endpoints(
    const CarveInfo *candidate, const AccessReverseLeaf *roster,
    const AccessLayout *layout, uint64_t anchor_source,
    AccessPendingProgress *lifetime, uint64_t *minimum_cut, bool *capped);
static inline void access_reverse_next_leaf(AccessReverseProgress *p,
    uint64_t blocks);
static inline void access_reverse_next_anchor(AccessReverseProgress *p,
    uint64_t image, uint64_t blocks);
static inline bool access_reverse_local_trial(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice, uint64_t blocks,
    const AccessLayout *layout, AccessPendingProgress *lifetime, bool *capped);
static inline AccessRecoveryResult access_reverse_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t *iterations, AccessLookaheadChoice *choice);

// The reverse-map accessor is unchecked. Establish actual full-page bounds
// before using it, then require the apparent/actual round trip and real bytes.
static inline bool access_reverse_actual(const CarveInfo *candidate,
    int64_t actual, uint64_t *apparent, const uint8_t **data) {
  const uint64_t physical = filemirror_filesize(scalpel_state.filemirror) / AJK_PAGE_SIZE;
  if (actual < 0 || (uint64_t)actual >= physical
      || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
    return false;
  }
  const int64_t mapped = filemirror_apparent_blocknumber(scalpel_state.filemirror, actual);
  const uint64_t image = filemirror_apparent_blocks(scalpel_state.filemirror);
  if (mapped < 0 || (uint64_t)mapped >= image
      || filemirror_actual_blocknumber(scalpel_state.filemirror, mapped) != actual) {
    return false;
  }
  const uint64_t blocks = blockvector_get_num_blocks(candidate->b);
  for (uint64_t slot = 0; slot < blocks; slot++) {
    if (blockvector_get_actual_blocknumber(candidate->b, slot) == actual) {
      return false;
    }
  }
  uint64_t available = 0;
  const uint8_t *bytes = (const uint8_t *)filemirror_actual_block_data_pointer(
      scalpel_state.filemirror, actual, &available);
  if (!bytes || available < AJK_PAGE_SIZE) {
    return false;
  }
  *apparent = (uint64_t)mapped;
  *data = bytes;
  return true;
}

static inline bool access_reverse_project(int64_t anchor, uint64_t target,
    uint64_t logical, int64_t *actual) {
  if (anchor < 0 || target >= AJK_MAX_PAGES || logical >= AJK_MAX_PAGES) {
    return false;
  }
  if (logical < target) {
    const uint64_t distance = target - logical;
    if ((uint64_t)anchor < distance) {
      return false;
    }
    *actual = anchor - (int64_t)distance;
  }
  else {
    const uint64_t distance = logical - target;
    if (distance > (uint64_t)(INT64_MAX - anchor)) {
      return false;
    }
    *actual = anchor + (int64_t)distance;
  }
  return true;
}

// This is immutable roster extraction, not a new key decoder. The schema and
// row encoding remain the existing ajk_schema/ajk_row_key bodies.
static inline bool access_reverse_roster(const uint8_t *data, uint64_t blocks,
    const AccessLayout *layout, uint64_t leaf, AccessReverseLeaf *roster) {
  memset(roster, 0, sizeof(*roster));
  if (leaf < 2 || leaf >= blocks || !layout->used_pages[leaf]) {
    return false;
  }
  const uint8_t *index = data + (size_t)leaf * AJK_PAGE_SIZE;
  if (index[0] != 4 || index[1] != 1 || ajk_le16(index + 2) > AJK_PAGE_SIZE
      || ajk_le32(index + 12) || ajk_le32(index + 16) || ajk_le32(index + 20)
      || ajk_le16(index + 24)) {
    return false;
  }
  const uint32_t owner = ajk_le32(index + 4);
  if (owner < 2 || owner >= blocks || !layout->used_pages[owner]
      || !ajk_schema(data + (size_t)owner * AJK_PAGE_SIZE,
                     (uint32_t)leaf, &roster->schema)) {
    return false;
  }
  roster->leaf = index;
  roster->owner = owner;
  roster->anchor = layout->available_pages;
  roster->extent = (uint32_t)(leaf > owner ? leaf : owner) + 1;
  uint32_t previous = 0;
  for (uint32_t end = 0; end < 453u * 8u; end++) {
    if (!(index[27 + end / 8] & (1u << (end % 8)))) {
      continue;
    }
    if (roster->count == AJK_MAX_ENTRIES || end > AJK_PAGE_SIZE - 480
        || end < previous + 5u || end - previous - 4u > AJK_MAX_KEY_BYTES) {
      return false;
    }
    const uint32_t absolute = 480 + end;
    const uint32_t target = ((uint32_t)index[absolute - 4] << 16)
        | ((uint32_t)index[absolute - 3] << 8) | index[absolute - 2];
    if (target < 2 || target >= layout->available_pages || !layout->used_pages[target]) {
      return false;
    }
    AccessReverseEntry *entry = &roster->entries[roster->count++];
    entry->target = target;
    entry->start = (uint16_t)(480 + previous);
    entry->length = (uint16_t)(end - previous - 4);
    entry->row = index[absolute - 1];
    if (target >= blocks && target < roster->anchor) {
      roster->anchor = target;
    }
    if (target + 1 > roster->extent) {
      roster->extent = target + 1;
    }
    previous = end;
  }
  return roster->count != 0 && roster->anchor < roster->extent
      && roster->anchor >= blocks;
}

static inline bool access_reverse_prepare(const uint8_t *data, uint64_t blocks,
    const AccessLayout *layout, uint64_t leaf, AccessPendingProgress *lifetime,
    AccessReverseLeaf *roster, bool *capped) {
  if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
    *capped = true;
    return false;
  }
  if (!layout->used_pages[leaf]
      || (data[(size_t)leaf * AJK_PAGE_SIZE] & 7u) != ACCESS_PAGE_INDEX_LEAF) {
    return false;
  }
  const uint32_t pages = access_pending_allowance(ACCESS_PENDING_PAGE_LIMIT,
      lifetime->pages, AJK_MAX_PAGE_TESTS);
  const uint64_t left = (ACCESS_PENDING_REFERENCE_LIMIT - lifetime->references) / 2;
  const uint32_t references = left < AJK_MAX_REFERENCE_TESTS
      ? (uint32_t)left : AJK_MAX_REFERENCE_TESTS;
  if (!pages || !references) {
    *capped = true;
    return false;
  }
  uint32_t checks = references;
  AJKBudget budget = {pages, references};
  const AJKView view = {
    .data = data, .known_bytes = (size_t)blocks * AJK_PAGE_SIZE,
    .current_prefix_pages = blocks, .page_size = layout->page_size,
    .version = layout->version, .encoding_key = layout->encoding_key,
    .ace = layout->ace, .encoded = layout->encoded,
    .unsupported_encoding = layout->unsupported_encoding,
    .allocated_pages = layout->used_pages,
    .allocation_pages = layout->available_pages,
    .allocation_capacity = layout->available_pages, .allocation_complete = true,
    .pending_checks_left = &checks
  };
  const AJKResult eligibility = access_jet4_key_leaf(&view, (uint32_t)leaf, &budget);
  if (!access_directed_charge(lifetime, 0, 0, pages - budget.page_tests_left,
          references - budget.reference_tests_left + references - checks)
      || (eligibility.unknown_reasons & (AJK_U_BUDGET | AJK_U_ENTRY_CAP))
      || eligibility.unvisited_references || eligibility.pending_capped) {
    *capped = true;
    return false;
  }
  if (eligibility.state != AJK_UNKNOWN
      || eligibility.unknown_reasons != AJK_U_DESTINATION
      || eligibility.conflicts || eligibility.pending_extent <= blocks) {
    return false;
  }
  const uint64_t cache = (sizeof(*roster) + AJK_PAGE_SIZE - 1) / AJK_PAGE_SIZE;
  if (!access_directed_charge(lifetime, 0, 2 * cache, 2, eligibility.references)) {
    *capped = true;
    return false;
  }
  return access_reverse_roster(data, blocks, layout, leaf, roster)
      && roster->extent == eligibility.pending_extent;
}

// Check every old-leaf reference at one physical displacement. UNKNOWN remains
// unadoptable, not a conflict. Context only restricts possible seam positions.
static inline AccessReverseEvidence access_reverse_endpoints(
    const CarveInfo *candidate, const AccessReverseLeaf *roster,
    const AccessLayout *layout, uint64_t anchor_source,
    AccessPendingProgress *lifetime, uint64_t *minimum_cut, bool *capped) {
  const uint64_t blocks = blockvector_get_num_blocks(candidate->b);
  const int64_t anchor = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                      (int64_t)anchor_source);
  const uint8_t *prefix = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  const uint8_t *page = NULL;
  uint64_t apparent = 0;
  if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
    *capped = true;
    return ACCESS_REVERSE_UNSUPPORTED;
  }
  if (!access_reverse_actual(candidate, anchor, &apparent, &page)
      || apparent != anchor_source) {
    return ACCESS_REVERSE_UNSUPPORTED;
  }
  if (!access_page_valid(page, layout) || (page[0] & 7u) != ACCESS_PAGE_DATA
      || ajk_le32(page + 4) != roster->owner) {
    return ACCESS_REVERSE_CONFLICT;
  }
  bool unknown = false;
  for (uint32_t n = 0; n < roster->count; n++) {
    const AccessReverseEntry *entry = &roster->entries[n];
    if (!access_directed_charge(lifetime, 0, 0, 1, 1)) {
      *capped = true;
      return ACCESS_REVERSE_UNSUPPORTED;
    }
    if (entry->target < blocks) {
      page = prefix + (size_t)entry->target * AJK_PAGE_SIZE;
    }
    else {
      int64_t actual = 0;
      if (!access_reverse_project(anchor, roster->anchor, entry->target, &actual)
          || !access_reverse_actual(candidate, actual, &apparent, &page)) {
        unknown = true;
        continue;
      }
    }
    if (!access_page_valid(page, layout) || (page[0] & 7u) != ACCESS_PAGE_DATA
        || ajk_le32(page + 4) != roster->owner
        || entry->row >= ajk_le16(page + 12)) {
      return ACCESS_REVERSE_CONFLICT;
    }
    uint8_t key[AJK_MAX_KEY_BYTES];
    size_t length = 0;
    if (!ajk_row_key(page, roster->owner, entry->row, &roster->schema, key, &length)) {
      unknown = true;
    }
    else if (length != entry->length || memcmp(key, roster->leaf + entry->start, length)) {
      return ACCESS_REVERSE_CONFLICT;
    }
  }
  if (unknown) {
    return ACCESS_REVERSE_UNSUPPORTED;
  }
  // The complete target hull must fit one real physical/apparent run. Extend
  // left only to the first local/availability boundary; enumerate every cut.
  int64_t first_actual = 0;
  uint64_t first_apparent = 0;
  for (uint64_t logical = roster->anchor; logical < roster->extent; logical++) {
    int64_t actual = 0;
    if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
      *capped = true;
      return ACCESS_REVERSE_UNSUPPORTED;
    }
    if (!access_reverse_project(anchor, roster->anchor, logical, &actual)
        || !access_reverse_actual(candidate, actual, &apparent, &page)
        || (layout->used_pages[logical] && !access_page_valid(page, layout))) {
      return ACCESS_REVERSE_UNSUPPORTED;
    }
    if (logical == roster->anchor) {
      first_actual = actual;
      first_apparent = apparent;
    }
    else if (apparent < first_apparent
        || apparent - first_apparent != (uint64_t)(actual - first_actual)) {
      return ACCESS_REVERSE_UNSUPPORTED;
    }
  }
  uint64_t left_cut = roster->anchor;
  while (left_cut > blocks + 1) {
    int64_t actual = 0;
    if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
      *capped = true;
      return ACCESS_REVERSE_UNSUPPORTED;
    }
    if (!access_reverse_project(anchor, roster->anchor, left_cut - 1, &actual)
        || !access_reverse_actual(candidate, actual, &apparent, &page)
        || (layout->used_pages[left_cut - 1] && !access_page_valid(page, layout))
        || apparent >= first_apparent
        || first_apparent - apparent != (uint64_t)(first_actual - actual)) {
      break;
    }
    left_cut--;
  }
  if (left_cut <= blocks) {
    return ACCESS_REVERSE_UNSUPPORTED;
  }
  *minimum_cut = left_cut;
  return ACCESS_REVERSE_SUPPORTED;
}

static inline void access_reverse_next_leaf(AccessReverseProgress *p,
    uint64_t blocks) {
  p->next_leaf++;
  p->anchor_source = 0;
  p->anchor_target = 0;
  p->extent = 0;
  p->minimum_cut = 0;
  p->next_cut = 0;
  p->bridge_source = 0;
  p->flags &= ~(ACCESS_REVERSE_LEAF_READY | ACCESS_REVERSE_ACTIVE);
  if (p->next_leaf == blocks) {
    p->flags |= ACCESS_REVERSE_FINISHED;
  }
}

static inline void access_reverse_next_anchor(AccessReverseProgress *p,
    uint64_t image, uint64_t blocks) {
  p->minimum_cut = 0;
  p->next_cut = 0;
  p->bridge_source = 0;
  p->flags &= ~ACCESS_REVERSE_ACTIVE;
  if (p->anchor_source == image - 1) {
    access_reverse_next_leaf(p, blocks);
  }
  else {
    p->anchor_source++;
  }
}

static inline bool access_reverse_local_trial(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice, uint64_t blocks,
    const AccessLayout *layout, AccessPendingProgress *lifetime, bool *capped) {
  if (!access_directed_charge(lifetime, 0, 0, choice->run, 0)) {
    *capped = true;
    return false;
  }
  if (!access_lookahead_available(candidate, choice)) {
    return false;
  }
  for (uint64_t offset = 0; offset < choice->run; offset++) {
    if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
      *capped = true;
      return false;
    }
    if (!layout->used_pages[blocks + offset]) {
      continue;
    }
    const int64_t actual = filemirror_actual_blocknumber(scalpel_state.filemirror,
        (int64_t)access_lookahead_slot(choice, offset));
    uint64_t available = 0;
    const uint8_t *page = (const uint8_t *)filemirror_actual_block_data_pointer(
        scalpel_state.filemirror, actual, &available);
    if (!page || available < AJK_PAGE_SIZE) {
      *capped = true;
      return false;
    }
    if (!access_page_valid(page, layout)) {
      return false;
    }
  }
  return true;
}

static inline AccessRecoveryResult access_reverse_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t *iterations, AccessLookaheadChoice *choice) {
  if (!work || !candidate || !*candidate || !(*candidate)->b || !state
      || !iterations || !choice || scalpel_state.blocksize != AJK_PAGE_SIZE) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  AccessDirectedProgress *directed = &state->directed;
  AccessLookaheadProgress *lookahead = &state->lookahead;
  AccessReverseProgress *p = &state->reverse;
  AccessPendingProgress *lifetime = &state->pending;
  if (!access_reverse_state_valid(p, directed, lookahead, lifetime, scalpel_state.blocksize)
      || directed->flags != (ACCESS_DIRECTED_STARTED | ACCESS_DIRECTED_FINISHED)
      || lookahead->flags != (ACCESS_LOOKAHEAD_STARTED | ACCESS_LOOKAHEAD_FINISHED)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t blocks = directed->prefix_blocks;
  const uint64_t total = directed->total_blocks;
  const uint64_t target = directed->target_length;
  const uint64_t image = directed->image_blocks;
  if (blocks < 2 || total <= blocks || total > AJK_MAX_PAGES
      || target != total * AJK_PAGE_SIZE || target > SIZE_MAX
      || target > ACCESS_MAXIMUM_DATABASE_SIZE
      || target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || image != filemirror_apparent_blocks(scalpel_state.filemirror)
      || image > INT64_MAX || !access_directed_prefix_available(*candidate, blocks)
      || !XXH128_isEqual(directed->view, validator_search_view(*candidate))) {
    access_reverse_reset(p);
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (p->flags & ACCESS_REVERSE_CAPPED) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (!(p->flags & ACCESS_REVERSE_STARTED)) {
    p->flags = ACCESS_REVERSE_STARTED;
    p->next_leaf = 2;
    if (blocks == 2) {
      p->flags |= ACCESS_REVERSE_FINISHED;
    }
    else if (!access_directed_charge(lifetime, 0, 2 * blocks, 3 * blocks, 0)) {
      p->flags |= ACCESS_REVERSE_CAPPED;
    }
  }
  if (!(p->flags & (ACCESS_REVERSE_FINISHED | ACCESS_REVERSE_CAPPED))) {
    const uint8_t *prefix = (const uint8_t *)blockvector_get_data_pointer((*candidate)->b);
    AccessLayout layout = {0};
    uint8_t *trial = malloc((size_t)target);
    AccessDirectedCertificate *records = malloc(AJK_MAX_PAGES * sizeof(*records));
    AccessReverseLeaf *roster = malloc(sizeof(*roster));
    check_memory_allocation(trial, __LINE__, __FILE__, "Access reverse trial");
    check_memory_allocation(records, __LINE__, __FILE__, "Access reverse certificates");
    check_memory_allocation(roster, __LINE__, __FILE__, "Access reverse leaf");
    uint64_t cached_leaf = 0;
    if (!access_modern_pending_usage(prefix, blocks * AJK_PAGE_SIZE, target, &layout)) {
      p->flags |= ACCESS_REVERSE_CAPPED;
    }
    while ((p->flags & ACCESS_REVERSE_STARTED)
        && !(p->flags & (ACCESS_REVERSE_FINISHED | ACCESS_REVERSE_CAPPED))) {
      bool capped = false;
      if (!(p->flags & ACCESS_REVERSE_LEAF_READY)) {
        const bool ready = access_reverse_prepare(prefix, blocks, &layout,
            p->next_leaf, lifetime, roster, &capped);
        if (capped) {
          p->flags |= ACCESS_REVERSE_CAPPED;
        }
        else if (ready && access_directed_has_run(directed, roster->extent - blocks)) {
          p->anchor_target = roster->anchor;
          p->extent = roster->extent;
          p->flags |= ACCESS_REVERSE_LEAF_READY;
          cached_leaf = p->next_leaf;
        }
        else {
          access_reverse_next_leaf(p, blocks);
        }
      }
      else {
        // Restore reconstructs bounded immutable metadata, not paid pair proofs.
        if (cached_leaf != p->next_leaf) {
          if (!access_reverse_roster(prefix, blocks, &layout, p->next_leaf, roster)
              || roster->anchor != p->anchor_target || roster->extent != p->extent) {
            p->flags |= ACCESS_REVERSE_CAPPED;
            break;
          }
          cached_leaf = p->next_leaf;
        }
        if (!access_directed_charge(lifetime, 1, 0, 0, 0)) {
          p->flags |= ACCESS_REVERSE_CAPPED;
          break;
        }
        if (!(p->flags & ACCESS_REVERSE_ACTIVE)) {
          uint64_t minimum_cut = 0;
          const AccessReverseEvidence endpoint = access_reverse_endpoints(
              *candidate, roster, &layout, p->anchor_source, lifetime, &minimum_cut, &capped);
          p->scope_trials++;
          if (capped) {
            p->flags |= ACCESS_REVERSE_CAPPED;
          }
          else if (endpoint == ACCESS_REVERSE_SUPPORTED) {
            p->minimum_cut = minimum_cut;
            p->next_cut = minimum_cut;
            p->bridge_source = 0;
            p->flags |= ACCESS_REVERSE_ACTIVE;
          }
          else {
            p->unknown_sources += endpoint == ACCESS_REVERSE_UNSUPPORTED;
            access_reverse_next_anchor(p, image, blocks);
          }
        }
        else {
          const int64_t anchor = filemirror_actual_blocknumber(scalpel_state.filemirror,
              (int64_t)p->anchor_source);
          int64_t actual = 0;
          uint64_t second = 0;
          const uint8_t *unused = NULL;
          const bool mapped = access_reverse_project(anchor, p->anchor_target, p->next_cut, &actual)
              && access_reverse_actual(*candidate, actual, &second, &unused);
          const AccessLookaheadChoice full = {p->bridge_source, p->next_cut - blocks,
                                              second, p->extent - blocks};
          AccessDirectedCertificates certificates = {records, 0, 0, false, true};
          uint64_t required = 0;
          bool positive = false;
          if (!mapped) {
            // A previously available committed anchor/context has changed.
            capped = true;
          }
          else if (access_reverse_local_trial(*candidate, &full, blocks, &layout, lifetime, &capped)) {
            if (!access_directed_charge(lifetime, 0, p->extent, p->extent, 0)
                || !access_lookahead_copy(*candidate, trial, blocks, &full)) {
              capped = true;
            }
            else if (access_directed_evaluate(trial, p->extent, blocks, &layout, lifetime,
                      &certificates, &required, &capped) && required > p->next_cut) {
              const AccessLookaheadChoice clipped = {full.source, full.split,
                                                     full.second, required - blocks};
              if (!access_directed_charge(lifetime, 1, required, required, 0)
                  || !access_lookahead_copy(*candidate, trial, blocks, &clipped)) {
                capped = true;
              }
              else {
                uint64_t clipped_required = 0;
                certificates.comparing = true;
                positive = access_directed_evaluate(trial, required, blocks, &layout, lifetime,
                    &certificates, &clipped_required, &capped)
                    && clipped_required == required && certificates.compatible
                    && certificates.compared == certificates.count;
              }
            }
          }
          p->scope_trials++;
          if (positive && !capped) {
            const AccessLookaheadChoice found = {full.source, full.split,
                                                 full.second, required - blocks};
            const AccessLookaheadChoice best = {p->best_source, p->best_split_run,
                                                p->best_second_source, p->best_run};
            if ((p->flags & ACCESS_REVERSE_BEST) && !access_lookahead_agrees(&best, &found)) {
              p->flags |= ACCESS_REVERSE_AMBIGUOUS;
            }
            if (!(p->flags & ACCESS_REVERSE_BEST)) {
              p->flags |= ACCESS_REVERSE_BEST;
              p->best_source = found.source;
              p->best_split_run = found.split;
              p->best_second_source = found.second;
              p->best_trial_run = full.run;
              p->best_run = found.run;
              p->best_leaf = p->next_leaf;
              p->best_anchor_source = p->anchor_source;
            }
          }
          if (capped) {
            p->flags |= ACCESS_REVERSE_CAPPED;
          }
          else if (p->bridge_source < image - full.split) {
            p->bridge_source++;
          }
          else if (p->next_cut < p->anchor_target) {
            p->next_cut++;
            p->bridge_source = 0;
          }
          else {
            access_reverse_next_anchor(p, image, blocks);
          }
        }
      }
      // All counters, sticky evidence and next cursors precede destructive poll.
      if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)
          || !*candidate) {
        access_layout_clear(&layout);
        free(roster);
        free(records);
        free(trial);
        return ACCESS_RECOVERY_INTERRUPTED;
      }
    }
    access_layout_clear(&layout);
    free(roster);
    free(records);
    free(trial);
  }
  if (p->flags != (ACCESS_REVERSE_STARTED | ACCESS_REVERSE_FINISHED | ACCESS_REVERSE_BEST)
      || !access_reverse_state_valid(p, directed, lookahead, lifetime, scalpel_state.blocksize)
      || !XXH128_isEqual(directed->view, validator_search_view(*candidate))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const AccessLookaheadChoice result = {p->best_source, p->best_split_run,
                                       p->best_second_source, p->best_run};
  AccessLookaheadChoice full = result;
  full.run = p->best_trial_run;
  if (!access_lookahead_available(*candidate, &full)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  *choice = result;
  return ACCESS_RECOVERY_MATCH;
}

// Optional singleton physical continuation, not part of the reverse proof.
// The dependency clip stays unchanged. An unreferenced adjacent tail is not
// key-proved ownership and is never promoted to VALIDATED by this helper.
static inline bool access_reverse_write_adjacent_tail(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice);

static inline bool access_reverse_write_adjacent_tail(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice) {
  if (!candidate || !candidate->b || !state || !choice
      || !scalpel_state.write_promising || scalpel_state.blocksize != AJK_PAGE_SIZE
      || !access_reverse_state_valid(&state->reverse, &state->directed,
                                     &state->lookahead, &state->pending, scalpel_state.blocksize)
      || state->reverse.flags != (ACCESS_REVERSE_STARTED | ACCESS_REVERSE_FINISHED
                                  | ACCESS_REVERSE_BEST)) {
    return false;
  }
  const AccessDirectedProgress *directed = &state->directed;
  AccessPendingProgress *lifetime = &state->pending;
  const uint64_t blocks = directed->prefix_blocks;
  const uint64_t total = directed->total_blocks;
  const uint64_t target = directed->target_length;
  const AccessLookaheadChoice best = {state->reverse.best_source,
      state->reverse.best_split_run, state->reverse.best_second_source,
      state->reverse.best_run};
  if (blocks < 2 || total > AJK_MAX_PAGES || total <= blocks
      || choice->run == 0 || choice->run >= total - blocks
      || target != total * AJK_PAGE_SIZE || target > SIZE_MAX
      || target > ACCESS_MAXIMUM_DATABASE_SIZE
      || target > scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE
      || directed->image_blocks != filemirror_apparent_blocks(scalpel_state.filemirror)
      || !access_directed_prefix_available(candidate, blocks)
      || !access_lookahead_available(candidate, choice)
      || !access_lookahead_agrees(choice, &best)
      || !XXH128_isEqual(directed->view, validator_search_view(candidate))) {
    return false;
  }
  const uint64_t known = blocks + choice->run;
  const uint64_t tail = total - known;
  const uint64_t last_apparent = access_lookahead_slot(choice, choice->run - 1);
  const int64_t last_actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror, (int64_t)last_apparent);
  if (last_actual < 0 || tail > (uint64_t)(INT64_MAX - last_actual)
      || tail > (uint64_t)INT64_MAX - last_apparent) {
    return false;
  }
  if (!access_directed_charge(lifetime, 0, 0, tail, 0)) {
    return false;
  }
  for (uint64_t offset = 1; offset <= tail; offset++) {
    uint64_t apparent = 0;
    const uint8_t *data = NULL;
    if (!access_reverse_actual(candidate, last_actual + (int64_t)offset,
                               &apparent, &data)
        || apparent != last_apparent + offset) {
      return false;
    }
  }
  AccessLookaheadChoice full = *choice;
  full.run = total - blocks;
  if (!access_lookahead_available(candidate, &full)
      || !access_directed_charge(lifetime, 0, 2 * blocks, 3 * blocks, 0)) {
    return false;
  }
  AccessLayout layout = {0};
  const uint8_t *prefix = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  if (!access_modern_pending_usage(prefix, blocks * AJK_PAGE_SIZE, target, &layout)) {
    access_layout_clear(&layout);
    return false;
  }
  uint8_t *proof = malloc((size_t)known * AJK_PAGE_SIZE);
  uint8_t *whole = malloc((size_t)target);
  AccessDirectedCertificate *records = malloc(AJK_MAX_PAGES * sizeof(*records));
  int64_t *mapping = malloc((size_t)total * sizeof(*mapping));
  check_memory_allocation(proof, __LINE__, __FILE__, "Access adjacent proof");
  check_memory_allocation(whole, __LINE__, __FILE__, "Access adjacent whole view");
  check_memory_allocation(records, __LINE__, __FILE__, "Access adjacent certificates");
  check_memory_allocation(mapping, __LINE__, __FILE__, "Access adjacent mapping");
  bool written = false;
  bool capped = false;
  uint64_t required = 0;
  AccessDirectedCertificates certificates = {records, 0, 0, false, true};
  if (!access_directed_charge(lifetime, 1, known, known, 0)
      || !access_lookahead_copy(candidate, proof, blocks, choice)
      || !access_directed_evaluate(proof, known, blocks, &layout, lifetime,
                                   &certificates, &required, &capped)
      || capped || required != known) {
    goto done;
  }
  certificates.comparing = true;
  certificates.compared = 0;
  if (!access_directed_charge(lifetime, 1, total, total, 0)
      || !access_lookahead_copy(candidate, whole, blocks, &full)
      || memcmp(proof, whole, (size_t)known * AJK_PAGE_SIZE) != 0
      || !access_directed_evaluate(whole, total, blocks, &layout, lifetime,
                                   &certificates, &required, &capped)
      || capped || required != known || !certificates.compatible
      || certificates.compared != certificates.count) {
    goto done;
  }
  certificates.compared = 0;
  if (!access_directed_charge(lifetime, 1, known, known, 0)
      || !access_lookahead_copy(candidate, proof, blocks, choice)
      || memcmp(proof, whole, (size_t)known * AJK_PAGE_SIZE) != 0
      || !access_directed_evaluate(proof, known, blocks, &layout, lifetime,
                                   &certificates, &required, &capped)
      || capped || required != known || !certificates.compatible
      || certificates.compared != certificates.count) {
    goto done;
  }

  // The complete parser copies relationship targets. Each leaf entry occupies
  // at least four bytes; reserve that worst case plus owner/sibling/source
  // passes per page. This is a conservative charge, not measured parser work.
  const uint64_t parser_pages = (AJK_PAGE_SIZE / 4 + 8) * total + 16;
  const uint64_t parser_refs = (AJK_PAGE_SIZE / 4 + 4) * total + 16;
  if (!access_directed_charge(lifetime, 0, parser_pages + 3 * total,
                              parser_pages + 2 * total, parser_refs)
      || !access_lookahead_available(candidate, &full)
      || !XXH128_isEqual(directed->view, validator_search_view(candidate))) {
    goto done;
  }
  access_reassembly_fill_prefix_mapping(candidate, mapping, blocks);
  for (uint64_t offset = 0; offset < full.run; offset++) {
    mapping[blocks + offset] = (int64_t)access_lookahead_slot(&full, offset);
  }

  // Same temporary-candidate restoration contract as the established writer,
  // but exactly one complete-parser invocation and no recursive tail family.
  BlockVector *parent_blockvector = candidate->b;
  BlockVector *hypothesis = NULL;
  const CarveInfo parent_view = *candidate;
  const CarveInfoFlavor parent_flavor = candidate->flavor;
  const int32_t parent_needleidx = candidate->needleidx;
  const uint64_t parent_best = candidate->best_validates_to;
  char *parent_filetype = candidate->filetype;
  clone_blockvector(parent_blockvector, &hypothesis, true);
  candidate->b = hypothesis;
  resize_blockvector(candidate->b, total);
  for (uint64_t slot = 0; slot < total; slot++) {
    blockvector_set_apparent_blocknumber(candidate->b, slot, mapping[slot]);
  }
  blockvector_set_data_length(candidate->b, target);
  normalize_blockvector(candidate->b);
  inflate_blockvector(candidate->b);
  const uint8_t *actual_data = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  bool identical = actual_data && blockvector_get_num_blocks(candidate->b) == total
      && blockvector_get_data_length(candidate->b) == target
      && memcmp(actual_data, whole, (size_t)target) == 0;
  for (uint64_t slot = 0; identical && slot < total; slot++) {
    identical = blockvector_get_apparent_blocknumber(candidate->b, slot) == mapping[slot]
        && blockvector_get_actual_blocknumber(candidate->b, slot)
             == filemirror_actual_blocknumber(scalpel_state.filemirror, mapping[slot]);
  }
  AccessLayout parsed = {0};
  const bool complete = identical && access_parse(actual_data, target, &parsed);
  if (complete && parsed.page_size == layout.page_size
      && parsed.version == layout.version && parsed.ace == layout.ace
      && parsed.encoding_key == 0 && !parsed.encoded && !parsed.unsupported_encoding
      && parsed.available_pages == total && parsed.required_pages == total
      && parsed.inferred_size == target && parsed.used_pages
      && memcmp(parsed.used_pages, layout.used_pages, (size_t)total) == 0
      && access_lookahead_available(&parent_view, &full)) {
    access_assign_candidate_profile(candidate, parsed.profile);
    if (target <= scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
      candidate->best_validates_to = target - 1;
      candidate->flavor = PROMISING;
      write_candidate(&candidate, true);
      written = true;
    }
  }
  access_layout_clear(&parsed);
  free_blockvector(&candidate->b);
  candidate->b = parent_blockvector;
  candidate->flavor = parent_flavor;
  candidate->needleidx = parent_needleidx;
  candidate->filetype = parent_filetype;
  candidate->best_validates_to = parent_best;
done:
  access_layout_clear(&layout);
  free(mapping);
  free(records);
  free(whole);
  free(proof);
  return written;
}

/* Diagnostic API; native helper bodies erase exactly to the pinned source. */

static inline bool aj3r_evaluate(const AKView *view, uint32_t leaf,
    AKBudget *budget, AJ3RLeaf *out);

static inline bool aj3r_evaluate(const AKView *view, uint32_t leaf,
    AKBudget *budget, AJ3RLeaf *out) {
  if (!view || !budget || !out || !ak_view_ok(view, budget)
      || !ak_allocation_ok(view) || leaf >= view->known_bytes / AK_PAGE_SIZE
      || view->current_prefix_pages != view->known_bytes / AK_PAGE_SIZE) {
    return false;
  }
  memset(out, 0, sizeof(*out));
  out->view = view;
  out->leaf = leaf;
  out->pages_before = budget->page_tests_left;
  out->references_before = out->prior_references_left = budget->reference_tests_left;
  AJ3RLeaf *saved = aj3r_active;
  aj3r_active = out;
  out->result = ak_evaluate_leaf(view, leaf, budget);
  aj3r_active = saved;
  out->pages_after = budget->page_tests_left;
  out->references_after = budget->reference_tests_left;
  out->raw_roster_complete = !out->observer_error && out->directory_complete
      && out->entry_count == out->declared_entries;
  out->evidence_scan_complete = out->raw_roster_complete
      && !(out->result.unknown_reasons & AK_U_BUDGET);
  out->anchor_eligible = out->evidence_scan_complete && out->schema_known
      && leaf < view->current_prefix_pages && out->owner < view->current_prefix_pages
      && out->result.state == AK_UNKNOWN
      && out->result.unknown_reasons == AK_U_DESTINATION
      && !out->result.conflicts && out->result.unknowns != 0
      && out->result.cross_unknowns == out->result.unknowns;
  for (uint32_t n = 0; n < out->entry_count; n++) {
    const AJ3REntry *entry = &out->entries[n];
    if (!entry->target_in_domain || !entry->target_allocated
        || !entry->reference_charged) {
      out->anchor_eligible = false;
    }
  }
  return true;
}

/* Research-only explicit sparse pages. No native acceptance authority. */

typedef struct {
  uint64_t pairs, pages, references, copies;
} AJ3EBudget;

typedef enum {
  AJ3E_UNKNOWN = 0, AJ3E_SUPPORTED, AJ3E_CONFLICTING, AJ3E_EXCLUDED
} AJ3EState;

typedef struct {
  AKView view;
  AccessLayout layout;
  AJ3RLeaf leaf;
  const uint64_t *map;
  uint64_t image_pages, map_comparisons;
  uint32_t first_target, last_target, missing_references;
  bool eligible;
} AJ3EPrepared;

typedef struct {
  uint32_t outcome, reason;
  uint64_t actual;
} AJ3EEntryResult;

typedef struct {
  AJ3EState state;
  const char *reason;
  uint32_t matches, conflicts, unknowns, old_matches, new_matches;
  uint32_t local_conflicts, owner_conflicts, row_conflicts, key_conflicts;
  uint32_t unknown_reasons, visited, unvisited;
  uint64_t map_comparisons;
  bool capped;
  AJ3EBudget charges;
  AJ3EEntryResult entries[AK_MAX_ENTRIES];
} AJ3EResult;

typedef size_t (*AJ3EReadPage)(void *, uint64_t, uint8_t [AK_PAGE_SIZE]);

static inline bool aj3e_prepare(const AKView *view, const AccessLayout *layout,
    const uint64_t *map, size_t map_count, uint64_t image_pages, uint32_t leaf,
    AKBudget *budget, AJ3EPrepared *out);
static inline void aj3e_evaluate(const AJ3EPrepared *p, uint64_t source,
    AJ3EReadPage read_page, void *context, AJ3EBudget *budget, AJ3EResult *out);

static inline bool aj3e_prepare(const AKView *view, const AccessLayout *layout,
    const uint64_t *map, size_t map_count, uint64_t image_pages, uint32_t leaf,
    AKBudget *budget, AJ3EPrepared *out) {
  if (!out) {
    return false;
  }
  memset(out, 0, sizeof(*out));
  if (!view || !layout || !map || !budget || !ak_view_ok(view, budget)
      || !ak_allocation_ok(view) || view->known_bytes % AK_PAGE_SIZE
      || view->known_bytes / AK_PAGE_SIZE != map_count || map_count < 2
      || map_count > AK_MAX_PAGE_TESTS || view->current_prefix_pages != map_count
      || view->allocation_pages > AK_MAX_PAGE_TESTS
      || layout->page_size != AK_PAGE_SIZE || layout->version != 0
      || layout->ace || layout->encoded || layout->encoding_key
      || layout->unsupported_encoding || layout->used_pages != view->allocated_pages
      || layout->available_pages != view->allocation_pages
      || image_pages == 0 || image_pages > INT64_MAX / AK_PAGE_SIZE) {
    return false;
  }
  for (size_t n = 0; n < map_count; n++) {
    if (map[n] >= image_pages) {
      return false;
    }
    for (size_t previous = 0; previous < n; previous++) {
      out->map_comparisons++;
      if (map[n] == map[previous]) {
        return false;
      }
    }
  }
  out->view = *view;
  out->layout = *layout;
  out->map = map;
  out->image_pages = image_pages;
  if (!aj3r_evaluate(&out->view, leaf, budget, &out->leaf)
      || !out->leaf.anchor_eligible || out->leaf.entry_count == 0) {
    return false;
  }
  out->first_target = UINT32_MAX;
  for (uint32_t n = 0; n < out->leaf.entry_count; n++) {
    const AJ3REntry *e = &out->leaf.entries[n];
    if (e->target >= view->allocation_pages || !view->allocated_pages[e->target]
        || e->row > UINT8_MAX || e->key_start > AK_PAGE_SIZE
        || e->key_length > AK_PAGE_SIZE - e->key_start) {
      return false;
    }
    if (e->target >= map_count) {
      out->missing_references++;
      if (e->target < out->first_target) {
        out->first_target = e->target;
      }
      if (e->target > out->last_target) {
        out->last_target = e->target;
      }
    }
  }
  out->eligible = out->missing_references != 0;
  return out->eligible;
}



static inline void aj3e_evaluate(const AJ3EPrepared *p, uint64_t source,
    AJ3EReadPage read_page, void *context, AJ3EBudget *budget, AJ3EResult *out) {
  if (!out) {
    return;
  }
  memset(out, 0, sizeof(*out));
  out->reason = "";
  if (!p || !p->eligible || !read_page || !budget || source >= p->image_pages) {
    out->unknown_reasons = AK_U_VIEW;
    return;
  }
  const uint32_t count = p->leaf.entry_count;
  out->unvisited = count;
  for (uint32_t n = 0; n < count; n++) {
    out->entries[n].outcome = 3;
  }
  if (!budget->pairs) {
    out->capped = true;
    out->unknown_reasons = AK_U_BUDGET;
    return;
  }
  budget->pairs--;
  out->charges.pairs++;
  const uint64_t width = (uint64_t)p->last_target - p->first_target + 1;
  if (width > p->image_pages - source) {
    out->state = AJ3E_EXCLUDED;
    out->reason = "hull_bounds";
    return;
  }
  for (size_t n = 0; n < p->view.current_prefix_pages; n++) {
    out->map_comparisons++;
    if (p->map[n] >= source && p->map[n] - source < width) {
      out->state = AJ3E_EXCLUDED;
      out->reason = "prefix_collision";
      return;
    }
  }
  const uint8_t *leaf_bytes = p->view.data + (size_t)p->leaf.leaf * AK_PAGE_SIZE;
  uint8_t scratch[AK_PAGE_SIZE], key[AK_PAGE_SIZE];
  for (uint32_t n = 0; n < count; n++) {
    const AJ3REntry *e = &p->leaf.entries[n];
    AJ3EEntryResult *r = &out->entries[n];
    const bool known = e->target < p->view.current_prefix_pages;
    if (!budget->references || !budget->pages || (!known && !budget->copies)) {
      out->capped = true;
      out->unknown_reasons |= AK_U_BUDGET;
      break;
    }
    budget->references--; budget->pages--;
    out->charges.references++; out->charges.pages++;
    out->visited++; out->unvisited--;
    const uint8_t *page = NULL;
    r->actual = known ? p->map[e->target]
        : source + (uint64_t)e->target - p->first_target;
    if (known) {
      page = p->view.data + (size_t)e->target * AK_PAGE_SIZE;
    }
    else {
      budget->copies--;
      out->charges.copies++;
      if (read_page(context, r->actual, scratch) == AK_PAGE_SIZE) {
        page = scratch;
      }
    }
    r->outcome = 0;
    if (!page) {
      r->reason = AK_U_DESTINATION;
    }
    else if (!access_page_valid(page, &p->layout)) {
      r->outcome = 2;
      out->local_conflicts++;
    }
    else if ((page[0] & 7u) != ACCESS_PAGE_DATA
             || ak_le32(page + 4) != p->leaf.owner) {
      r->outcome = 2;
      out->owner_conflicts++;
    }
    else if (e->row >= ak_le16(page + 8)) {
      r->outcome = 2;
      out->row_conflicts++;
    }
    else {
      size_t length = 0;
      if (ak_row_key(page, p->leaf.owner, (uint8_t)e->row, &p->leaf.schema,
                     key, &length, &r->reason)) {
        if (length != e->key_length
            || memcmp(key, leaf_bytes + e->key_start, length) != 0) {
          r->outcome = 2;
          out->key_conflicts++;
        }
        else {
          r->outcome = 1;
        }
      }
    }
    if (r->outcome == 1) {
      out->matches++;
      out->old_matches += known ? 1u : 0u;
      out->new_matches += known ? 0u : 1u;
    }
    else if (r->outcome == 2) {
      out->conflicts++;
    }
    else {
      out->unknowns++;
      out->unknown_reasons |= r->reason;
    }
  }
  if (out->conflicts) {
    out->state = AJ3E_CONFLICTING;
  }
  else if (!out->capped && !out->unvisited && !out->unknowns
           && out->matches == count && out->new_matches) {
    out->state = AJ3E_SUPPORTED;
  }
}

/* Pure diagnostic full/fresh-clip proof. No search or live candidate adoption. */

typedef struct {
  uint64_t evaluations, pages, references, copies;
} AJ3DBudget;

typedef enum {
  AJ3D_UNKNOWN = 0, AJ3D_CLOSED, AJ3D_CONFLICTING
} AJ3DState;

enum {
  AJ3D_INPUT = 1u << 0, AJ3D_MAP = 1u << 1, AJ3D_READ = 1u << 2,
  AJ3D_PREFIX_CHANGED = 1u << 3, AJ3D_STRUCTURE = 1u << 4,
  AJ3D_KEYS = 1u << 5, AJ3D_CAP = 1u << 6, AJ3D_NO_CROSS = 1u << 7,
  AJ3D_CERTIFICATE = 1u << 8, AJ3D_SINK = 1u << 9,
  AJ3D_FRESH_CHANGED = 1u << 10, AJ3D_ANCHOR = 1u << 11
};

typedef struct {
  const uint8_t *prefix;
  const uint64_t *map;
  uint32_t prefix_pages, target_pages;
  uint64_t image_pages, map_comparisons;
  AccessLayout layout;
  uint32_t reasons;
  bool ready;
} AJ3DOriginal;

typedef struct {
  uint32_t known_pages, materialized_pages, numeric_leaves;
  uint32_t certificates, certificate_entries, certificate_cross_matches;
  uint32_t required_pages, reasons;
  uint64_t certificate_leaf_bits[AK_MAX_PAGE_TESTS / 64];
  uint64_t metadata_entries;
  bool structural_complete, numeric_complete, supported;
  AccessPendingStructureResult structure;
  AKResult keys;
  AJ3DBudget charges;
} AJ3DPass;

typedef struct {
  AJ3DState state;
  uint32_t reasons;
  uint64_t map_comparisons;
  bool clip_attempted, same_bytes, same_certificates;
  AJ3DPass full, clip;
  AJ3DBudget charges;
} AJ3DResult;

typedef size_t (*AJ3DReadPage)(void *, uint64_t, uint8_t [AK_PAGE_SIZE]);
typedef bool (*AJ3DCertificateSink)(void *, uint32_t, const AJ3RLeaf *, uint32_t);

typedef struct {
  AJ3DTap tap;
  AJ3DPass *pass;
  AKBudget *budget;
  AJ3DCertificateSink sink;
  void *sink_context;
  uint32_t phase;
} AJ3DCollector;

static inline bool aj3d_original_init(const uint8_t *prefix, uint32_t prefix_pages,
    uint32_t target_pages, const uint64_t *map, uint64_t image_pages,
    AJ3DBudget *budget, AJ3DOriginal *out);
static inline void aj3d_original_clear(AJ3DOriginal *original);
static inline uint32_t aj3d_allowance(uint64_t left, uint32_t maximum);
static inline AJ3DBudget aj3d_spent(const AJ3DBudget *before, const AJ3DBudget *after);
static inline void aj3d_observe(uint32_t number, const AKResult *result, void *opaque);
static inline uint8_t *aj3d_pass(const AJ3DOriginal *original, const uint64_t *map,
    uint32_t known, uint32_t phase, AJ3DReadPage read_page, void *read_context,
    AJ3DBudget *budget, AJ3DCertificateSink sink, void *sink_context, AJ3DPass *out);
static inline void aj3d_prove(const AJ3DOriginal *original, const uint64_t *map,
    uint32_t known, uint32_t required_original_leaf, AJ3DReadPage read_page,
    void *read_context, AJ3DBudget *budget, AJ3DCertificateSink sink,
    void *sink_context, AJ3DResult *out);

static inline uint32_t aj3d_allowance(uint64_t left, uint32_t maximum) {
  return left < maximum ? (uint32_t)left : maximum;
}

static inline AJ3DBudget aj3d_spent(const AJ3DBudget *before, const AJ3DBudget *after) {
  const AJ3DBudget spent = {before->evaluations - after->evaluations,
    before->pages - after->pages, before->references - after->references,
    before->copies - after->copies};
  return spent;
}

static inline bool aj3d_original_init(const uint8_t *prefix, uint32_t prefix_pages,
    uint32_t target_pages, const uint64_t *map, uint64_t image_pages,
    AJ3DBudget *budget, AJ3DOriginal *out) {
  if (!out) {
    return false;
  }
  memset(out, 0, sizeof(*out));
  if (!prefix || !map || !budget || prefix_pages < 2 || prefix_pages >= target_pages
      || target_pages > AK_MAX_PAGE_TESTS || image_pages == 0
      || image_pages > INT64_MAX / AK_PAGE_SIZE) {
    out->reasons = AJ3D_INPUT;
    return false;
  }
  for (uint32_t n = 0; n < prefix_pages; n++) {
    if (map[n] >= image_pages) {
      out->reasons = AJ3D_MAP;
      return false;
    }
    for (uint32_t old = 0; old < n; old++) {
      out->map_comparisons++;
      if (map[old] == map[n]) {
        out->reasons = AJ3D_MAP;
        return false;
      }
    }
  }
  if (budget->pages < 2 || budget->copies < 2) {
    out->reasons = AJ3D_CAP;
    return false;
  }
  budget->pages -= 2;
  budget->copies -= 2;
  if (!access_pending_usage(prefix, (uint64_t)prefix_pages * AK_PAGE_SIZE,
                             (uint64_t)target_pages * AK_PAGE_SIZE, &out->layout)) {
    access_layout_clear(&out->layout);
    out->reasons = AJ3D_INPUT;
    return false;
  }
  out->prefix = prefix;
  out->map = map;
  out->prefix_pages = prefix_pages;
  out->target_pages = target_pages;
  out->image_pages = image_pages;
  out->ready = true;
  return true;
}

static inline void aj3d_original_clear(AJ3DOriginal *original) {
  if (original) {
    access_layout_clear(&original->layout);
    memset(original, 0, sizeof(*original));
  }
}

static inline void aj3d_observe(uint32_t number, const AKResult *result, void *opaque) {
  AJ3DCollector *c = opaque;
  AJ3DPass *out = c->pass;
  AJ3RLeaf *leaf = &c->tap.leaf;
  out->numeric_leaves++;
  leaf->result = *result;
  leaf->pages_after = c->budget->page_tests_left;
  leaf->references_after = c->budget->reference_tests_left;
  leaf->raw_roster_complete = !leaf->observer_error && leaf->directory_complete
      && leaf->entry_count == leaf->declared_entries;
  leaf->evidence_scan_complete = leaf->raw_roster_complete
      && !(result->unknown_reasons & AK_U_BUDGET);
  if (leaf->leaf != number || leaf->observer_error) {
    out->reasons |= AJ3D_CERTIFICATE;
    return;
  }
  if (result->state != AK_COMPLETE_SUPPORTED || result->cross_matches == 0) {
    return;
  }
  if (!leaf->schema_known || !leaf->evidence_scan_complete || result->conflicts
      || result->unknowns || result->unknown_reasons || !leaf->entry_count
      || leaf->entry_count != result->references || result->matches != result->references
      || number >= out->known_pages || leaf->owner >= out->known_pages) {
    out->reasons |= AJ3D_CERTIFICATE;
    return;
  }
  uint32_t required = number > leaf->owner ? number + 1 : leaf->owner + 1;
  for (uint32_t n = 0; n < leaf->entry_count; n++) {
    const AJ3REntry *entry = &leaf->entries[n];
    out->metadata_entries++;
    if (!entry->reference_charged || entry->outcome != 1 || entry->reason
        || !entry->target_in_domain || !entry->target_allocated
        || !entry->target_known || entry->target >= out->known_pages) {
      out->reasons |= AJ3D_CERTIFICATE;
      return;
    }
    if (entry->target + 1 > required) {
      required = entry->target + 1;
    }
  }
  out->certificate_leaf_bits[number / 64] |= UINT64_C(1) << (number % 64);
  out->certificates++;
  out->certificate_entries += leaf->entry_count;
  out->certificate_cross_matches += result->cross_matches;
  if (required > out->required_pages) {
    out->required_pages = required;
  }
  if (c->sink && !c->sink(c->sink_context, c->phase, leaf, required)) {
    out->reasons |= AJ3D_SINK;
  }
}

static inline uint8_t *aj3d_pass(const AJ3DOriginal *original, const uint64_t *map,
    uint32_t known, uint32_t phase, AJ3DReadPage read_page, void *read_context,
    AJ3DBudget *budget, AJ3DCertificateSink sink, void *sink_context, AJ3DPass *out) {
  memset(out, 0, sizeof(*out));
  out->known_pages = known;
  out->required_pages = original->prefix_pages + 1;
  const AJ3DBudget before = *budget;
  if (!budget->evaluations) {
    out->reasons = AJ3D_CAP;
    return NULL;
  }
  budget->evaluations--;
  uint8_t *data = malloc((size_t)known * AK_PAGE_SIZE);
  check_memory_allocation(data, __LINE__, __FILE__, "Jet3 dense diagnostic view");
  for (uint32_t n = 0; n < known; n++) {
    if (!budget->copies) {
      out->reasons = AJ3D_CAP;
      goto finish;
    }
    budget->copies--;
    if (read_page(read_context, map[n], data + (size_t)n * AK_PAGE_SIZE) != AK_PAGE_SIZE) {
      out->reasons = AJ3D_READ;
      goto finish;
    }
    out->materialized_pages++;
  }
  if (memcmp(data, original->prefix, (size_t)original->prefix_pages * AK_PAGE_SIZE)) {
    out->reasons = AJ3D_PREFIX_CHANGED;
    goto finish;
  }
  {
    AccessPendingStructureBudget b = {
      aj3d_allowance(budget->pages, ACCESS_PENDING_MAX_PAGE_VISITS),
      aj3d_allowance(budget->references, ACCESS_PENDING_MAX_REFERENCE_VISITS)};
    const AccessPendingStructureView view = {data, (uint64_t)known * AK_PAGE_SIZE,
      (uint64_t)original->prefix_pages * AK_PAGE_SIZE, &original->layout,
      original->target_pages, true};
    out->structure = access_pending_structure_inspect(&view, &b);
    budget->pages -= out->structure.page_visits;
    budget->references -= out->structure.reference_visits;
    out->structural_complete = out->structure.complete_known_scan
        && !out->structure.local_bad && !out->structure.bad_references
        && !(out->structure.reasons & ~ACCESS_PENDING_UNKNOWN_BYTES);
    if (!out->structural_complete) {
      out->reasons |= AJ3D_STRUCTURE;
    }
    if (out->structure.reasons & (ACCESS_PENDING_PAGE_CAP | ACCESS_PENDING_REFERENCE_CAP)) {
      out->reasons |= AJ3D_CAP;
    }
  }
  {
    AKBudget b = {aj3d_allowance(budget->pages, AK_MAX_PAGE_TESTS),
      aj3d_allowance(budget->references, AK_MAX_REFERENCE_TESTS)};
    const AKBudget initial = b;
    const AKView view = {data, (size_t)known * AK_PAGE_SIZE, AK_PAGE_SIZE, 0, 0,
      false, original->prefix_pages, original->layout.used_pages,
      original->target_pages, original->target_pages, true};
    AJ3DCollector collector = {0};
    collector.pass = out;
    collector.budget = &b;
    collector.sink = sink;
    collector.sink_context = sink_context;
    collector.phase = phase;
    AJ3DTap *saved_tap = aj3d_active_tap;
    AJ3RLeaf *saved_leaf = aj3r_active;
    aj3d_active_tap = &collector.tap;
    out->keys = ak_scan_known_leaves(&view, &b, aj3d_observe, &collector);
    aj3d_active_tap = saved_tap;
    aj3r_active = saved_leaf;
    budget->pages -= initial.page_tests_left - b.page_tests_left;
    budget->references -= initial.reference_tests_left - b.reference_tests_left;
    out->numeric_complete = !(out->keys.unknown_reasons &
        (AK_U_BUDGET | AK_U_VIEW | AK_U_ALLOCATION))
        && collector.tap.starts == out->numeric_leaves;
    if (out->keys.conflicts || !out->numeric_complete) {
      out->reasons |= AJ3D_KEYS;
    }
    if (out->keys.unknown_reasons & AK_U_BUDGET) {
      out->reasons |= AJ3D_CAP;
    }
    if (!out->certificates) {
      out->reasons |= AJ3D_NO_CROSS;
    }
  }
  out->supported = out->reasons == 0 && out->structural_complete
      && out->numeric_complete && out->certificates != 0 && !out->keys.conflicts;
finish:
  out->charges = aj3d_spent(&before, budget);
  return data;
}

static inline void aj3d_prove(const AJ3DOriginal *original, const uint64_t *map,
    uint32_t known, uint32_t required_original_leaf, AJ3DReadPage read_page,
    void *read_context, AJ3DBudget *budget, AJ3DCertificateSink sink,
    void *sink_context, AJ3DResult *out) {
  if (!out) {
    return;
  }
  memset(out, 0, sizeof(*out));
  if (!original || !original->ready || !map || !read_page || !budget
      || !original->prefix || !original->map || !original->layout.used_pages
      || original->prefix_pages < 2 || original->target_pages > AK_MAX_PAGE_TESTS
      || original->prefix_pages >= original->target_pages
      || original->layout.available_pages != original->target_pages
      || known <= original->prefix_pages || known > original->target_pages
      || required_original_leaf >= original->prefix_pages) {
    out->reasons = AJ3D_INPUT;
    return;
  }
  const AJ3DBudget before = *budget;
  for (uint32_t n = 0; n < known; n++) {
    if (map[n] >= original->image_pages
        || (n < original->prefix_pages && map[n] != original->map[n])) {
      out->reasons = AJ3D_MAP;
      return;
    }
    for (uint32_t previous = 0; previous < n; previous++) {
      out->map_comparisons++;
      if (map[n] == map[previous]) {
        out->reasons = AJ3D_MAP;
        return;
      }
    }
  }
  uint8_t *full = aj3d_pass(original, map, known, 0, read_page, read_context,
      budget, sink, sink_context, &out->full);
  uint8_t *clip = NULL;
  out->reasons = out->full.reasons;
  const uint64_t anchor_bit = UINT64_C(1) << (required_original_leaf % 64);
  if (!(out->full.certificate_leaf_bits[required_original_leaf / 64] & anchor_bit)) {
    out->reasons |= AJ3D_ANCHOR;
  }
  if (out->full.supported && !(out->reasons & AJ3D_ANCHOR)) {
    const uint32_t extent = out->full.required_pages;
    out->clip_attempted = true;
    clip = aj3d_pass(original, map, extent, 1, read_page, read_context,
        budget, sink, sink_context, &out->clip);
    out->reasons |= out->clip.reasons;
    if (clip && out->clip.materialized_pages == extent) {
      out->same_bytes = memcmp(full, clip, (size_t)extent * AK_PAGE_SIZE) == 0;
    }
    if (!out->same_bytes) {
      out->reasons |= AJ3D_FRESH_CHANGED;
    }
    out->same_certificates = out->clip.supported
        && out->clip.required_pages == extent
        && out->full.certificates == out->clip.certificates
        && out->full.certificate_entries == out->clip.certificate_entries
        && out->full.certificate_cross_matches == out->clip.certificate_cross_matches
        && !memcmp(out->full.certificate_leaf_bits, out->clip.certificate_leaf_bits,
                    sizeof(out->full.certificate_leaf_bits));
    if (!out->same_certificates) {
      out->reasons |= AJ3D_CERTIFICATE;
    }
    if (!(out->clip.certificate_leaf_bits[required_original_leaf / 64] & anchor_bit)) {
      out->reasons |= AJ3D_ANCHOR;
    }
    if (!out->reasons && out->same_bytes && out->same_certificates) {
      out->state = AJ3D_CLOSED;
    }
  }
  if (out->full.structure.local_bad || out->full.structure.bad_references
      || out->full.keys.conflicts || out->clip.structure.local_bad
      || out->clip.structure.bad_references || out->clip.keys.conflicts) {
    out->state = AJ3D_CONFLICTING;
  }
  out->charges = aj3d_spent(&before, budget);
  free(clip);
  free(full);
}

/* Isolated Jet3 endpoint/two-run search. No publication or candidate mutation. */
typedef struct {
  uint64_t prefix, leaf, anchor_target, anchor_source, cut, bridge;
  uint64_t trial_extent, extent;
} AccessJet3Map;

typedef struct {
  const CarveInfo *candidate;
  uint64_t physical;
  bool failed;
  bool unavailable;
} AccessJet3Read;

static inline bool access_jet3_charge(AccessCarveState *state, uint64_t pairs,
    uint64_t copies, uint64_t pages, uint64_t references);
static inline bool access_jet3_actual(const CarveInfo *candidate, uint64_t actual,
    uint64_t *apparent, const uint8_t **bytes);
static inline bool access_jet3_locate(const CarveInfo *candidate, uint64_t actual,
    uint64_t *apparent, const uint8_t **bytes, bool *unreadable);
static inline size_t access_jet3_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]);
static inline bool access_jet3_project(uint64_t source, uint64_t anchor,
    uint64_t logical, uint64_t *actual);
static inline bool access_jet3_map_slot(const AccessJet3Map *map, uint64_t logical,
    uint64_t *actual);
static inline AccessJet3Map access_jet3_best(const AccessJet3Progress *p);
static inline int access_jet3_compare(const AccessJet3Map *old,
    const uint64_t *old_bits, const AccessJet3Map *next, const uint64_t *next_bits);
static inline void access_jet3_note_positive(AccessJet3Progress *p,
    const AccessJet3Map *map, const uint64_t *bits);
static inline bool access_jet3_choice_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice);
static inline bool access_jet3_choice(const CarveInfo *candidate,
    const AccessJet3Map *map, AccessLookaheadChoice *choice);
static inline void access_jet3_next_leaf(AccessJet3Progress *p);
static inline void access_jet3_next_anchor(AccessJet3Progress *p);
static inline void access_jet3_next_bridge(AccessJet3Progress *p);
static inline bool access_jet3_mincut(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3Read *read);
static inline bool access_jet3_trial_map(AccessCarveState *state,
    const AJ3DOriginal *original, AccessJet3Read *read, const AccessJet3Map *map,
    uint64_t *actual_map);
static inline AccessRecoveryResult access_jet3_select(CarveInfo *candidate,
    AccessCarveState *state, AccessLookaheadChoice *choice);
static inline AccessRecoveryResult access_jet3_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice);

static inline bool access_jet3_charge(AccessCarveState *state, uint64_t pairs,
    uint64_t copies, uint64_t pages, uint64_t references) {
  AccessPendingProgress *l = &state->pending;
  AccessJet3Progress *p = &state->jet3;
  if (pairs > ACCESS_PENDING_PAIR_LIMIT - l->pairs
      || copies > ACCESS_PENDING_COPY_LIMIT - l->copies
      || pages > ACCESS_PENDING_PAGE_LIMIT - l->pages
      || references > ACCESS_PENDING_REFERENCE_LIMIT - l->references) {
    p->flags |= ACCESS_JET3_CAPPED;
    return false;
  }
  l->pairs += pairs;
  l->copies += copies;
  l->pages += pages;
  l->references += references;
  p->scope_pairs += pairs;
  p->scope_copies += copies;
  p->scope_pages += pages;
  p->scope_references += references;
  return true;
}

/* Bounds precede the unchecked reverse accessor. Prefix membership is checked
 * by each map constructor, not this reader shared by full and fresh passes. */
static inline bool access_jet3_locate(const CarveInfo *candidate, uint64_t actual,
    uint64_t *apparent, const uint8_t **bytes, bool *unreadable) {
  *unreadable = false;
  if (!candidate || !candidate->b || scalpel_state.blocksize != AK_PAGE_SIZE
      || actual >= filemirror_filesize(scalpel_state.filemirror) / AK_PAGE_SIZE
      || actual > INT64_MAX
      || filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)actual)) {
    return false;
  }
  const int64_t a = filemirror_apparent_blocknumber(scalpel_state.filemirror,
                                                  (int64_t)actual);
  if (a < 0 || (uint64_t)a >= filemirror_apparent_blocks(scalpel_state.filemirror)
      || filemirror_actual_blocknumber(scalpel_state.filemirror, a) != (int64_t)actual) {
    return false;
  }
  uint64_t available = 0;
  const uint8_t *data = (const uint8_t *)filemirror_actual_block_data_pointer(
      scalpel_state.filemirror, (int64_t)actual, &available);
  if (!data || available < AK_PAGE_SIZE) {
    *unreadable = true;
    return false;
  }
  *apparent = (uint64_t)a;
  *bytes = data;
  return true;
}

static inline bool access_jet3_actual(const CarveInfo *candidate, uint64_t actual,
    uint64_t *apparent, const uint8_t **bytes) {
  bool unreadable = false;
  return access_jet3_locate(candidate, actual, apparent, bytes, &unreadable);
}

static inline size_t access_jet3_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]) {
  AccessJet3Read *r = opaque;
  uint64_t apparent = 0;
  const uint8_t *data = NULL;
  bool unreadable = false;
  if (!r || actual >= r->physical
      || !access_jet3_locate(r->candidate, actual, &apparent, &data, &unreadable)) {
    if (r) {
      r->failed |= unreadable;
      r->unavailable |= !unreadable;
    }
    return 0;
  }
  memcpy(page, data, AK_PAGE_SIZE);
  return AK_PAGE_SIZE;
}

static inline bool access_jet3_project(uint64_t source, uint64_t anchor,
    uint64_t logical, uint64_t *actual) {
  if (logical < anchor) {
    if (source < anchor - logical) {
      return false;
    }
    *actual = source - (anchor - logical);
  }
  else {
    if (logical - anchor > UINT64_MAX - source) {
      return false;
    }
    *actual = source + logical - anchor;
  }
  return true;
}

static inline bool access_jet3_map_slot(const AccessJet3Map *map, uint64_t logical,
    uint64_t *actual) {
  if (!map || logical < map->prefix || logical >= map->extent) {
    return false;
  }
  return logical < map->cut
      ? access_jet3_project(map->bridge, map->prefix, logical, actual)
      : access_jet3_project(map->anchor_source, map->anchor_target, logical, actual);
}

static inline AccessJet3Map access_jet3_best(const AccessJet3Progress *p) {
  const AccessJet3Map map = {p->prefix_blocks, p->best_leaf,
    p->best_anchor_target, p->best_anchor_source, p->best_cut, p->best_bridge,
    p->best_trial_extent, p->best_extent};
  return map;
}

/* -2 proof inconsistency, -1 incompatible maps, 0 contained/alias, 1 extension.
 * Never transitively merge two longer maps through their shared short prefix. */
static inline int access_jet3_compare(const AccessJet3Map *old,
    const uint64_t *old_bits, const AccessJet3Map *next, const uint64_t *next_bits) {
  if (!old || !next || !old_bits || !next_bits || old->prefix != next->prefix
      || old->extent <= old->prefix || next->extent <= next->prefix) {
    return -2;
  }
  const uint64_t common = old->extent < next->extent ? old->extent : next->extent;
  for (uint64_t j = old->prefix; j < common; j++) {
    uint64_t a = 0, b = 0;
    if (!access_jet3_map_slot(old, j, &a) || !access_jet3_map_slot(next, j, &b)) {
      return -2;
    }
    if (a != b) {
      return -1;
    }
  }
  for (uint32_t n = 0; n < ACCESS_JET3_CERT_WORDS; n++) {
    if ((old->extent <= next->extent && (old_bits[n] & ~next_bits[n]))
        || (next->extent <= old->extent && (next_bits[n] & ~old_bits[n]))) {
      return -2;
    }
  }
  return next->extent > old->extent ? 1 : 0;
}

static inline void access_jet3_note_positive(AccessJet3Progress *p,
    const AccessJet3Map *map, const uint64_t *bits) {
  if (p->flags & ACCESS_JET3_BEST) {
    const AccessJet3Map old = access_jet3_best(p);
    const int relation = access_jet3_compare(&old, p->cert_bits, map, bits);
    if (relation == -2) {
      p->flags |= ACCESS_JET3_INCOMPLETE;
    }
    if (relation == -1) {
      p->flags |= ACCESS_JET3_AMBIGUOUS;
    }
    if (relation <= 0) {
      return;
    }
  }
  p->best_leaf = map->leaf;
  p->best_anchor_target = map->anchor_target;
  p->best_anchor_source = map->anchor_source;
  p->best_cut = map->cut;
  p->best_bridge = map->bridge;
  p->best_trial_extent = map->trial_extent;
  p->best_extent = map->extent;
  memcpy(p->cert_bits, bits, sizeof(p->cert_bits));
  p->flags |= ACCESS_JET3_BEST;
}

static inline bool access_jet3_choice_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice) {
  if (!candidate || !candidate->b || !choice || scalpel_state.blocksize != AK_PAGE_SIZE
      || !choice->run || choice->run > AK_MAX_PAGE_TESTS || choice->split > choice->run) {
    return false;
  }
  const uint64_t image = filemirror_apparent_blocks(scalpel_state.filemirror);
  const uint64_t prefix = blockvector_get_num_blocks(candidate->b);
  uint64_t first[2] = {0, 0};
  for (uint64_t i = 0; i < choice->run; i++) {
    const bool left = i < choice->split;
    const uint64_t offset = left ? i : i - choice->split;
    const uint64_t start = left ? choice->source : choice->second;
    if (start >= image || offset >= image - start) {
      return false;
    }
    const uint64_t slot = start + offset;
    const int64_t physical = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                           (int64_t)slot);
    uint64_t roundtrip = 0;
    const uint8_t *bytes = NULL;
    if (physical < 0 || !access_jet3_actual(candidate, (uint64_t)physical, &roundtrip, &bytes)
        || roundtrip != slot) {
      return false;
    }
    const uint32_t part = left ? 0u : 1u;
    if (offset == 0) {
      first[part] = (uint64_t)physical;
    }
    else if ((uint64_t)physical != first[part] + offset) {
      return false;
    }
    for (uint64_t j = 0; j < prefix; j++) {
      if (blockvector_get_actual_blocknumber(candidate->b, j) == physical) {
        return false;
      }
    }
  }
  if (choice->split && choice->split < choice->run) {
    const uint64_t right = choice->run - choice->split;
    if (first[0] <= first[1] ? first[1] - first[0] < choice->split
                             : first[0] - first[1] < right) {
      return false;
    }
  }
  return true;
}

static inline bool access_jet3_choice(const CarveInfo *candidate,
    const AccessJet3Map *map, AccessLookaheadChoice *choice) {
  if (map->extent <= map->prefix || map->cut < map->prefix || map->cut >= map->extent) {
    return false;
  }
  AccessLookaheadChoice c = {0, map->cut - map->prefix, 0, map->extent - map->prefix};
  const uint8_t *bytes = NULL;
  uint64_t second = 0;
  if ((c.split && !access_jet3_actual(candidate, map->bridge, &c.source, &bytes))
      || !access_jet3_project(map->anchor_source, map->anchor_target, map->cut, &second)
      || !access_jet3_actual(candidate, second, &c.second, &bytes)
      || !access_jet3_choice_available(candidate, &c)) {
    return false;
  }
  *choice = c;
  return true;
}

static inline void access_jet3_next_leaf(AccessJet3Progress *p) {
  p->next_leaf++;
  p->anchor_source = p->anchor_target = p->extent = 0;
  p->minimum_cut = p->next_cut = p->bridge_source = 0;
  p->anchor_filtered_raw = p->anchor_pair_base = 0;
  p->flags &= ~(ACCESS_JET3_LEAF_READY | ACCESS_JET3_ACTIVE);
  if (p->next_leaf == p->prefix_blocks) {
    p->flags |= ACCESS_JET3_FINISHED;
  }
}

static inline void access_jet3_next_anchor(AccessJet3Progress *p) {
  p->anchor_source++;
  p->minimum_cut = p->next_cut = p->bridge_source = 0;
  p->anchor_filtered_raw = p->anchor_pair_base = 0;
  p->flags &= ~ACCESS_JET3_ACTIVE;
  if (p->anchor_source == p->image_pages) {
    access_jet3_next_leaf(p);
  }
}

static inline void access_jet3_next_bridge(AccessJet3Progress *p) {
  if (p->next_cut == p->prefix_blocks || ++p->bridge_source == p->image_pages) {
    p->bridge_source = 0;
    p->next_cut++;
    if (p->next_cut > p->anchor_target) {
      access_jet3_next_anchor(p);
    }
  }
}

/* One atomic charged anchor transaction. Availability exclusions are native
 * view constraints, distinct from allocated local-format contradictions. */
static inline bool access_jet3_mincut(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3Read *read) {
  AccessJet3Progress *p = &state->jet3;
  uint64_t minimum = p->prefix_blocks;
  uint8_t scratch[AK_PAGE_SIZE];
  for (uint64_t j = p->prefix_blocks; j < p->extent; j++) {
    if (!access_jet3_charge(state, 0, 0, 1, 0)) {
      return false;
    }
    uint64_t actual = 0, apparent = 0;
    const uint8_t *bytes = NULL;
    bool unreadable = false;
    bool usable = access_jet3_project(p->anchor_source, p->anchor_target, j, &actual)
        && actual < read->physical
        && access_jet3_locate(read->candidate, actual, &apparent, &bytes, &unreadable);
    if (unreadable) {
      p->flags |= ACCESS_JET3_INCOMPLETE;
      return false;
    }
    for (uint64_t n = 0; usable && n < p->prefix_blocks; n++) {
      usable = original->map[n] != actual;
    }
    if (!usable) {
      minimum = j + 1;
      continue;
    }
    if (original->layout.used_pages[j]) {
      if (!access_jet3_charge(state, 0, 2, 0, 0)) {
        return false;
      }
      if (access_jet3_read(read, actual, scratch_view + (size_t)j * AK_PAGE_SIZE) != AK_PAGE_SIZE
          || !access_copy_page(scratch_view, (j + 1) * AK_PAGE_SIZE,
                               &original->layout, (uint32_t)j, scratch)) {
        p->flags |= ACCESS_JET3_INCOMPLETE;
        return false;
      }
      if (!access_page_valid(scratch, &original->layout)) {
        minimum = j + 1;
      }
    }
  }
  const uint64_t excluded = minimum <= p->prefix_blocks ? 0
      : UINT64_C(1) + ((minimum - 1 < p->anchor_target ? minimum - 1 : p->anchor_target)
                       - p->prefix_blocks) * p->image_pages;
  if (excluded > UINT64_MAX - p->skipped_raw) {
    p->flags |= ACCESS_JET3_INCOMPLETE;
    return false;
  }
  p->skipped_raw += excluded;
  p->minimum_cut = minimum;
  return minimum <= p->anchor_target;
}

static inline bool access_jet3_trial_map(AccessCarveState *state,
    const AJ3DOriginal *original, AccessJet3Read *read, const AccessJet3Map *map,
    uint64_t *actual_map) {
  memcpy(actual_map, original->map, (size_t)map->prefix * sizeof(*actual_map));
  uint64_t first[2] = {0, 0};
  uint64_t apparent_first[2] = {0, 0};
  for (uint64_t j = map->prefix; j < map->extent; j++) {
    if (!access_jet3_charge(state, 0, 0, 1, 0)) {
      return false;
    }
    uint64_t actual = 0, apparent = 0;
    const uint8_t *bytes = NULL;
    bool unreadable = false;
    if (!access_jet3_map_slot(map, j, &actual) || actual >= read->physical
        || !access_jet3_locate(read->candidate, actual, &apparent, &bytes, &unreadable)) {
      if (unreadable) {
        state->jet3.flags |= ACCESS_JET3_INCOMPLETE;
      }
      return false;
    }
    const uint32_t part = j < map->cut ? 0u : 1u;
    const uint64_t offset = j < map->cut ? j - map->prefix : j - map->cut;
    if (!offset) {
      first[part] = actual;
      apparent_first[part] = apparent;
    }
    else if (actual != first[part] + offset || apparent != apparent_first[part] + offset) {
      return false;
    }
    for (uint64_t old = 0; old < j; old++) {
      if (actual_map[old] == actual) {
        return false;
      }
    }
    actual_map[j] = actual;
  }
  return true;
}

static inline AccessRecoveryResult access_jet3_select(CarveInfo *candidate,
    AccessCarveState *state, AccessLookaheadChoice *choice) {
  AccessJet3Progress *p = &state->jet3;
  if (!candidate || !access_jet3_state_valid(p, &state->pending, scalpel_state.blocksize)
      || p->flags != (ACCESS_JET3_STARTED | ACCESS_JET3_FINISHED | ACCESS_JET3_BEST)
      || (state->pending.flags & ACCESS_PENDING_AMBIGUOUS)
      || !XXH128_isEqual(p->view, validator_search_view(candidate))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const AccessJet3Map best = access_jet3_best(p);
  return access_jet3_choice(candidate, &best, choice)
      ? ACCESS_RECOVERY_MATCH : ACCESS_RECOVERY_NO_MATCH;
}

/* Necessary local bridge filter, private to one fixed unencoded Jet3 scope.
 * Cached validity is not availability, relationship evidence, or acceptance. */
#define ACCESS_JET3_LOCAL_CACHE_SLOTS 256u

enum {
  ACCESS_JET3_LOCAL_EMPTY = 0,
  ACCESS_JET3_LOCAL_VALID = 1,
  ACCESS_JET3_LOCAL_BAD = 2
};

typedef struct {
  const AJ3DOriginal *original;
  uint64_t actual[ACCESS_JET3_LOCAL_CACHE_SLOTS];
  uint8_t validity[ACCESS_JET3_LOCAL_CACHE_SLOTS];
} AccessJet3LocalCache;

static inline bool access_jet3_bridge_local(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3Read *read,
    const AccessJet3Map *map, AccessJet3LocalCache *cache);

static inline bool access_jet3_bridge_local(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3Read *read,
    const AccessJet3Map *map, AccessJet3LocalCache *cache) {
  if (!state) {
    return false;
  }
  if (!original || !original->ready || !original->layout.used_pages
      || !scratch_view || !read || !map || !cache || cache->original != original
      || original->layout.version != 0 || original->layout.page_size != AK_PAGE_SIZE
      || original->layout.ace || original->layout.encoded || original->layout.encoding_key
      || original->layout.unsupported_encoding
      || original->layout.available_pages != original->target_pages
      || original->target_pages > AK_MAX_PAGE_TESTS
      || original->image_pages != read->physical || map->prefix != original->prefix_pages
      || map->prefix < 2 || map->prefix > map->cut || map->cut >= map->extent
      || map->extent > original->target_pages) {
    state->jet3.flags |= ACCESS_JET3_INCOMPLETE;
    return false;
  }
  uint8_t scratch[AK_PAGE_SIZE];
  for (uint64_t j = map->prefix; j < map->cut; j++) {
    /* One page-work unit covers the allocation/cache lookup, even on a hit
     * or a free logical page. A miss separately pays for local validation. */
    if (!access_jet3_charge(state, 0, 0, 1, 0)) {
      return false;
    }
    if (!original->layout.used_pages[j]) {
      continue;
    }
    uint64_t actual = 0, apparent = 0;
    const uint8_t *bytes = NULL;
    bool unreadable = false;
    if (!access_jet3_map_slot(map, j, &actual) || actual >= read->physical
        || !access_jet3_locate(read->candidate, actual, &apparent, &bytes, &unreadable)) {
      if (unreadable) {
        state->jet3.flags |= ACCESS_JET3_INCOMPLETE;
      }
      return false;
    }
    const uint32_t slot = (uint32_t)(actual % ACCESS_JET3_LOCAL_CACHE_SLOTS);
    const uint8_t validity = cache->validity[slot];
    if (validity > ACCESS_JET3_LOCAL_BAD) {
      state->jet3.flags |= ACCESS_JET3_INCOMPLETE;
      return false;
    }
    if (validity != ACCESS_JET3_LOCAL_EMPTY && cache->actual[slot] == actual) {
      if (validity == ACCESS_JET3_LOCAL_BAD) {
        return false;
      }
      continue;
    }
    if (!access_jet3_charge(state, 0, 2, 1, 0)) {
      return false;
    }
    if (access_jet3_read(read, actual, scratch_view + (size_t)j * AK_PAGE_SIZE) != AK_PAGE_SIZE
        || !access_copy_page(scratch_view, (j + 1) * AK_PAGE_SIZE,
                             &original->layout, (uint32_t)j, scratch)) {
      state->jet3.flags |= ACCESS_JET3_INCOMPLETE;
      return false;
    }
    const bool valid = access_page_valid(scratch, &original->layout);
    cache->actual[slot] = actual;
    cache->validity[slot] = valid ? ACCESS_JET3_LOCAL_VALID : ACCESS_JET3_LOCAL_BAD;
    if (!valid) {
      return false;
    }
  }
  return true;
}

static inline AccessRecoveryResult access_jet3_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice) {
  if (!work || !candidate || !*candidate || !(*candidate)->b || !state || !iterations
      || !choice || scalpel_state.blocksize != AK_PAGE_SIZE || blocks < 2
      || total <= blocks || total > AK_MAX_PAGE_TESTS || target != total * AK_PAGE_SIZE
      || target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || blockvector_get_num_blocks((*candidate)->b) != blocks
      || blockvector_get_data_length((*candidate)->b) != blocks * AK_PAGE_SIZE
      || !access_pending_state_valid(&state->pending, AK_PAGE_SIZE)
      || (state->pending.flags & ACCESS_PENDING_AMBIGUOUS)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if ((state->pending.flags & ACCESS_PENDING_STARTED)
      && (state->pending.prefix_blocks != blocks || state->pending.total_blocks != total
          || state->pending.target_length != target
          || !(state->pending.flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED
                                      | ACCESS_PENDING_INELIGIBLE)))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint8_t *live = (const uint8_t *)blockvector_get_data_pointer((*candidate)->b);
  AccessLayout header = {0};
  if (!live || !access_header_parse(live, blocks * AK_PAGE_SIZE, &header)
      || header.version != 0 || header.page_size != AK_PAGE_SIZE || header.ace
      || header.encoded || header.encoding_key || header.unsupported_encoding) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t physical = filemirror_filesize(scalpel_state.filemirror) / AK_PAGE_SIZE;
  if (physical < blocks || physical > INT64_MAX / AK_PAGE_SIZE
      || physical > (UINT64_MAX - 1) / AK_MAX_PAGE_TESTS / ACCESS_PENDING_PAIR_LIMIT) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  AccessJet3Progress *p = &state->jet3;
  const XXH128_hash_t view = validator_search_view(*candidate);
  const XXH128_hash_t prefix_view = access_prefix_view(*candidate);
  if ((p->flags & ACCESS_JET3_STARTED)
      && (p->prefix_blocks != blocks || p->total_blocks != total
          || p->target_length != target || p->image_pages != physical
          || !XXH128_isEqual(p->view, view) || !XXH128_isEqual(p->prefix_view, prefix_view))) {
    access_jet3_reset(p);
  }
  if (!(p->flags & ACCESS_JET3_STARTED)) {
    p->policy = ACCESS_JET3_POLICY;
    p->view = view;
    p->prefix_view = prefix_view;
    p->prefix_blocks = blocks;
    p->total_blocks = total;
    p->target_length = target;
    p->image_pages = physical;
    p->next_leaf = 2;
    p->flags = ACCESS_JET3_STARTED;
    if (blocks == 2) {
      p->flags |= ACCESS_JET3_FINISHED;
    }
  }
  if (!access_jet3_state_valid(p, &state->pending, AK_PAGE_SIZE)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (p->flags & (ACCESS_JET3_FINISHED | ACCESS_JET3_CAPPED | ACCESS_JET3_INCOMPLETE)) {
    return access_jet3_select(*candidate, state, choice);
  }

  uint8_t *prefix = malloc((size_t)blocks * AK_PAGE_SIZE);
  check_memory_allocation(prefix, __LINE__, __FILE__, "Jet3 original prefix");
  uint8_t *scratch_view = malloc((size_t)total * AK_PAGE_SIZE);
  check_memory_allocation(scratch_view, __LINE__, __FILE__, "Jet3 local scratch view");
  uint64_t *prefix_map = malloc((size_t)blocks * sizeof(*prefix_map));
  check_memory_allocation(prefix_map, __LINE__, __FILE__, "Jet3 original map");
  uint64_t *trial_map = malloc((size_t)total * sizeof(*trial_map));
  check_memory_allocation(trial_map, __LINE__, __FILE__, "Jet3 trial map");
  AJ3EPrepared *roster = malloc(sizeof(*roster));
  check_memory_allocation(roster, __LINE__, __FILE__, "Jet3 immutable roster");
  AJ3DOriginal original = {0};
  AccessJet3LocalCache local_cache = {0};
  local_cache.original = &original;
  AccessJet3Read read = {*candidate, physical, false, false};
  AccessRecoveryResult result = ACCESS_RECOVERY_NO_MATCH;
  AJ3RLeaf *saved_leaf = aj3r_active;
  AJ3DTap *saved_tap = aj3d_active_tap;
  aj3r_active = NULL;
  aj3d_active_tap = NULL;
  if (!access_jet3_charge(state, 0, blocks, blocks, 0)) {
    goto owned_done;
  }
  for (uint64_t j = 0; j < blocks; j++) {
    const int64_t actual = blockvector_get_actual_blocknumber((*candidate)->b, j);
    if (actual < 0 || access_jet3_read(&read, (uint64_t)actual,
                                     prefix + (size_t)j * AK_PAGE_SIZE) != AK_PAGE_SIZE) {
      p->flags |= ACCESS_JET3_INCOMPLETE;
      goto owned_done;
    }
    prefix_map[j] = (uint64_t)actual;
  }
  if (memcmp(prefix, live, (size_t)blocks * AK_PAGE_SIZE)) {
    p->flags |= ACCESS_JET3_INCOMPLETE;
    goto owned_done;
  }
  {
    AJ3DBudget budget = {0, ACCESS_PENDING_PAGE_LIMIT - state->pending.pages,
      ACCESS_PENDING_REFERENCE_LIMIT - state->pending.references,
      ACCESS_PENDING_COPY_LIMIT - state->pending.copies};
    const AJ3DBudget before = budget;
    const bool initialized = aj3d_original_init(prefix, (uint32_t)blocks, (uint32_t)total,
        prefix_map, physical, &budget, &original);
    const AJ3DBudget spent = aj3d_spent(&before, &budget);
    (void)access_jet3_charge(state, spent.evaluations, spent.copies, spent.pages, spent.references);
    if (!initialized) {
      p->flags |= original.reasons & AJ3D_CAP ? ACCESS_JET3_CAPPED : ACCESS_JET3_INCOMPLETE;
      goto owned_done;
    }
  }
  uint64_t loaded_leaf = UINT64_MAX;
  while (!(p->flags & (ACCESS_JET3_FINISHED | ACCESS_JET3_CAPPED | ACCESS_JET3_INCOMPLETE))) {
    if (loaded_leaf != p->next_leaf) {
      if (!access_jet3_charge(state, 0, 0, 1, 0)) {
        break;
      }
      const bool was_ready = (p->flags & ACCESS_JET3_LEAF_READY) != 0;
      const AKView known = {prefix, (size_t)blocks * AK_PAGE_SIZE, AK_PAGE_SIZE,
        0, 0, false, (uint32_t)blocks, original.layout.used_pages,
        (uint32_t)total, (uint32_t)total, true};
      const uint32_t pages = access_pending_allowance(ACCESS_PENDING_PAGE_LIMIT,
          state->pending.pages, AK_MAX_PAGE_TESTS);
      const uint32_t references = access_pending_allowance(ACCESS_PENDING_REFERENCE_LIMIT,
          state->pending.references, AK_MAX_REFERENCE_TESTS);
      AKBudget budget = {pages, references};
      const bool eligible = aj3e_prepare(&known, &original.layout, prefix_map,
          (size_t)blocks, physical, (uint32_t)p->next_leaf, &budget, roster);
      (void)access_jet3_charge(state, 0, 0, pages - budget.page_tests_left,
                              references - budget.reference_tests_left);
      if (roster->leaf.result.unknown_reasons & AK_U_BUDGET) {
        p->flags |= ACCESS_JET3_CAPPED;
        break;
      }
      if (roster->leaf.observer_error) {
        p->flags |= ACCESS_JET3_INCOMPLETE;
        break;
      }
      if (!eligible) {
        if (was_ready) {
          p->flags |= ACCESS_JET3_INCOMPLETE;
          break;
        }
        access_jet3_next_leaf(p);
        goto poll;
      }
      if (was_ready && (p->anchor_target != roster->first_target
                        || p->extent != (uint64_t)roster->last_target + 1)) {
        p->flags |= ACCESS_JET3_INCOMPLETE;
        break;
      }
      p->anchor_target = roster->first_target;
      p->extent = (uint64_t)roster->last_target + 1;
      p->flags |= ACCESS_JET3_LEAF_READY;
      loaded_leaf = p->next_leaf;
    }
    if (!(p->flags & ACCESS_JET3_ACTIVE)) {
      if (!access_jet3_charge(state, 1, 0, 0, 0)) {
        break;
      }
      bool supported = false;
      read.failed = read.unavailable = false;
      {
        AJ3EBudget budget = {1, ACCESS_PENDING_PAGE_LIMIT - state->pending.pages,
          ACCESS_PENDING_REFERENCE_LIMIT - state->pending.references,
          ACCESS_PENDING_COPY_LIMIT - state->pending.copies};
        AJ3EResult checked;
        aj3e_evaluate(roster, p->anchor_source, access_jet3_read, &read, &budget, &checked);
        (void)access_jet3_charge(state, 0, checked.charges.copies,
                                checked.charges.pages, checked.charges.references);
        if (checked.capped) {
          p->flags |= ACCESS_JET3_CAPPED;
        }
        if (read.failed) {
          p->flags |= ACCESS_JET3_INCOMPLETE;
        }
        if (checked.state == AJ3E_UNKNOWN && !read.unavailable) {
          p->unknown_sources++;
          p->flags |= ACCESS_JET3_INCOMPLETE;
        }
        supported = checked.state == AJ3E_SUPPORTED;
      }
      if (p->flags & (ACCESS_JET3_CAPPED | ACCESS_JET3_INCOMPLETE)) {
        break;
      }
      if (supported) {
        supported = access_jet3_mincut(state, &original, scratch_view, &read);
      }
      if (p->flags & (ACCESS_JET3_CAPPED | ACCESS_JET3_INCOMPLETE)) {
        break;
      }
      if (supported) {
        p->next_cut = p->minimum_cut;
        p->bridge_source = 0;
        p->anchor_filtered_raw = 0;
        p->anchor_pair_base = p->scope_pairs;
        p->flags |= ACCESS_JET3_ACTIVE;
      }
      else {
        access_jet3_next_anchor(p);
      }
      goto poll;
    }

    {
      read.failed = read.unavailable = false;
      AccessJet3Map map = {blocks, p->next_leaf, p->anchor_target, p->anchor_source,
        p->next_cut, p->bridge_source, p->extent, p->extent};
      if (!access_jet3_bridge_local(state, &original, scratch_view, &read, &map, &local_cache)) {
        if (!(p->flags & (ACCESS_JET3_CAPPED | ACCESS_JET3_INCOMPLETE))) {
          // Count only decisive rejections; NEXT commits below before any poll.
          if (p->filtered_raw == UINT64_MAX || p->anchor_filtered_raw == UINT64_MAX) {
            p->flags |= ACCESS_JET3_INCOMPLETE;
          }
          else {
            p->filtered_raw++;
            p->anchor_filtered_raw++;
          }
        }
      }
      else if (access_jet3_charge(state, 1, 0, 0, 0)
          && access_jet3_trial_map(state, &original, &read, &map, trial_map)) {
        /* Full evaluation's pair is prepaid; a fresh clip spends another pair. */
        AJ3DBudget budget = {ACCESS_PENDING_PAIR_LIMIT - state->pending.pairs + 1,
          ACCESS_PENDING_PAGE_LIMIT - state->pending.pages,
          ACCESS_PENDING_REFERENCE_LIMIT - state->pending.references,
          ACCESS_PENDING_COPY_LIMIT - state->pending.copies};
        AJ3DResult checked;
        aj3d_prove(&original, trial_map, (uint32_t)map.trial_extent, (uint32_t)map.leaf,
                   access_jet3_read, &read, &budget, NULL, NULL, &checked);
        const uint64_t extra_pairs = checked.charges.evaluations
            ? checked.charges.evaluations - 1 : 0;
        (void)access_jet3_charge(state, extra_pairs, checked.charges.copies,
                                checked.charges.pages, checked.charges.references);
        if (checked.reasons & AJ3D_CAP) {
          p->flags |= ACCESS_JET3_CAPPED;
        }
        const uint32_t context_bad = ACCESS_PENDING_INPUT | ACCESS_PENDING_UNSUPPORTED
            | ACCESS_PENDING_MAP;
        const uint32_t keys_bad = AK_U_VIEW | AK_U_ALLOCATION;
        const bool incomplete_full = checked.full.materialized_pages == map.trial_extent
            && (!checked.full.structure.complete_known_scan || !checked.full.numeric_complete);
        const bool incomplete_clip = checked.clip_attempted && checked.clip.known_pages != 0
            && checked.clip.materialized_pages == checked.clip.known_pages
            && (!checked.clip.structure.complete_known_scan || !checked.clip.numeric_complete);
        if (read.failed || read.unavailable
            || (checked.reasons & (AJ3D_INPUT | AJ3D_MAP | AJ3D_READ | AJ3D_PREFIX_CHANGED
                | AJ3D_CERTIFICATE | AJ3D_FRESH_CHANGED | AJ3D_SINK))
            || ((checked.full.structure.reasons | checked.clip.structure.reasons) & context_bad)
            || ((checked.full.keys.unknown_reasons | checked.clip.keys.unknown_reasons) & keys_bad)
            || incomplete_full || incomplete_clip) {
          p->flags |= ACCESS_JET3_INCOMPLETE;
        }
        if (checked.state == AJ3D_CLOSED
            && !(p->flags & (ACCESS_JET3_CAPPED | ACCESS_JET3_INCOMPLETE))) {
          map.extent = checked.clip.required_pages;
          if (map.extent <= map.cut || map.extent > map.trial_extent
              || !access_jet3_charge(state, 0, 0, map.extent - blocks, 0)) {
            if (!(p->flags & ACCESS_JET3_CAPPED)) {
              p->flags |= ACCESS_JET3_INCOMPLETE;
            }
          }
          else {
            access_jet3_note_positive(p, &map, checked.clip.certificate_leaf_bits);
          }
        }
      }
    }
    if (p->flags & (ACCESS_JET3_CAPPED | ACCESS_JET3_INCOMPLETE)) {
      break;
    }
    access_jet3_next_bridge(p);
poll:
    /* All paid endpoint/mincut or full/fresh transactions commit before poll. */
    if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)) {
      result = ACCESS_RECOVERY_INTERRUPTED;
      goto done;
    }
    if (!*candidate) {
      goto done;
    }
    // A save may reset this child even when the poll does not interrupt.
    // Never continue old scratch/roster work from a newly cold cursor.
    if (!(p->flags & ACCESS_JET3_STARTED) || !XXH128_isEqual(p->view, view)
        || !XXH128_isEqual(p->prefix_view, prefix_view)) {
      goto done;
    }
  }
owned_done:
  if (!(p->flags & ACCESS_JET3_ACTIVE)) {
    p->minimum_cut = p->next_cut = p->bridge_source = 0;
    p->anchor_filtered_raw = p->anchor_pair_base = 0;
  }
  if (*candidate && !XXH128_isEqual(p->view, validator_search_view(*candidate))) {
    access_jet3_reset(p);
  }
  else if (*candidate) {
    result = access_jet3_select(*candidate, state, choice);
  }
done:
  // Candidate ownership may transfer at poll; this cleanup needs only private locals.
  aj3d_active_tap = saved_tap;
  aj3r_active = saved_leaf;
  aj3d_original_clear(&original);
  free(roster);
  free(trial_map);
  free(prefix_map);
  free(scratch_view);
  free(prefix);
  return result;
}

// Preserve only the completed full/fresh proof's prefix. This is neither an
// EOF claim nor a new validation pass; ordinary recovery keeps its own mapping.
static inline bool access_jet3_publish_prefix(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice);

static inline bool access_jet3_publish_prefix(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice) {
  if (!candidate || !candidate->b || !state || !choice
      || !scalpel_state.write_promising || scalpel_state.blocksize != AK_PAGE_SIZE) {
    return false;
  }
  const AccessJet3Progress *p = &state->jet3;
  const uint64_t blocks = p->prefix_blocks;
  const uint64_t known = p->best_extent;
  AccessLookaheadChoice checked = {0};
  if (access_jet3_select(candidate, state, &checked) != ACCESS_RECOVERY_MATCH
      || checked.source != choice->source || checked.split != choice->split
      || checked.second != choice->second || checked.run != choice->run
      || blocks < 2 || known <= blocks || known > p->total_blocks
      || known > AK_MAX_PAGE_TESTS || known > SIZE_MAX / AK_PAGE_SIZE
      || choice->run != known - blocks
      || blockvector_get_num_blocks(candidate->b) != blocks
      || blockvector_get_data_length(candidate->b) != blocks * AK_PAGE_SIZE
      || known * AK_PAGE_SIZE > scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE
      || !XXH128_isEqual(p->prefix_view, access_prefix_view(candidate))) {
    return false;
  }

  const AccessJet3Map expected = access_jet3_best(p);
  CarveInfo parent_view = *candidate; // Read-only availability context.
  BlockVector *parent_blockvector = candidate->b;
  BlockVector *hypothesis = NULL;
  const CarveInfoFlavor parent_flavor = candidate->flavor;
  const int32_t parent_needleidx = candidate->needleidx;
  const uint64_t parent_best = candidate->best_validates_to;
  char *parent_filetype = candidate->filetype;
  bool submitted = false;

  clone_blockvector(parent_blockvector, &hypothesis, false);
  candidate->b = hypothesis;
  resize_blockvector(hypothesis, known);
  for (uint64_t offset = 0; offset < choice->run; offset++) {
    blockvector_set_apparent_blocknumber(hypothesis, blocks + offset,
        (int64_t)access_lookahead_slot(choice, offset));
  }
  blockvector_set_data_length(hypothesis, known * AK_PAGE_SIZE);
  normalize_blockvector(hypothesis);
  inflate_blockvector(hypothesis);

  // Publication must use the exact selected physical map, with full real
  // blocks. Do not treat a short read or zero padding as proved bytes.
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(hypothesis);
  bool identical = data && blockvector_get_num_blocks(hypothesis) == known
      && blockvector_get_data_length(hypothesis) == known * AK_PAGE_SIZE;
  for (uint64_t slot = 0; identical && slot < known; slot++) {
    uint64_t actual = 0;
    if (slot < blocks) {
      const int64_t old = blockvector_get_actual_blocknumber(parent_blockvector, slot);
      if (old < 0) {
        identical = false;
        break;
      }
      actual = (uint64_t)old;
    }
    else if (!access_jet3_map_slot(&expected, slot, &actual)) {
      identical = false;
      break;
    }
    uint64_t apparent = 0;
    const uint8_t *physical = NULL;
    identical = access_jet3_actual(&parent_view, actual, &apparent, &physical)
        && blockvector_get_actual_blocknumber(hypothesis, slot) == (int64_t)actual
        && blockvector_get_apparent_blocknumber(hypothesis, slot) == (int64_t)apparent
        && memcmp(data + (size_t)slot * AK_PAGE_SIZE, physical, AK_PAGE_SIZE) == 0;
    if (identical && slot < blocks) {
      identical = blockvector_get_apparent_blocknumber(parent_blockvector, slot)
          == (int64_t)apparent;
    }
  }
  if (identical && XXH128_isEqual(p->view, validator_search_view(&parent_view))
      && XXH128_isEqual(p->prefix_view, access_prefix_view(&parent_view))
      && access_jet3_choice_available(&parent_view, choice)) {
    candidate->best_validates_to = known * AK_PAGE_SIZE - 1;
    candidate->flavor = PROMISING;
    write_candidate(&candidate, true);
    submitted = true; // The asynchronous writer/deduplicator owns publication.
  }

  free_blockvector(&candidate->b);
  candidate->b = parent_blockvector;
  candidate->flavor = parent_flavor;
  candidate->needleidx = parent_needleidx;
  candidate->filetype = parent_filetype;
  candidate->best_validates_to = parent_best;
  // Keep write_candidate's partial_artifact_written update. No whole-struct
  // restore, state save/reset, queue change, parser, poll or tail expansion.
  return submitted;
}

typedef struct {
  AccessJet3Read physical;
  const uint64_t *map;
  const uint8_t *snapshot;
  uint32_t total;
  bool changed;
} AccessJet3TailRead;

static inline bool access_jet3_tail_take(AJ3DBudget *budget, uint64_t pairs,
    uint64_t pages, uint64_t references, uint64_t copies);
static inline size_t access_jet3_tail_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]);
static inline bool access_jet3_write_adjacent_tail(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice);

// Tail work shares the existing lifetime allowance, not the completed proof's
// flags or cursor. All debits and the terminal outcome commit before any poll.
static inline bool access_jet3_tail_take(AJ3DBudget *budget, uint64_t pairs,
    uint64_t pages, uint64_t references, uint64_t copies) {
  if (budget->evaluations < pairs || budget->pages < pages
      || budget->references < references || budget->copies < copies) {
    return false;
  }
  budget->evaluations -= pairs;
  budget->pages -= pages;
  budget->references -= references;
  budget->copies -= copies;
  return true;
}

// Every proof read is real and must agree with the independent full snapshot.
static inline size_t access_jet3_tail_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]) {
  AccessJet3TailRead *read = opaque;
  if (access_jet3_read(&read->physical, actual, page) != AK_PAGE_SIZE) {
    return 0;
  }
  for (uint32_t slot = 0; slot < read->total; slot++) {
    if (read->map[slot] == actual) {
      if (memcmp(page, read->snapshot + (size_t)slot * AK_PAGE_SIZE, AK_PAGE_SIZE)) {
        read->changed = true;
        return 0;
      }
      return AK_PAGE_SIZE;
    }
  }
  read->changed = true;
  return 0;
}

// Try exactly one physical continuation of a selected Jet3 prefix, without
// replacing ordinary recovery. Parser-compatible locality is only PROMISING,
// not proof of ownership or EOF. The separately published prefix stays intact.
static inline bool access_jet3_write_adjacent_tail(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice) {
  if (!candidate || !candidate->b || !state || !choice
      || !scalpel_state.write_promising || scalpel_state.blocksize != AK_PAGE_SIZE
      || !access_jet3_tail_state_valid(&state->jet3, &state->pending, AK_PAGE_SIZE)
      || state->jet3.tail_outcome != ACCESS_JET3_TAIL_UNTESTED) {
    return false;
  }
  AccessJet3Progress *p = &state->jet3;
  AccessLookaheadChoice checked = {0};
  const uint8_t *live = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  const uint64_t blocks = p->prefix_blocks;
  const uint64_t known = p->best_extent;
  const uint64_t total = p->total_blocks;
  const uint64_t target = p->target_length;
  if (!live || access_jet3_select(candidate, state, &checked) != ACCESS_RECOVERY_MATCH
      || checked.source != choice->source || checked.split != choice->split
      || checked.second != choice->second || checked.run != choice->run
      || blocks < 2 || known <= blocks || known > total
      || total > AK_MAX_PAGE_TESTS || target != total * AK_PAGE_SIZE
      || target > SIZE_MAX || target > ACCESS_MAXIMUM_DATABASE_SIZE
      || choice->run != known - blocks
      || blockvector_get_num_blocks(candidate->b) != blocks
      || blockvector_get_data_length(candidate->b) != blocks * AK_PAGE_SIZE
      || !XXH128_isEqual(p->prefix_view, access_prefix_view(candidate))) {
    return false;
  }
  if (known == total) {
    p->tail_outcome = ACCESS_JET3_TAIL_NO_TAIL;
    return false;
  }
  if (target > scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
    p->tail_outcome = ACCESS_JET3_TAIL_REJECTED;
    return false;
  }

  CarveInfo parent_view = *candidate; // Read-only calls use the existing non-const API.
  const AccessJet3Map expected = access_jet3_best(p);
  uint64_t *physical = malloc((size_t)total * sizeof(*physical));
  uint64_t *apparent = malloc((size_t)total * sizeof(*apparent));
  uint8_t *whole = malloc((size_t)target);
  check_memory_allocation(physical, __LINE__, __FILE__, "Jet3 tail physical map");
  check_memory_allocation(apparent, __LINE__, __FILE__, "Jet3 tail apparent map");
  check_memory_allocation(whole, __LINE__, __FILE__, "Jet3 tail snapshot");
  AJ3DOriginal original = {0};
  AccessLayout parsed = {0};
  AJ3DResult baseline = {0}, full = {0};
  AccessJet3TailRead read = {{&parent_view, p->image_pages, false, false},
      physical, whole, (uint32_t)total, false};
  AJ3DBudget budget = {ACCESS_PENDING_PAIR_LIMIT - state->pending.pairs,
      ACCESS_PENDING_PAGE_LIMIT - state->pending.pages,
      ACCESS_PENDING_REFERENCE_LIMIT - state->pending.references,
      ACCESS_PENDING_COPY_LIMIT - state->pending.copies};
  const AJ3DBudget before = budget;
  AJ3RLeaf *saved_leaf = aj3r_active;
  AJ3DTap *saved_tap = aj3d_active_tap;
  aj3r_active = NULL;
  aj3d_active_tap = NULL;
  uint64_t outcome = ACCESS_JET3_TAIL_UNAVAILABLE;
  bool attempted_publication = false;

  // Complete geometry checks precede any image read. Physical adjacency is
  // explicit; compressed apparent block numbering must not manufacture it.
  for (uint64_t slot = 0; slot < total; slot++) {
    if (slot < blocks) {
      const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, slot);
      if (actual < 0) {
        goto done;
      }
      physical[slot] = (uint64_t)actual;
    }
    else if (slot < known) {
      if (!access_jet3_map_slot(&expected, slot, &physical[slot])) {
        goto done;
      }
    }
    else {
      if (physical[slot - 1] == UINT64_MAX) {
        goto done;
      }
      physical[slot] = physical[slot - 1] + 1;
    }
    if (physical[slot] >= p->image_pages) {
      goto done;
    }
    for (uint64_t old = 0; old < slot; old++) {
      if (physical[old] == physical[slot]) {
        goto done;
      }
    }
  }
  for (uint64_t slot = 0; slot < total; slot++) {
    if (!access_jet3_tail_take(&budget, 0, 1, 0, 1)) {
      outcome = ACCESS_JET3_TAIL_CAPPED;
      goto done;
    }
    const uint8_t *data = NULL;
    bool unreadable = false;
    if (!access_jet3_locate(&parent_view, physical[slot], &apparent[slot],
                           &data, &unreadable)) {
      outcome = unreadable ? ACCESS_JET3_TAIL_INCOMPLETE : ACCESS_JET3_TAIL_UNAVAILABLE;
      goto done;
    }
    memcpy(whole + (size_t)slot * AK_PAGE_SIZE, data, AK_PAGE_SIZE);
  }
  if (memcmp(whole, live, (size_t)blocks * AK_PAGE_SIZE)) {
    outcome = ACCESS_JET3_TAIL_INCOMPLETE;
    goto done;
  }
  outcome = ACCESS_JET3_TAIL_REJECTED;
  if (!aj3d_original_init(whole, (uint32_t)blocks, (uint32_t)total, physical,
                          p->image_pages, &budget, &original)) {
    if (original.reasons & AJ3D_CAP) {
      outcome = ACCESS_JET3_TAIL_CAPPED;
    }
    goto done;
  }
  aj3d_prove(&original, physical, (uint32_t)known, (uint32_t)p->best_leaf,
      access_jet3_tail_read, &read, &budget, NULL, NULL, &baseline);
  aj3d_prove(&original, physical, (uint32_t)total, (uint32_t)p->best_leaf,
      access_jet3_tail_read, &read, &budget, NULL, NULL, &full);
  if ((baseline.reasons | full.reasons) & AJ3D_CAP) {
    outcome = ACCESS_JET3_TAIL_CAPPED;
    goto done;
  }
  if (read.physical.failed || read.changed) {
    outcome = ACCESS_JET3_TAIL_INCOMPLETE;
    goto done;
  }
  if (read.physical.unavailable) {
    outcome = ACCESS_JET3_TAIL_UNAVAILABLE;
    goto done;
  }
  // Fixed original P, unchanged Q bytes, and E==Q bind the deterministic raw
  // obligations. Match the entire selected leaf set, not just match counts.
  if (baseline.state != AJ3D_CLOSED || full.state != AJ3D_CLOSED
      || baseline.full.required_pages != known || baseline.clip.required_pages != known
      || full.full.required_pages != known || full.clip.required_pages != known
      || memcmp(baseline.full.certificate_leaf_bits, p->cert_bits, sizeof(p->cert_bits))
      || memcmp(full.full.certificate_leaf_bits, p->cert_bits, sizeof(p->cert_bits))
      || baseline.full.certificates != full.full.certificates
      || baseline.full.certificate_entries != full.full.certificate_entries
      || baseline.full.certificate_cross_matches != full.full.certificate_cross_matches) {
    goto done;
  }
  // Conservative parser/materialization reservation, as in the modern tail
  // helper. Internal parser work is not claimed to have been measured.
  const uint64_t parser_pages = (AK_PAGE_SIZE / 4 + 8) * total + 16;
  const uint64_t parser_refs = (AK_PAGE_SIZE / 4 + 4) * total + 16;
  if (!access_jet3_tail_take(&budget, 0, parser_pages + 2 * total,
                            parser_refs, parser_pages + 3 * total)) {
    outcome = ACCESS_JET3_TAIL_CAPPED;
    goto done;
  }
  if (!access_parse(whole, target, &parsed)
      || parsed.page_size != original.layout.page_size
      || parsed.version != original.layout.version || parsed.ace != original.layout.ace
      || parsed.encoding_key || parsed.encoded || parsed.unsupported_encoding
      || parsed.available_pages != total || parsed.required_pages != total
      || parsed.inferred_size != target || !parsed.used_pages
      || memcmp(parsed.used_pages, original.layout.used_pages, (size_t)total)) {
    goto done;
  }
  if (!XXH128_isEqual(p->view, validator_search_view(&parent_view))
      || !XXH128_isEqual(p->prefix_view, access_prefix_view(candidate))) {
    outcome = ACCESS_JET3_TAIL_UNAVAILABLE;
    goto done;
  }

  // No poll while the temporary snapshot is installed. The writer may suppress
  // duplicates or a killed family; returning from it is not a durability claim.
  BlockVector *parent_blockvector = candidate->b;
  BlockVector *hypothesis = NULL;
  const CarveInfoFlavor parent_flavor = candidate->flavor;
  const int32_t parent_needleidx = candidate->needleidx;
  const uint64_t parent_best = candidate->best_validates_to;
  char *parent_filetype = candidate->filetype;
  clone_blockvector(parent_blockvector, &hypothesis, false);
  candidate->b = hypothesis;
  resize_blockvector(hypothesis, total);
  for (uint64_t slot = 0; slot < total; slot++) {
    blockvector_set_apparent_blocknumber(hypothesis, slot, (int64_t)apparent[slot]);
  }
  blockvector_set_data_length(hypothesis, target);
  normalize_blockvector(hypothesis);
  inflate_blockvector(hypothesis);
  const uint8_t *actual_data = (const uint8_t *)blockvector_get_data_pointer(hypothesis);
  bool identical = actual_data && blockvector_get_num_blocks(hypothesis) == total
      && blockvector_get_data_length(hypothesis) == target
      && !memcmp(actual_data, whole, (size_t)target);
  for (uint64_t slot = 0; identical && slot < total; slot++) {
    const uint8_t *data = NULL;
    uint64_t current_apparent = 0;
    identical = access_jet3_actual(&parent_view, physical[slot], &current_apparent, &data)
        && current_apparent == apparent[slot]
        && blockvector_get_actual_blocknumber(hypothesis, slot) == (int64_t)physical[slot]
        && blockvector_get_apparent_blocknumber(hypothesis, slot) == (int64_t)apparent[slot]
        && !memcmp(data, whole + (size_t)slot * AK_PAGE_SIZE, AK_PAGE_SIZE);
  }
  if (identical && XXH128_isEqual(p->view, validator_search_view(&parent_view))
      && XXH128_isEqual(p->prefix_view, access_prefix_view(&parent_view))) {
    access_assign_candidate_profile(candidate, parsed.profile);
    if (target <= scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
      candidate->best_validates_to = target - 1;
      candidate->flavor = PROMISING;
      write_candidate(&candidate, true);
      attempted_publication = true;
      outcome = ACCESS_JET3_TAIL_PUBLICATION_ATTEMPTED;
    }
  }
  else {
    outcome = ACCESS_JET3_TAIL_INCOMPLETE;
  }
  free_blockvector(&candidate->b);
  candidate->b = parent_blockvector;
  candidate->flavor = parent_flavor;
  candidate->needleidx = parent_needleidx;
  candidate->filetype = parent_filetype;
  candidate->best_validates_to = parent_best;
done:
  {
    const AJ3DBudget spent = aj3d_spent(&before, &budget);
    // No other debit or poll occurs in this transaction. The local allowance
    // is initialized from these same lifetime counters and only decreases.
    if (!access_directed_charge(&state->pending, spent.evaluations,
                                 spent.copies, spent.pages, spent.references)) {
      outcome = ACCESS_JET3_TAIL_CAPPED;
    }
  }
  p->tail_outcome = outcome;
  aj3r_active = saved_leaf;
  aj3d_active_tap = saved_tap;
  access_layout_clear(&parsed);
  aj3d_original_clear(&original);
  free(whole);
  free(apparent);
  free(physical);
  return attempted_publication;
}

/* Paired Jet3 search using the existing decoder and full/fresh-clip proof. */
typedef struct {
  const CarveInfo *candidate;
  uint64_t blocks;
  uint64_t *copy_left;
  const uint64_t *map;
  uint32_t known, index, phase;
  uint64_t cached_block;
  bool sequential, cached, failed, unavailable, capped;
  uint8_t cache[4096];
} AccessJet3PairedRead;

typedef struct {
  uint64_t actual[ACCESS_JET3_LOCAL_CACHE_SLOTS];
  uint8_t validity[ACCESS_JET3_LOCAL_CACHE_SLOTS];
} AccessJet3PairedLocal;

static inline bool access_jet3_paired_candidate(const CarveInfo *candidate);
/* Select a conditional right-hand anchor from an authenticated whole leaf.
 * Earlier missing targets remain obligations of the full/fresh layout proof;
 * this projection alone never establishes a complete leaf or candidate. */
static inline bool access_jet3_last_target(AJ3EPrepared *p, AKBudget *budget);

static inline bool access_jet3_last_target(AJ3EPrepared *p, AKBudget *budget) {
  if (!p || !budget || !p->eligible || !p->leaf.anchor_eligible
      || !p->leaf.entry_count || p->leaf.entry_count > AK_MAX_ENTRIES
      || p->first_target < p->view.current_prefix_pages
      || p->first_target >= p->last_target
      || p->last_target >= p->view.allocation_pages) {
    return false;
  }
  const uint32_t count = p->leaf.entry_count;
  if (budget->reference_tests_left < 2 * count) {
    p->leaf.result.unknown_reasons |= AK_U_BUDGET;
    return false;
  }
  budget->reference_tests_left -= 2 * count;
  uint32_t missing = 0, retained = 0;
  for (uint32_t n = 0; n < count; n++) {
    const AJ3REntry *e = &p->leaf.entries[n];
    if (e->target >= p->view.current_prefix_pages) {
      if (e->target < p->first_target || e->target > p->last_target) {
        return false;
      }
      if (e->target == p->last_target) {
        missing++;
      }
    }
  }
  if (!missing || missing >= p->missing_references) {
    return false;
  }
  for (uint32_t n = 0; n < count; n++) {
    const AJ3REntry entry = p->leaf.entries[n];
    if (entry.target < p->view.current_prefix_pages || entry.target == p->last_target) {
      p->leaf.entries[retained++] = entry;
    }
  }
  p->leaf.entry_count = retained;
  p->first_target = p->last_target;
  p->missing_references = missing;
  return true;
}

static inline bool access_jet3_paired_charge_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    uint64_t pairs, uint64_t copies, uint64_t pages, uint64_t references);
static inline bool access_jet3_paired_mincut_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read);
static inline bool access_jet3_paired_bridge_local_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read,
    const AccessJet3Map *map, AccessJet3PairedLocal *cache);
static inline bool access_jet3_paired_trial_map_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    const AJ3DOriginal *original, AccessJet3PairedRead *read, const AccessJet3Map *map,
    uint64_t *actual_map);
static inline AccessRecoveryResult access_jet3_paired_select_scope(CarveInfo *candidate,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, AccessLookaheadChoice *choice);
static inline AccessRecoveryResult access_jet3_paired_search_scope(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, bool split_last, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice);
static inline bool access_jet3_paired_publish_prefix_scope(CarveInfo *candidate,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, const AccessLookaheadChoice *choice);
static inline bool access_jet3_paired_write_adjacent_tail_scope(CarveInfo *candidate,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, const AccessLookaheadChoice *choice);

static inline bool access_jet3_paired_charge(AccessCarveState *state,
    uint64_t pairs, uint64_t copies, uint64_t pages, uint64_t references);
static inline bool access_jet3_paired_locate(const CarveInfo *candidate,
    uint64_t actual, uint64_t *apparent, const uint8_t **bytes, bool *unreadable);
static inline void access_jet3_paired_reader(AccessJet3PairedRead *r,
    uint64_t *copy_left, const uint64_t *map, uint32_t known);
static inline size_t access_jet3_paired_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]);
static inline AccessJet3Map access_jet3_paired_best(const AccessJet3PairedProgress *p);
static inline void access_jet3_paired_note(AccessJet3PairedProgress *p,
    const AccessJet3Map *map, const uint64_t *bits);
static inline void access_jet3_paired_next_leaf(AccessJet3PairedProgress *p);
static inline void access_jet3_paired_next_anchor(AccessJet3PairedProgress *p);
static inline void access_jet3_paired_next_bridge(AccessJet3PairedProgress *p);
static inline bool access_jet3_paired_mincut(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read);
static inline bool access_jet3_paired_bridge_local(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read,
    const AccessJet3Map *map, AccessJet3PairedLocal *cache);
static inline bool access_jet3_paired_trial_map(AccessCarveState *state,
    const AJ3DOriginal *original, AccessJet3PairedRead *read, const AccessJet3Map *map,
    uint64_t *actual_map);
static inline bool access_jet3_paired_available(const CarveInfo *candidate,
    const AccessJet3PairedProgress *p, const AccessJet3Map *map,
    AccessLookaheadChoice *choice);
static inline AccessRecoveryResult access_jet3_paired_select(CarveInfo *candidate,
    AccessCarveState *state, AccessLookaheadChoice *choice);
static inline bool access_jet3_paired_choice_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice);
static inline AccessRecoveryResult access_jet3_paired_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice);

static inline bool access_jet3_paired_candidate(const CarveInfo *candidate) {
  if (!candidate || !candidate->b || scalpel_state.blocksize != 4096
      || blockvector_get_data_length(candidate->b) < 4096) {
    return false;
  }
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  AccessLayout header = {0};
  return data && access_header_parse(data, blockvector_get_data_length(candidate->b), &header)
      && header.version == 0 && header.page_size == AK_PAGE_SIZE && !header.ace
      && !header.encoded && !header.encoding_key && !header.unsupported_encoding;
}

static inline bool access_jet3_paired_charge_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    uint64_t pairs, uint64_t copies, uint64_t pages, uint64_t references) {
  AccessPendingProgress *l = lifetime;
  if (!access_pending_state_valid(l, 4096)
      || pairs > ACCESS_PENDING_PAIR_LIMIT - l->pairs
      || copies > ACCESS_PENDING_COPY_LIMIT - l->copies
      || pages > ACCESS_PENDING_PAGE_LIMIT - l->pages
      || references > ACCESS_PENDING_REFERENCE_LIMIT - l->references) {
    p->flags |= ACCESS_JET3_PAIRED_CAPPED;
    return false;
  }
  l->pairs += pairs; l->copies += copies; l->pages += pages; l->references += references;
  p->scope_pairs += pairs; p->scope_copies += copies;
  p->scope_pages += pages; p->scope_references += references;
  return true;
}

static inline bool access_jet3_paired_charge(AccessCarveState *state,
    uint64_t pairs, uint64_t copies, uint64_t pages, uint64_t references) {
  if (!state) {
    return false;
  }
  return access_jet3_paired_charge_scope(&state->pending, &state->jet3_paired, pairs, copies, pages, references);
}

static inline bool access_jet3_paired_locate(const CarveInfo *candidate,
    uint64_t actual, uint64_t *apparent, const uint8_t **bytes, bool *unreadable) {
  *unreadable = false;
  if (!candidate || !candidate->b || scalpel_state.blocksize != 4096
      || actual >= filemirror_filesize(scalpel_state.filemirror) / 4096
      || actual > INT64_MAX
      || filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)actual)) {
    return false;
  }
  const int64_t a = filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual);
  if (a < 0 || (uint64_t)a >= filemirror_apparent_blocks(scalpel_state.filemirror)
      || filemirror_actual_blocknumber(scalpel_state.filemirror, a) != (int64_t)actual) {
    return false;
  }
  uint64_t available = 0;
  const uint8_t *data = (const uint8_t *)filemirror_actual_block_data_pointer(
      scalpel_state.filemirror, (int64_t)actual, &available);
  if (!data || available < 4096) {
    *unreadable = true;
    return false;
  }
  *apparent = (uint64_t)a; *bytes = data;
  return true;
}

static inline void access_jet3_paired_reader(AccessJet3PairedRead *r,
    uint64_t *copy_left, const uint64_t *map, uint32_t known) {
  r->copy_left = copy_left; r->map = map; r->known = known;
  r->index = r->phase = 0;
  r->sequential = map != NULL; r->cached = false;
  r->failed = r->unavailable = r->capped = false;
}

/* The caller/helper pays its logical slice. Each whole4K scratch fill pays two
 * EXTRA copy units from that SAME allowance, never a separate stale ledger. */
static inline size_t access_jet3_paired_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]) {
  AccessJet3PairedRead *r = opaque;
  if (!r || !page || r->failed || r->unavailable || r->capped) {
    return 0;
  }
  if (r->sequential) {
    if (r->phase == 0 && r->index == r->known) {
      r->phase = 1; r->index = 0; r->cached = false;
    }
    if (r->index >= r->known || actual != r->map[r->index]
        || (actual & 1) != (r->index & 1)) {
      r->failed = true;
      return 0;
    }
  }
  uint64_t apparent = 0;
  const uint8_t *data = NULL;
  bool unreadable = false;
  if (actual / 2 >= r->blocks
      || !access_jet3_paired_locate(r->candidate, actual / 2, &apparent, &data, &unreadable)) {
    r->failed |= unreadable; r->unavailable |= !unreadable;
    return 0;
  }
  if (!r->sequential || !(r->index & 1)) {
    if (r->copy_left) {
      if (*r->copy_left < 2) {
        r->capped = true;
        return 0;
      }
      *r->copy_left -= 2;
    }
    memcpy(r->cache, data, 4096);
    r->cached_block = actual / 2; r->cached = true;
  }
  if (!r->cached || r->cached_block != actual / 2) {
    r->failed = true;
    return 0;
  }
  memcpy(page, r->cache + (actual & 1) * AK_PAGE_SIZE, AK_PAGE_SIZE);
  if (r->sequential) {
    r->index++;
  }
  return AK_PAGE_SIZE;
}

static inline AccessJet3Map access_jet3_paired_best(const AccessJet3PairedProgress *p) {
  const AccessJet3Map map = {2 * p->prefix_blocks, p->best_leaf_page,
    p->best_anchor_target_page, 2 * p->best_anchor_source_block + (p->best_anchor_target_page & 1),
    p->best_cut_page, 2 * p->best_bridge_block, p->best_trial_pages, p->best_pages};
  return map;
}

static inline void access_jet3_paired_note(AccessJet3PairedProgress *p,
    const AccessJet3Map *map, const uint64_t *bits) {
  if (p->flags & ACCESS_JET3_PAIRED_BEST) {
    const AccessJet3Map old = access_jet3_paired_best(p);
    const int relation = access_jet3_compare(&old, p->cert_bits, map, bits);
    if (relation == -2) {
      p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
    }
    if (relation == -1) {
      p->flags |= ACCESS_JET3_PAIRED_AMBIGUOUS;
    }
    if (relation <= 0) {
      return;
    }
  }
  p->best_leaf_page = map->leaf;
  p->best_anchor_target_page = map->anchor_target;
  p->best_anchor_source_block = map->anchor_source / 2;
  p->best_cut_page = map->cut; p->best_bridge_block = map->bridge / 2;
  p->best_trial_pages = map->trial_extent; p->best_pages = map->extent;
  memcpy(p->cert_bits, bits, sizeof(p->cert_bits));
  p->flags |= ACCESS_JET3_PAIRED_BEST;
}

static inline void access_jet3_paired_next_leaf(AccessJet3PairedProgress *p) {
  p->next_leaf_page++;
  p->anchor_source_block = p->anchor_target_page = p->extent_pages = 0;
  p->minimum_cut_page = p->next_cut_page = p->bridge_source_block = 0;
  p->anchor_filtered_raw = p->anchor_pair_base = 0;
  p->flags &= ~(ACCESS_JET3_PAIRED_LEAF_READY | ACCESS_JET3_PAIRED_ACTIVE);
  if (p->next_leaf_page == 2 * p->prefix_blocks) {
    p->flags |= ACCESS_JET3_PAIRED_FINISHED;
  }
}

static inline void access_jet3_paired_next_anchor(AccessJet3PairedProgress *p) {
  p->anchor_source_block++;
  p->minimum_cut_page = p->next_cut_page = p->bridge_source_block = 0;
  p->anchor_filtered_raw = p->anchor_pair_base = 0;
  p->flags &= ~ACCESS_JET3_PAIRED_ACTIVE;
  if (p->anchor_source_block == p->image_blocks) {
    access_jet3_paired_next_leaf(p);
  }
}

static inline void access_jet3_paired_next_bridge(AccessJet3PairedProgress *p) {
  if (p->next_cut_page == 2 * p->prefix_blocks || ++p->bridge_source_block == p->image_blocks) {
    p->bridge_source_block = 0; p->next_cut_page += 2;
    if (p->next_cut_page > p->anchor_target_page) {
      access_jet3_paired_next_anchor(p);
    }
  }
}

static inline bool access_jet3_paired_mincut_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read) {
  const uint64_t prefix = 2 * p->prefix_blocks;
  const uint64_t source = 2 * p->anchor_source_block + (p->anchor_target_page & 1);
  uint64_t minimum = prefix;
  uint8_t scratch[AK_PAGE_SIZE];
  for (uint64_t j = prefix; j < p->extent_pages; j++) {
    if (!access_jet3_paired_charge_scope(lifetime, p, 0, 0, 1, 0)) {
      return false;
    }
    uint64_t actual = 0, apparent = 0;
    const uint8_t *data = NULL;
    bool unreadable = false;
    bool usable = access_jet3_project(source, p->anchor_target_page, j, &actual)
        && actual / 2 < read->blocks
        && access_jet3_paired_locate(read->candidate, actual / 2, &apparent, &data, &unreadable);
    if (unreadable) {
      p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      return false;
    }
    for (uint64_t n = 0; usable && n < prefix; n += 2) {
      usable = original->map[n] / 2 != actual / 2;
    }
    bool bad = !usable;
    if (usable && original->layout.used_pages[j]) {
      if (!access_jet3_paired_charge_scope(lifetime, p, 0, 4, 0, 0)) {
        return false;
      }
      access_jet3_paired_reader(read, NULL, NULL, 0); // Four copy units prepaid.
      if (access_jet3_paired_read(read, actual, scratch_view + (size_t)j * AK_PAGE_SIZE) != AK_PAGE_SIZE
          || !access_copy_page(scratch_view, (j + 1) * AK_PAGE_SIZE,
                               &original->layout, (uint32_t)j, scratch)) {
        p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
        return false;
      }
      bad = !access_page_valid(scratch, &original->layout);
    }
    if (bad) {
      minimum = ((j + 2) / 2) * 2;
    }
  }
  uint64_t skipped = 0;
  for (uint64_t cut = prefix; cut <= p->anchor_target_page && cut < minimum; cut += 2) {
    const uint64_t count = cut == prefix ? 1 : p->image_blocks;
    if (count > UINT64_MAX - skipped) {
      p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      return false;
    }
    skipped += count;
  }
  if (skipped > UINT64_MAX - p->skipped_raw) {
    p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
    return false;
  }
  p->skipped_raw += skipped;
  p->minimum_cut_page = minimum;
  return minimum <= p->anchor_target_page;
}

static inline bool access_jet3_paired_mincut(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read) {
  if (!state) {
    return false;
  }
  return access_jet3_paired_mincut_scope(&state->pending, &state->jet3_paired, original, scratch_view, read);
}

static inline bool access_jet3_paired_bridge_local_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read,
    const AccessJet3Map *map, AccessJet3PairedLocal *cache) {
  for (uint64_t j = map->prefix; j < map->cut; j++) {
    if (!access_jet3_paired_charge_scope(lifetime, p, 0, 0, 1, 0)) {
      return false;
    }
    if (!original->layout.used_pages[j]) {
      continue;
    }
    uint64_t actual = 0, apparent = 0;
    const uint8_t *data = NULL;
    bool unreadable = false;
    if (!access_jet3_map_slot(map, j, &actual) || actual / 2 >= read->blocks
        || !access_jet3_paired_locate(read->candidate, actual / 2, &apparent, &data, &unreadable)) {
      if (unreadable) {
        p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      }
      return false;
    }
    const uint32_t slot = (uint32_t)(actual % ACCESS_JET3_LOCAL_CACHE_SLOTS);
    if (cache->validity[slot] != ACCESS_JET3_LOCAL_EMPTY && cache->actual[slot] == actual) {
      if (cache->validity[slot] == ACCESS_JET3_LOCAL_BAD) {
        return false;
      }
      continue;
    }
    if (!access_jet3_paired_charge_scope(lifetime, p, 0, 4, 1, 0)) {
      return false;
    }
    uint8_t scratch[AK_PAGE_SIZE];
    access_jet3_paired_reader(read, NULL, NULL, 0);
    if (access_jet3_paired_read(read, actual, scratch_view + (size_t)j * AK_PAGE_SIZE) != AK_PAGE_SIZE
        || !access_copy_page(scratch_view, (j + 1) * AK_PAGE_SIZE,
                             &original->layout, (uint32_t)j, scratch)) {
      p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      return false;
    }
    const bool valid = access_page_valid(scratch, &original->layout);
    cache->actual[slot] = actual;
    cache->validity[slot] = valid ? ACCESS_JET3_LOCAL_VALID : ACCESS_JET3_LOCAL_BAD;
    if (!valid) {
      return false;
    }
  }
  return true;
}

static inline bool access_jet3_paired_bridge_local(AccessCarveState *state,
    const AJ3DOriginal *original, uint8_t *scratch_view, AccessJet3PairedRead *read,
    const AccessJet3Map *map, AccessJet3PairedLocal *cache) {
  if (!state) {
    return false;
  }
  return access_jet3_paired_bridge_local_scope(&state->pending, &state->jet3_paired, original, scratch_view, read, map, cache);
}

static inline bool access_jet3_paired_trial_map_scope(AccessPendingProgress *lifetime, AccessJet3PairedProgress *p,
    const AJ3DOriginal *original, AccessJet3PairedRead *read, const AccessJet3Map *map,
    uint64_t *actual_map) {
  memcpy(actual_map, original->map, (size_t)map->prefix * sizeof(*actual_map));
  AccessJet3Map backing = *map;
  backing.extent = ((map->trial_extent + 1) / 2) * 2;
  uint64_t first[2] = {0, 0}, first_apparent[2] = {0, 0};
  for (uint64_t j = map->prefix; j < backing.extent; j += 2) {
    if (!access_jet3_paired_charge_scope(lifetime, p, 0, 0, 2, 0)) {
      return false;
    }
    uint64_t actual = 0, apparent = 0;
    const uint8_t *data = NULL;
    bool unreadable = false;
    if (!access_jet3_map_slot(&backing, j, &actual) || (actual & 1)
        || !access_jet3_paired_locate(read->candidate, actual / 2, &apparent, &data, &unreadable)) {
      if (unreadable) {
        p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      }
      return false;
    }
    const uint32_t part = j < map->cut ? 0 : 1;
    const uint64_t offset = (j - (part ? map->cut : map->prefix)) / 2;
    if (!offset) {
      first[part] = actual / 2; first_apparent[part] = apparent;
    }
    else if (actual / 2 != first[part] + offset || apparent != first_apparent[part] + offset) {
      return false;
    }
    for (uint64_t old = 0; old < j; old += 2) {
      if (actual_map[old] / 2 == actual / 2) {
        return false;
      }
    }
    actual_map[j] = actual; actual_map[j + 1] = actual + 1;
  }
  return true;
}

static inline bool access_jet3_paired_trial_map(AccessCarveState *state,
    const AJ3DOriginal *original, AccessJet3PairedRead *read, const AccessJet3Map *map,
    uint64_t *actual_map) {
  if (!state) {
    return false;
  }
  return access_jet3_paired_trial_map_scope(&state->pending, &state->jet3_paired, original, read, map, actual_map);
}

static inline bool access_jet3_paired_available(const CarveInfo *candidate,
    const AccessJet3PairedProgress *p, const AccessJet3Map *map,
    AccessLookaheadChoice *choice) {
  if (!candidate || !candidate->b || scalpel_state.blocksize != 4096
      || blockvector_get_num_blocks(candidate->b) != p->prefix_blocks
      || blockvector_get_data_length(candidate->b) != p->prefix_blocks * 4096) {
    return false;
  }
  AccessJet3Map backing = *map;
  backing.extent = ((map->extent + 1) / 2) * 2;
  AccessLookaheadChoice c = {0, (map->cut - map->prefix) / 2, 0,
                            backing.extent / 2 - p->prefix_blocks};
  uint64_t actual_first[2] = {0, 0};
  for (uint64_t j = map->prefix; j < backing.extent; j += 2) {
    uint64_t actual = 0, apparent = 0;
    const uint8_t *data = NULL;
    bool unreadable = false;
    if (!access_jet3_map_slot(&backing, j, &actual) || (actual & 1)
        || !access_jet3_paired_locate(candidate, actual / 2, &apparent, &data, &unreadable)) {
      return false;
    }
    const bool right = j >= map->cut;
    const uint64_t offset = (j - (right ? map->cut : map->prefix)) / 2;
    uint64_t *start = right ? &c.second : &c.source;
    if (!offset) {
      *start = apparent; actual_first[right] = actual / 2;
    }
    else if (apparent != *start + offset || actual / 2 != actual_first[right] + offset) {
      return false;
    }
    for (uint64_t k = 0; k < p->prefix_blocks; k++) {
      if (blockvector_get_actual_blocknumber(candidate->b, k) == (int64_t)(actual / 2)) {
        return false;
      }
    }
  }
  if (c.split && c.split < c.run) {
    const uint64_t right = c.run - c.split;
    if (actual_first[0] <= actual_first[1] ? actual_first[1] - actual_first[0] < c.split
                                         : actual_first[0] - actual_first[1] < right) {
      return false;
    }
  }
  *choice = c;
  return true;
}

static inline AccessRecoveryResult access_jet3_paired_select_scope(CarveInfo *candidate,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, AccessLookaheadChoice *choice) {
  if (!candidate || !access_jet3_paired_state_valid(p, lifetime, 4096)
      || !access_jet3_paired_context_valid(p, &state->pending)
      || p->flags != (ACCESS_JET3_PAIRED_STARTED | ACCESS_JET3_PAIRED_FINISHED | ACCESS_JET3_PAIRED_BEST)
      || (state->pending.flags & ACCESS_PENDING_AMBIGUOUS)
      || !XXH128_isEqual(p->view, validator_search_view(candidate))
      || !XXH128_isEqual(p->prefix_view, access_prefix_view(candidate))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const AccessJet3Map map = access_jet3_paired_best(p);
  return access_jet3_paired_available(candidate, p, &map, choice)
      ? ACCESS_RECOVERY_MATCH : ACCESS_RECOVERY_NO_MATCH;
}

static inline AccessRecoveryResult access_jet3_paired_select(CarveInfo *candidate,
    AccessCarveState *state, AccessLookaheadChoice *choice) {
  if (!state) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  return access_jet3_paired_select_scope(candidate, state, &state->pending, &state->jet3_paired, choice);
}

static inline bool access_jet3_paired_choice_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice) {
  if (!access_jet3_paired_candidate(candidate) || !choice || !choice->run
      || choice->split > choice->run || choice->run > AK_MAX_PAGE_TESTS/2) {
    return false;
  }
  uint64_t first[2] = {0, 0};
  for (uint64_t k = 0; k < choice->run; k++) {
    const bool right = k >= choice->split;
    const uint64_t offset = k - (right ? choice->split : 0);
    const uint64_t start = right ? choice->second : choice->source;
    if (start > INT64_MAX || offset > (uint64_t)INT64_MAX-start
        || start+offset >= filemirror_apparent_blocks(scalpel_state.filemirror)) {
      return false;
    }
    const int64_t actual = filemirror_actual_blocknumber(scalpel_state.filemirror, (int64_t)(start+offset));
    uint64_t apparent = 0;
    const uint8_t *data = NULL;
    bool unreadable = false;
    if (actual < 0 || !access_jet3_paired_locate(candidate, (uint64_t)actual,
                                                &apparent, &data, &unreadable)
        || apparent != start+offset) {
      return false;
    }
    if (!offset) {
      first[right] = (uint64_t)actual;
    }
    else if ((uint64_t)actual != first[right]+offset) {
      return false;
    }
    for (uint64_t old = 0; old < blockvector_get_num_blocks(candidate->b); old++) {
      if (blockvector_get_actual_blocknumber(candidate->b, old) == actual) {
        return false;
      }
    }
  }
  const uint64_t right = choice->run-choice->split;
  return !choice->split || !right || (first[0] <= first[1]
      ? first[1]-first[0] >= choice->split : first[0]-first[1] >= right);
}

static inline AccessRecoveryResult access_jet3_paired_search_scope(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, bool split_last, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice) {
  if (!work || !candidate || !*candidate || !(*candidate)->b || !state || !iterations
      || !choice || scalpel_state.blocksize != 4096 || blocks < 2 || blocks >= 2048
      || target % AK_PAGE_SIZE || target / AK_PAGE_SIZE > AK_MAX_PAGE_TESTS
      || target / AK_PAGE_SIZE <= 2 * blocks || total != (target / AK_PAGE_SIZE + 1) / 2
      || target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || blockvector_get_num_blocks((*candidate)->b) != blocks
      || blockvector_get_data_length((*candidate)->b) != blocks * 4096
      || !access_pending_state_valid(&state->pending, 4096)
      || !access_pending_state_valid(lifetime, 4096)
      || (state->pending.flags & ACCESS_PENDING_AMBIGUOUS)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t pages = target / AK_PAGE_SIZE, prefix_pages = 2 * blocks;
  const AccessPendingProgress *pending = lifetime;
  const AccessPendingProgress *context = &state->pending;
  if ((context->flags & ACCESS_PENDING_STARTED)
      && (context->prefix_blocks != blocks || context->total_blocks != total
          || context->target_length != target || (pages & 1)
          || !(context->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED | ACCESS_PENDING_INELIGIBLE)))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint8_t *live = (const uint8_t *)blockvector_get_data_pointer((*candidate)->b);
  AccessLayout header = {0};
  if (!live || !access_header_parse(live, blocks * 4096, &header)
      || header.version != 0 || header.page_size != AK_PAGE_SIZE || header.ace
      || header.encoded || header.encoding_key || header.unsupported_encoding) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t physical = filemirror_filesize(scalpel_state.filemirror) / 4096;
  if (physical < total || physical > INT64_MAX / 4096) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const XXH128_hash_t view = validator_search_view(*candidate);
  const XXH128_hash_t prefix_view = access_prefix_view(*candidate);
  if ((p->flags & ACCESS_JET3_PAIRED_STARTED)
      && (p->prefix_blocks != blocks || p->target_pages != pages || p->target_bytes != target
          || p->image_blocks != physical || !XXH128_isEqual(p->view, view)
          || !XXH128_isEqual(p->prefix_view, prefix_view))) {
    access_jet3_paired_reset(p);
  }
  if (!(p->flags & ACCESS_JET3_PAIRED_STARTED)) {
    p->policy = ACCESS_JET3_PAIRED_POLICY; p->view = view; p->prefix_view = prefix_view;
    p->block_bytes = 4096; p->page_bytes = AK_PAGE_SIZE; p->image_blocks = physical;
    p->prefix_blocks = blocks; p->target_pages = pages; p->target_bytes = target;
    p->next_leaf_page = 2; p->flags = ACCESS_JET3_PAIRED_STARTED;
  }
  if (!access_jet3_paired_state_valid(p, lifetime, 4096)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (p->flags & (ACCESS_JET3_PAIRED_FINISHED | ACCESS_JET3_PAIRED_CAPPED | ACCESS_JET3_PAIRED_INCOMPLETE)) {
    return access_jet3_paired_select_scope(*candidate, state, lifetime, p, choice);
  }
  uint8_t *prefix = malloc((size_t)blocks * 4096);
  check_memory_allocation(prefix, __LINE__, __FILE__, "Paired Jet3 original prefix");
  uint8_t *scratch_view = malloc((size_t)target);
  check_memory_allocation(scratch_view, __LINE__, __FILE__, "Paired Jet3 local scratch");
  uint64_t *prefix_map = malloc((size_t)prefix_pages * sizeof(*prefix_map));
  check_memory_allocation(prefix_map, __LINE__, __FILE__, "Paired Jet3 original map");
  uint64_t *trial_map = malloc((size_t)total * 2 * sizeof(*trial_map));
  check_memory_allocation(trial_map, __LINE__, __FILE__, "Paired Jet3 trial map");
  AJ3EPrepared *roster = malloc(sizeof(*roster));
  check_memory_allocation(roster, __LINE__, __FILE__, "Paired Jet3 original roster");
  AJ3DOriginal original = {0};
  AccessJet3PairedLocal cache = {0};
  AccessJet3PairedRead read = {0}; read.candidate = *candidate; read.blocks = physical;
  AccessRecoveryResult result = ACCESS_RECOVERY_NO_MATCH;
  AJ3RLeaf *saved_leaf = aj3r_active; AJ3DTap *saved_tap = aj3d_active_tap;
  aj3r_active = NULL; aj3d_active_tap = NULL;
  if (!access_jet3_paired_charge_scope(lifetime, p, 0, prefix_pages, prefix_pages, 0)) {
    goto owned_done;
  }
  for (uint64_t b = 0; b < blocks; b++) {
    const int64_t actual = blockvector_get_actual_blocknumber((*candidate)->b, b);
    uint64_t apparent = 0; const uint8_t *data = NULL; bool unreadable = false;
    if (actual < 0 || !access_jet3_paired_locate(*candidate, (uint64_t)actual, &apparent, &data, &unreadable)
        || blockvector_get_apparent_blocknumber((*candidate)->b, b) != (int64_t)apparent) {
      p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      goto owned_done;
    }
    memcpy(prefix + (size_t)b * 4096, data, 4096);
    prefix_map[2*b] = 2*(uint64_t)actual; prefix_map[2*b+1] = 2*(uint64_t)actual+1;
  }
  if (memcmp(prefix, live, (size_t)blocks * 4096)) {
    p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
    goto owned_done;
  }
  {
    AJ3DBudget budget = {0, ACCESS_PENDING_PAGE_LIMIT - pending->pages,
      ACCESS_PENDING_REFERENCE_LIMIT - pending->references, ACCESS_PENDING_COPY_LIMIT - pending->copies};
    const AJ3DBudget before = budget;
    const bool initialized = aj3d_original_init(prefix, (uint32_t)prefix_pages, (uint32_t)pages,
        prefix_map, 2*physical, &budget, &original);
    const AJ3DBudget spent = aj3d_spent(&before, &budget);
    (void)access_jet3_paired_charge_scope(lifetime, p, spent.evaluations, spent.copies, spent.pages, spent.references);
    if (!initialized) {
      p->flags |= original.reasons & AJ3D_CAP ? ACCESS_JET3_PAIRED_CAPPED : ACCESS_JET3_PAIRED_INCOMPLETE;
      goto owned_done;
    }
  }
  uint64_t loaded_leaf = UINT64_MAX;
  while (!(p->flags & (ACCESS_JET3_PAIRED_FINISHED | ACCESS_JET3_PAIRED_CAPPED | ACCESS_JET3_PAIRED_INCOMPLETE))) {
    if (loaded_leaf != p->next_leaf_page) {
      if (!access_jet3_paired_charge_scope(lifetime, p, 0, 0, 1, 0)) {
        break;
      }
      const bool was_ready = (p->flags & ACCESS_JET3_PAIRED_LEAF_READY) != 0;
      const AKView known = {prefix, (size_t)blocks*4096, AK_PAGE_SIZE, 0, 0, false,
        (uint32_t)prefix_pages, original.layout.used_pages, (uint32_t)pages, (uint32_t)pages, true};
      const uint32_t page_allowance = access_pending_allowance(ACCESS_PENDING_PAGE_LIMIT, pending->pages, AK_MAX_PAGE_TESTS);
      const uint32_t ref_allowance = access_pending_allowance(ACCESS_PENDING_REFERENCE_LIMIT, pending->references, AK_MAX_REFERENCE_TESTS);
      AKBudget budget = {page_allowance, ref_allowance};
      bool eligible = aj3e_prepare(&known, &original.layout, prefix_map, (size_t)prefix_pages,
          2*physical, (uint32_t)p->next_leaf_page, &budget, roster);
      if (eligible && split_last) {
        eligible = access_jet3_last_target(roster, &budget);
      }
      (void)access_jet3_paired_charge_scope(lifetime, p, 0, 0, page_allowance-budget.page_tests_left,
                                    ref_allowance-budget.reference_tests_left);
      if (roster->leaf.result.unknown_reasons & AK_U_BUDGET) {
        p->flags |= ACCESS_JET3_PAIRED_CAPPED; break;
      }
      if (roster->leaf.observer_error || (!eligible && was_ready)) {
        p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE; break;
      }
      if (!eligible) {
        access_jet3_paired_next_leaf(p); goto poll;
      }
      if (was_ready && (p->anchor_target_page != roster->first_target
                        || p->extent_pages != (uint64_t)roster->last_target+1)) {
        p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE; break;
      }
      p->anchor_target_page = roster->first_target; p->extent_pages = (uint64_t)roster->last_target+1;
      p->flags |= ACCESS_JET3_PAIRED_LEAF_READY; loaded_leaf = p->next_leaf_page;
    }
    if (!(p->flags & ACCESS_JET3_PAIRED_ACTIVE)) {
      if (!access_jet3_paired_charge_scope(lifetime, p, 1, 0, 0, 0)) {
        break;
      }
      AJ3EBudget budget = {1, ACCESS_PENDING_PAGE_LIMIT-pending->pages,
        ACCESS_PENDING_REFERENCE_LIMIT-pending->references, ACCESS_PENDING_COPY_LIMIT-pending->copies};
      const AJ3EBudget before = budget;
      AJ3EResult checked;
      access_jet3_paired_reader(&read, &budget.copies, NULL, 0);
      aj3e_evaluate(roster, 2*p->anchor_source_block+(p->anchor_target_page&1),
                    access_jet3_paired_read, &read, &budget, &checked);
      (void)access_jet3_paired_charge_scope(lifetime, p, 0, before.copies-budget.copies,
                                    before.pages-budget.pages, before.references-budget.references);
      if (checked.capped || read.capped) {
        p->flags |= ACCESS_JET3_PAIRED_CAPPED;
      }
      if (read.failed) {
        p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      }
      if (checked.state == AJ3E_UNKNOWN && !read.unavailable && !read.capped) {
        p->unknown_sources++; p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
      }
      if (p->flags & (ACCESS_JET3_PAIRED_CAPPED | ACCESS_JET3_PAIRED_INCOMPLETE)) {
        break;
      }
      bool supported = checked.state == AJ3E_SUPPORTED;
      if (supported) {
        supported = access_jet3_paired_mincut_scope(lifetime, p, &original, scratch_view, &read);
      }
      if (p->flags & (ACCESS_JET3_PAIRED_CAPPED | ACCESS_JET3_PAIRED_INCOMPLETE)) {
        break;
      }
      if (supported) {
        p->next_cut_page = p->minimum_cut_page; p->bridge_source_block = 0;
        p->anchor_filtered_raw = 0; p->anchor_pair_base = p->scope_pairs;
        p->flags |= ACCESS_JET3_PAIRED_ACTIVE;
      }
      else {
        access_jet3_paired_next_anchor(p);
      }
      goto poll;
    }
    {
      AccessJet3Map map = {prefix_pages, p->next_leaf_page, p->anchor_target_page,
        2*p->anchor_source_block+(p->anchor_target_page&1), p->next_cut_page,
        2*p->bridge_source_block, p->extent_pages, p->extent_pages};
      if (!access_jet3_paired_bridge_local_scope(lifetime, p, &original, scratch_view, &read, &map, &cache)) {
        if (!(p->flags & (ACCESS_JET3_PAIRED_CAPPED | ACCESS_JET3_PAIRED_INCOMPLETE))) {
          if (p->filtered_raw == UINT64_MAX || p->anchor_filtered_raw == UINT64_MAX) {
            p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
          }
          else {
            p->filtered_raw++; p->anchor_filtered_raw++;
          }
        }
      }
      else if (access_jet3_paired_charge_scope(lifetime, p, 1, 0, 0, 0)
          && access_jet3_paired_trial_map_scope(lifetime, p, &original, &read, &map, trial_map)) {
        AJ3DBudget budget = {ACCESS_PENDING_PAIR_LIMIT-pending->pairs+1,
          ACCESS_PENDING_PAGE_LIMIT-pending->pages, ACCESS_PENDING_REFERENCE_LIMIT-pending->references,
          ACCESS_PENDING_COPY_LIMIT-pending->copies};
        const AJ3DBudget before = budget;
        AJ3DResult checked;
        access_jet3_paired_reader(&read, &budget.copies, trial_map, (uint32_t)map.trial_extent);
        aj3d_prove(&original, trial_map, (uint32_t)map.trial_extent, (uint32_t)map.leaf,
                  access_jet3_paired_read, &read, &budget, NULL, NULL, &checked);
        const AJ3DBudget spent = aj3d_spent(&before, &budget);
        (void)access_jet3_paired_charge_scope(lifetime, p, spent.evaluations ? spent.evaluations-1 : 0,
                                      spent.copies, spent.pages, spent.references);
        if ((checked.reasons & AJ3D_CAP) || read.capped) {
          p->flags |= ACCESS_JET3_PAIRED_CAPPED;
        }
        const uint32_t context_bad = ACCESS_PENDING_INPUT | ACCESS_PENDING_UNSUPPORTED | ACCESS_PENDING_MAP;
        const uint32_t keys_bad = AK_U_VIEW | AK_U_ALLOCATION;
        const bool incomplete_full = checked.full.materialized_pages == map.trial_extent
            && (!checked.full.structure.complete_known_scan || !checked.full.numeric_complete);
        const bool incomplete_clip = checked.clip_attempted && checked.clip.known_pages
            && checked.clip.materialized_pages == checked.clip.known_pages
            && (!checked.clip.structure.complete_known_scan || !checked.clip.numeric_complete);
        if (read.failed || read.unavailable
            || (checked.reasons & (AJ3D_INPUT | AJ3D_MAP | AJ3D_READ | AJ3D_PREFIX_CHANGED
                | AJ3D_CERTIFICATE | AJ3D_FRESH_CHANGED | AJ3D_SINK))
            || ((checked.full.structure.reasons | checked.clip.structure.reasons) & context_bad)
            || ((checked.full.keys.unknown_reasons | checked.clip.keys.unknown_reasons) & keys_bad)
            || incomplete_full || incomplete_clip) {
          p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
        }
        if (checked.state == AJ3D_CLOSED
            && !(p->flags & (ACCESS_JET3_PAIRED_CAPPED | ACCESS_JET3_PAIRED_INCOMPLETE))) {
          map.extent = checked.clip.required_pages;
          if (map.extent <= map.cut || map.extent > map.trial_extent) {
            p->flags |= ACCESS_JET3_PAIRED_INCOMPLETE;
          }
          else if (access_jet3_paired_charge_scope(lifetime, p, 0, 0, 2*((map.extent+1)/2)-prefix_pages, 0)) {
            access_jet3_paired_note(p, &map, checked.clip.certificate_leaf_bits);
          }
        }
      }
    }
    if (p->flags & (ACCESS_JET3_PAIRED_CAPPED | ACCESS_JET3_PAIRED_INCOMPLETE)) {
      break;
    }
    access_jet3_paired_next_bridge(p);
poll:
    if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)) {
      result = ACCESS_RECOVERY_INTERRUPTED; goto done;
    }
    if (!*candidate || !(p->flags & ACCESS_JET3_PAIRED_STARTED)
        || !XXH128_isEqual(p->view, view) || !XXH128_isEqual(p->prefix_view, prefix_view)) {
      goto done;
    }
  }
owned_done:
  if (!(p->flags & ACCESS_JET3_PAIRED_ACTIVE)) {
    p->minimum_cut_page = p->next_cut_page = p->bridge_source_block = 0;
    p->anchor_filtered_raw = p->anchor_pair_base = 0;
  }
  if (*candidate && !XXH128_isEqual(p->view, validator_search_view(*candidate))) {
    access_jet3_paired_reset(p);
  }
  else if (*candidate) {
    result = access_jet3_paired_select_scope(*candidate, state, lifetime, p, choice);
  }
done:
  aj3d_active_tap = saved_tap; aj3r_active = saved_leaf;
  aj3d_original_clear(&original);
  free(roster); free(trial_map); free(prefix_map); free(scratch_view); free(prefix);
  return result;
}

static inline AccessRecoveryResult access_jet3_paired_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice) {
  if (!state) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  return access_jet3_paired_search_scope(work, candidate, uuidp, uuidc, state, &state->pending, &state->jet3_paired, false,
      blocks, total, target, iterations, choice);
}


/* Publication is independent of ordinary recovery. The backing mate of an
 * odd-page prefix is not included in its certified/output byte length. */
typedef struct {
  AccessJet3PairedRead physical;
  const uint64_t *map;
  const uint8_t *snapshot;
  uint32_t total;
  bool changed;
} AccessJet3PairedTailRead;

static inline bool access_jet3_paired_write_map(CarveInfo *candidate,
    const AccessJet3PairedProgress *p, const uint64_t *physical,
    uint64_t pages, const uint8_t *snapshot, const AccessProfile *profile);
static inline bool access_jet3_paired_publish_prefix(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice);
static inline size_t access_jet3_paired_tail_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]);
static inline bool access_jet3_paired_write_adjacent_tail(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice);

static inline bool access_jet3_paired_write_map(CarveInfo *candidate,
    const AccessJet3PairedProgress *p, const uint64_t *physical,
    uint64_t pages, const uint8_t *snapshot, const AccessProfile *profile) {
  const uint64_t count = (pages + 1) / 2, length = pages * AK_PAGE_SIZE;
  if (!candidate || !candidate->b || pages <= 2 * p->prefix_blocks
      || pages > p->target_pages || count > SIZE_MAX / 4096
      || length > scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
    return false;
  }
  CarveInfo parent_view = *candidate;
  BlockVector *parent = candidate->b, *hypothesis = NULL;
  const CarveInfoFlavor flavor = candidate->flavor;
  const int32_t needle = candidate->needleidx;
  const uint64_t best = candidate->best_validates_to;
  char *filetype = candidate->filetype;
  bool submitted = false;
  clone_blockvector(parent, &hypothesis, false);
  candidate->b = hypothesis;
  resize_blockvector(hypothesis, count);
  bool identical = true;
  for (uint64_t b = 0; identical && b < count; b++) {
    uint64_t apparent = 0;
    const uint8_t *data = NULL;
    bool unreadable = false;
    identical = !(physical[2*b] & 1) && physical[2*b+1] == physical[2*b]+1
        && access_jet3_paired_locate(&parent_view, physical[2*b]/2,
                                     &apparent, &data, &unreadable);
    if (identical) {
      blockvector_set_apparent_blocknumber(hypothesis, b, (int64_t)apparent);
    }
  }
  if (identical) {
    blockvector_set_data_length(hypothesis, length);
    normalize_blockvector(hypothesis);
    inflate_blockvector(hypothesis);
    const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(hypothesis);
    identical = data && blockvector_get_num_blocks(hypothesis) == count
        && blockvector_get_data_length(hypothesis) == length
        && (!snapshot || !memcmp(data, snapshot, (size_t)length));
    for (uint64_t b = 0; identical && b < count; b++) {
      uint64_t apparent = 0;
      const uint8_t *bytes = NULL;
      bool unreadable = false;
      const size_t take = length - b*4096 < 4096 ? (size_t)(length-b*4096) : 4096;
      identical = access_jet3_paired_locate(&parent_view, physical[2*b]/2,
                                            &apparent, &bytes, &unreadable)
          && blockvector_get_actual_blocknumber(hypothesis, b) == (int64_t)(physical[2*b]/2)
          && blockvector_get_apparent_blocknumber(hypothesis, b) == (int64_t)apparent
          && !memcmp(data + (size_t)b*4096, bytes, take);
      if (identical && b < p->prefix_blocks) {
        identical = blockvector_get_actual_blocknumber(parent, b) == (int64_t)(physical[2*b]/2)
            && blockvector_get_apparent_blocknumber(parent, b) == (int64_t)apparent;
      }
    }
    if (identical && XXH128_isEqual(p->view, validator_search_view(&parent_view))
        && XXH128_isEqual(p->prefix_view, access_prefix_view(&parent_view))) {
      if (profile) {
        access_assign_candidate_profile(candidate, *profile);
      }
      if (length <= scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
        candidate->best_validates_to = length-1;
        candidate->flavor = PROMISING;
        write_candidate(&candidate, true);
        submitted = true;
      }
    }
  }
  free_blockvector(&candidate->b);
  candidate->b = parent; candidate->flavor = flavor;
  candidate->needleidx = needle; candidate->best_validates_to = best;
  candidate->filetype = filetype;
  // Preserve partial_artifact_written. A submitted clone can still be deduped.
  return submitted;
}

static inline bool access_jet3_paired_publish_prefix_scope(CarveInfo *candidate,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, const AccessLookaheadChoice *choice) {
  if (!candidate || !state || !choice || !scalpel_state.write_promising
      || p->publication_outcome != ACCESS_JET3_PAIRED_PUBLICATION_UNTESTED) {
    return false;
  }
  AccessLookaheadChoice checked = {0};
  if (access_jet3_paired_select_scope(candidate, state, lifetime, p, &checked) != ACCESS_RECOVERY_MATCH
      || checked.source != choice->source || checked.split != choice->split
      || checked.second != choice->second || checked.run != choice->run) {
    return false;
  }
  p->publication_outcome = ACCESS_JET3_PAIRED_PUBLICATION_UNAVAILABLE;
  // Conservatively reserve clone/materialization and verification work once.
  const uint64_t backing = 2*((p->best_pages+1)/2);
  if (!access_directed_charge(lifetime, 0, 3*backing, 2*backing, 0)) {
    return false;
  }
  uint64_t *physical = malloc((size_t)backing * sizeof(*physical));
  check_memory_allocation(physical, __LINE__, __FILE__, "Paired Jet3 published map");
  AccessJet3Map map = access_jet3_paired_best(p);
  map.extent = backing;
  bool valid = true;
  for (uint64_t j = 0; valid && j < backing; j += 2) {
    if (j < map.prefix) {
      const int64_t a = blockvector_get_actual_blocknumber(candidate->b, j/2);
      valid = a >= 0;
      physical[j] = valid ? 2*(uint64_t)a : 0;
    }
    else {
      valid = access_jet3_map_slot(&map, j, &physical[j]) && !(physical[j]&1);
    }
    physical[j+1] = physical[j]+1;
  }
  const bool submitted = valid && access_jet3_paired_write_map(candidate, p, physical,
                                                              p->best_pages, NULL, NULL);
  if (submitted) {
    p->publication_outcome = ACCESS_JET3_PAIRED_PUBLICATION_ATTEMPTED;
  }
  free(physical);
  return submitted;
}

static inline bool access_jet3_paired_publish_prefix(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice) {
  if (!state) {
    return false;
  }
  return access_jet3_paired_publish_prefix_scope(candidate, state, &state->pending, &state->jet3_paired, choice);
}

static inline size_t access_jet3_paired_tail_read(void *opaque, uint64_t actual,
    uint8_t page[AK_PAGE_SIZE]) {
  AccessJet3PairedTailRead *r = opaque;
  const uint32_t slot = r->physical.phase == 0 && r->physical.index == r->physical.known
      ? 0 : r->physical.index;
  if (slot >= r->total || r->map[slot] != actual
      || access_jet3_paired_read(&r->physical, actual, page) != AK_PAGE_SIZE) {
    return 0;
  }
  if (memcmp(page, r->snapshot + (size_t)slot*AK_PAGE_SIZE, AK_PAGE_SIZE)) {
    r->changed = true;
    return 0;
  }
  return AK_PAGE_SIZE;
}

// At most one physical continuation, separately parser-compatible/PROMISING.
// The certified Q prefix remains independently published on every tail failure.
static inline bool access_jet3_paired_write_adjacent_tail_scope(CarveInfo *candidate,
    AccessCarveState *state, AccessPendingProgress *lifetime, AccessJet3PairedProgress *p, const AccessLookaheadChoice *choice) {
  if (!candidate || !candidate->b || !state || !choice || !scalpel_state.write_promising
      || p->publication_outcome != ACCESS_JET3_PAIRED_PUBLICATION_ATTEMPTED
      || p->tail_outcome != ACCESS_JET3_TAIL_UNTESTED) {
    return false;
  }
  AccessLookaheadChoice checked = {0};
  if (access_jet3_paired_select_scope(candidate, state, lifetime, p, &checked) != ACCESS_RECOVERY_MATCH
      || checked.source != choice->source || checked.split != choice->split
      || checked.second != choice->second || checked.run != choice->run) {
    return false;
  }
  const uint64_t prefix = 2*p->prefix_blocks, known = p->best_pages, total = p->target_pages;
  if (known == total) {
    p->tail_outcome = ACCESS_JET3_TAIL_NO_TAIL;
    return false;
  }
  const uint64_t backing = 2*((total+1)/2), bytes = total*AK_PAGE_SIZE;
  if (bytes > scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
    p->tail_outcome = ACCESS_JET3_TAIL_REJECTED;
    return false;
  }
  uint64_t *physical = malloc((size_t)backing * sizeof(*physical));
  check_memory_allocation(physical, __LINE__, __FILE__, "Paired Jet3 tail map");
  uint8_t *whole = malloc((size_t)backing*AK_PAGE_SIZE);
  check_memory_allocation(whole, __LINE__, __FILE__, "Paired Jet3 tail snapshot");
  CarveInfo parent_view = *candidate;
  AccessJet3Map expected = access_jet3_paired_best(p);
  expected.extent = 2*((known+1)/2);
  AJ3DOriginal original = {0};
  AJ3DResult baseline = {0}, full = {0};
  AccessLayout parsed = {0};
  AccessJet3PairedTailRead read = {0};
  read.physical.candidate = &parent_view; read.physical.blocks = p->image_blocks;
  read.map = physical; read.snapshot = whole; read.total = (uint32_t)total;
  AJ3DBudget budget = {ACCESS_PENDING_PAIR_LIMIT-lifetime->pairs,
    ACCESS_PENDING_PAGE_LIMIT-lifetime->pages,
    ACCESS_PENDING_REFERENCE_LIMIT-lifetime->references,
    ACCESS_PENDING_COPY_LIMIT-lifetime->copies};
  const AJ3DBudget before = budget;
  AJ3RLeaf *saved_leaf = aj3r_active; AJ3DTap *saved_tap = aj3d_active_tap;
  aj3r_active = NULL; aj3d_active_tap = NULL;
  uint64_t outcome = ACCESS_JET3_TAIL_UNAVAILABLE;
  bool submitted = false;
  for (uint64_t j = 0; j < backing; j += 2) {
    if (j < prefix) {
      const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, j/2);
      if (actual < 0) {
        goto done;
      }
      physical[j] = 2*(uint64_t)actual;
    }
    else if (j < expected.extent) {
      if (!access_jet3_map_slot(&expected, j, &physical[j]) || (physical[j]&1)) {
        goto done;
      }
    }
    else {
      if (physical[j-2] > UINT64_MAX-2) {
        goto done;
      }
      physical[j] = physical[j-2]+2;
    }
    physical[j+1] = physical[j]+1;
    for (uint64_t old = 0; old < j; old += 2) {
      if (physical[old] == physical[j]) {
        goto done;
      }
    }
    if (!access_jet3_tail_take(&budget, 0, 2, 0, 2)) {
      outcome = ACCESS_JET3_TAIL_CAPPED; goto done;
    }
    uint64_t apparent = 0;
    const uint8_t *data = NULL;
    bool unreadable = false;
    if (!access_jet3_paired_locate(&parent_view, physical[j]/2, &apparent, &data, &unreadable)) {
      outcome = unreadable ? ACCESS_JET3_TAIL_INCOMPLETE : ACCESS_JET3_TAIL_UNAVAILABLE;
      goto done;
    }
    memcpy(whole + (size_t)j*AK_PAGE_SIZE, data, 4096);
  }
  if (memcmp(whole, blockvector_get_data_pointer(candidate->b), (size_t)prefix*AK_PAGE_SIZE)) {
    outcome = ACCESS_JET3_TAIL_INCOMPLETE; goto done;
  }
  outcome = ACCESS_JET3_TAIL_REJECTED;
  if (!aj3d_original_init(whole, (uint32_t)prefix, (uint32_t)total, physical,
                         2*p->image_blocks, &budget, &original)) {
    if (original.reasons & AJ3D_CAP) {
      outcome = ACCESS_JET3_TAIL_CAPPED;
    }
    goto done;
  }
  access_jet3_paired_reader(&read.physical, &budget.copies, physical, (uint32_t)known);
  aj3d_prove(&original, physical, (uint32_t)known, (uint32_t)p->best_leaf_page,
      access_jet3_paired_tail_read, &read, &budget, NULL, NULL, &baseline);
  if (read.physical.capped || (baseline.reasons & AJ3D_CAP)) {
    outcome = ACCESS_JET3_TAIL_CAPPED; goto done;
  }
  if (read.physical.failed || read.changed) {
    outcome = ACCESS_JET3_TAIL_INCOMPLETE; goto done;
  }
  if (read.physical.unavailable) {
    outcome = ACCESS_JET3_TAIL_UNAVAILABLE; goto done;
  }
  access_jet3_paired_reader(&read.physical, &budget.copies, physical, (uint32_t)total);
  aj3d_prove(&original, physical, (uint32_t)total, (uint32_t)p->best_leaf_page,
      access_jet3_paired_tail_read, &read, &budget, NULL, NULL, &full);
  if (read.physical.capped || (full.reasons & AJ3D_CAP)) {
    outcome = ACCESS_JET3_TAIL_CAPPED; goto done;
  }
  if (read.physical.failed || read.changed) {
    outcome = ACCESS_JET3_TAIL_INCOMPLETE; goto done;
  }
  if (read.physical.unavailable) {
    outcome = ACCESS_JET3_TAIL_UNAVAILABLE; goto done;
  }
  // Same P and unchanged Q bytes plus E==Q bind deterministic obligations;
  // counts alone are not asserted to identify arbitrary schemas or entries.
  if (baseline.state != AJ3D_CLOSED || full.state != AJ3D_CLOSED
      || baseline.full.required_pages != known || baseline.clip.required_pages != known
      || full.full.required_pages != known || full.clip.required_pages != known
      || memcmp(baseline.full.certificate_leaf_bits, p->cert_bits, sizeof(p->cert_bits))
      || memcmp(full.full.certificate_leaf_bits, p->cert_bits, sizeof(p->cert_bits))
      || baseline.full.certificates != full.full.certificates
      || baseline.full.certificate_entries != full.full.certificate_entries
      || baseline.full.certificate_cross_matches != full.full.certificate_cross_matches) {
    goto done;
  }
  const uint64_t parser_pages = (AK_PAGE_SIZE/4+8)*total+16;
  const uint64_t parser_refs = (AK_PAGE_SIZE/4+4)*total+16;
  if (!access_jet3_tail_take(&budget, 0, parser_pages+2*backing,
                            parser_refs, parser_pages+3*backing)) {
    outcome = ACCESS_JET3_TAIL_CAPPED; goto done;
  }
  if (!access_parse(whole, bytes, &parsed)
      || parsed.page_size != original.layout.page_size
      || parsed.version != original.layout.version || parsed.ace != original.layout.ace
      || parsed.encoded || parsed.encoding_key || parsed.unsupported_encoding
      || parsed.available_pages != total || parsed.required_pages != total
      || parsed.inferred_size != bytes || !parsed.used_pages
      || memcmp(parsed.used_pages, original.layout.used_pages, (size_t)total)) {
    goto done;
  }
  submitted = access_jet3_paired_write_map(candidate, p, physical, total, whole, &parsed.profile);
  outcome = submitted ? ACCESS_JET3_TAIL_PUBLICATION_ATTEMPTED : ACCESS_JET3_TAIL_INCOMPLETE;
done:
  {
    const AJ3DBudget spent = aj3d_spent(&before, &budget);
    if (!access_directed_charge(lifetime, spent.evaluations, spent.copies,
                                spent.pages, spent.references)) {
      outcome = ACCESS_JET3_TAIL_CAPPED;
    }
  }
  p->tail_outcome = outcome;
  aj3r_active = saved_leaf; aj3d_active_tap = saved_tap;
  access_layout_clear(&parsed); aj3d_original_clear(&original);
  free(whole); free(physical);
  return submitted;
}

static inline bool access_jet3_paired_write_adjacent_tail(CarveInfo *candidate,
    AccessCarveState *state, const AccessLookaheadChoice *choice) {
  if (!state) {
    return false;
  }
  return access_jet3_paired_write_adjacent_tail_scope(candidate, state, &state->pending, &state->jet3_paired, choice);
}


static inline bool access_modern_choice_available(const CarveInfo *candidate,
    const AccessLookaheadChoice *choice) {
  if (access_jet3_paired_candidate(candidate)) {
    return access_jet3_paired_choice_available(candidate, choice);
  }
  if (scalpel_state.blocksize == ACCESS_JET3_PAGE_SIZE) {
    return access_jet3_choice_available(candidate, choice);
  }
  return choice->split == choice->run
      ? access_directed_source_available(candidate, choice->source, choice->run)
      : access_lookahead_available(candidate, choice);
}

#ifndef ACCESS_MODERN_NATIVE_PROOF_CORE_H
#define ACCESS_MODERN_NATIVE_PROOF_CORE_H
#include <openssl/sha.h>
/* SPDX-License-Identifier: Apache-2.0
 * Generated from Jackcess index_codes_genleg.txt, SHA256 acc97846553560c0b2cdde822c990cea2a2bea733ca071e850e180b9ce3cd9ee.
 * See THIRD_PARTY_NOTICES. SIMPLE handlers only. */
#ifndef AMNP_AMT_SIMPLE_ASCII_H
#define AMNP_AMT_SIMPLE_ASCII_H
static const unsigned char amnp_amt_ascii[95][3] = {
  {1, 0x07, 0x00}, /* U+0020 */
  {1, 0x09, 0x00}, /* U+0021 */
  {1, 0x0a, 0x00}, /* U+0022 */
  {1, 0x0c, 0x00}, /* U+0023 */
  {1, 0x0e, 0x00}, /* U+0024 */
  {1, 0x10, 0x00}, /* U+0025 */
  {1, 0x12, 0x00}, /* U+0026 */
  {0, 0x00, 0x00}, /* U+0027 */
  {1, 0x14, 0x00}, /* U+0028 */
  {1, 0x16, 0x00}, /* U+0029 */
  {1, 0x18, 0x00}, /* U+002A */
  {1, 0x2c, 0x00}, /* U+002B */
  {1, 0x1a, 0x00}, /* U+002C */
  {0, 0x00, 0x00}, /* U+002D */
  {1, 0x1c, 0x00}, /* U+002E */
  {1, 0x1e, 0x00}, /* U+002F */
  {1, 0x36, 0x00}, /* U+0030 */
  {1, 0x38, 0x00}, /* U+0031 */
  {1, 0x3a, 0x00}, /* U+0032 */
  {1, 0x3c, 0x00}, /* U+0033 */
  {1, 0x3e, 0x00}, /* U+0034 */
  {1, 0x40, 0x00}, /* U+0035 */
  {1, 0x42, 0x00}, /* U+0036 */
  {1, 0x44, 0x00}, /* U+0037 */
  {1, 0x46, 0x00}, /* U+0038 */
  {1, 0x48, 0x00}, /* U+0039 */
  {1, 0x20, 0x00}, /* U+003A */
  {1, 0x22, 0x00}, /* U+003B */
  {1, 0x2e, 0x00}, /* U+003C */
  {1, 0x30, 0x00}, /* U+003D */
  {1, 0x32, 0x00}, /* U+003E */
  {1, 0x24, 0x00}, /* U+003F */
  {1, 0x26, 0x00}, /* U+0040 */
  {1, 0x4a, 0x00}, /* U+0041 */
  {1, 0x4c, 0x00}, /* U+0042 */
  {1, 0x4d, 0x00}, /* U+0043 */
  {1, 0x4f, 0x00}, /* U+0044 */
  {1, 0x51, 0x00}, /* U+0045 */
  {1, 0x53, 0x00}, /* U+0046 */
  {1, 0x55, 0x00}, /* U+0047 */
  {1, 0x57, 0x00}, /* U+0048 */
  {1, 0x59, 0x00}, /* U+0049 */
  {1, 0x5b, 0x00}, /* U+004A */
  {1, 0x5c, 0x00}, /* U+004B */
  {1, 0x5e, 0x00}, /* U+004C */
  {1, 0x60, 0x00}, /* U+004D */
  {1, 0x62, 0x00}, /* U+004E */
  {1, 0x64, 0x00}, /* U+004F */
  {1, 0x66, 0x00}, /* U+0050 */
  {1, 0x68, 0x00}, /* U+0051 */
  {1, 0x69, 0x00}, /* U+0052 */
  {1, 0x6b, 0x00}, /* U+0053 */
  {1, 0x6d, 0x00}, /* U+0054 */
  {1, 0x6f, 0x00}, /* U+0055 */
  {1, 0x71, 0x00}, /* U+0056 */
  {1, 0x73, 0x00}, /* U+0057 */
  {1, 0x75, 0x00}, /* U+0058 */
  {1, 0x76, 0x00}, /* U+0059 */
  {1, 0x78, 0x00}, /* U+005A */
  {1, 0x27, 0x00}, /* U+005B */
  {1, 0x29, 0x00}, /* U+005C */
  {1, 0x2a, 0x00}, /* U+005D */
  {2, 0x2b, 0x02}, /* U+005E */
  {2, 0x2b, 0x03}, /* U+005F */
  {2, 0x2b, 0x07}, /* U+0060 */
  {1, 0x4a, 0x00}, /* U+0061 */
  {1, 0x4c, 0x00}, /* U+0062 */
  {1, 0x4d, 0x00}, /* U+0063 */
  {1, 0x4f, 0x00}, /* U+0064 */
  {1, 0x51, 0x00}, /* U+0065 */
  {1, 0x53, 0x00}, /* U+0066 */
  {1, 0x55, 0x00}, /* U+0067 */
  {1, 0x57, 0x00}, /* U+0068 */
  {1, 0x59, 0x00}, /* U+0069 */
  {1, 0x5b, 0x00}, /* U+006A */
  {1, 0x5c, 0x00}, /* U+006B */
  {1, 0x5e, 0x00}, /* U+006C */
  {1, 0x60, 0x00}, /* U+006D */
  {1, 0x62, 0x00}, /* U+006E */
  {1, 0x64, 0x00}, /* U+006F */
  {1, 0x66, 0x00}, /* U+0070 */
  {1, 0x68, 0x00}, /* U+0071 */
  {1, 0x69, 0x00}, /* U+0072 */
  {1, 0x6b, 0x00}, /* U+0073 */
  {1, 0x6d, 0x00}, /* U+0074 */
  {1, 0x6f, 0x00}, /* U+0075 */
  {1, 0x71, 0x00}, /* U+0076 */
  {1, 0x73, 0x00}, /* U+0077 */
  {1, 0x75, 0x00}, /* U+0078 */
  {1, 0x76, 0x00}, /* U+0079 */
  {1, 0x78, 0x00}, /* U+007A */
  {2, 0x2b, 0x09}, /* U+007B */
  {2, 0x2b, 0x0b}, /* U+007C */
  {2, 0x2b, 0x0d}, /* U+007D */
  {2, 0x2b, 0x0f}, /* U+007E */
};
#endif

/* SPDX-License-Identifier: Apache-2.0
 * Optional modern schema/key evidence; not a general Access validator.
 * Format/numeric rules derived from Jackcess revision
 * 629675eb2c3c2801b669a418637a53fc391f3ef8.
 * Reference: Copyright (c) 2005-2008 Health Market Science, Inc.;
 * Copyright (c) 2016 James Ahlborn; Copyright (c) 2024 Markus Spann.
 * See THIRD_PARTY_NOTICES. Unsupported never means rejection.
 */
#ifndef ACCESS_MODERN_TEXT_OPTIONAL_H
#define ACCESS_MODERN_TEXT_OPTIONAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define AMNP_AJK_PAGE_SIZE 4096u
#define AMNP_AJK_MAX_PAGES 4096u
#define AMNP_AJK_MAX_PAGE_TESTS UINT32_MAX
#define AMNP_AJK_MAX_REFERENCE_TESTS UINT32_MAX
#define AMNP_AJK_MAX_COLUMNS 255u
#define AMNP_AJK_MAX_INDEX_COLUMNS 10u
#define AMNP_AJK_MAX_ENTRIES 256u
#define AMNP_AJK_MAX_KEY_BYTES (AMNP_AJK_PAGE_SIZE - 480u - 4u)

typedef enum {
  AMNP_AJK_UNKNOWN = 0, AMNP_AJK_COMPLETE_SUPPORTED, AMNP_AJK_KNOWN_CONFLICT
} AMNP_AJKState;
enum {
  AMNP_AJK_U_VIEW = 1u << 0, AMNP_AJK_U_ALLOCATION = 1u << 1,
  AMNP_AJK_U_LEAF = 1u << 2, AMNP_AJK_U_SCHEMA = 1u << 3,
  AMNP_AJK_U_DESTINATION = 1u << 4, AMNP_AJK_U_ROW = 1u << 5,
  AMNP_AJK_U_FREE = 1u << 6, AMNP_AJK_U_BUDGET = 1u << 7,
  AMNP_AJK_U_EMPTY = 1u << 8, AMNP_AJK_U_ENTRY_CAP = 1u << 9,
  AMNP_AJK_U_CHAIN = 1u << 10, AMNP_AJK_U_TEXT = 1u << 11
};
typedef struct {
  const uint8_t *data;
  size_t known_bytes;
  size_t current_prefix_pages;
  uint32_t page_size, version, encoding_key;
  bool ace, encoded, unsupported_encoding;
  /* Caller-authenticated complete bitmap for this view. Actual capacity is
   * independent of domain/known extent. No padded bytes may be called known. */
  const uint8_t *allocated_pages;
  size_t allocation_pages, allocation_capacity;
  bool allocation_complete;
  /* These are dependencies of the caller's fresh allocation-map witness. */
  const uint32_t *map_metadata_pages;
  size_t map_metadata_count;
} AMNP_AJKView;
typedef struct {
  uint32_t page_tests_left, reference_tests_left;
} AMNP_AJKBudget;
typedef struct {
  uint32_t matches, conflicts, unknowns;
} AMNP_AJKCounts;
typedef struct {
  AMNP_AJKState state;
  uint32_t unknown_reasons, references, matches, conflicts, unknowns;
  /* Bounded mask discovery may find more entries than remaining reference
   * allowance. Do not read their trailers or invent directional counts. */
  uint32_t unvisited_references;
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
  /* Complete cross-leaf dependency extent, not ownership of intervening bytes. */
  uint32_t required_known_pages;
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
  AMNP_AJKCounts old_to_new, new_to_old, old_internal, new_internal;
  uint32_t complete_indexes, conflicting_indexes, unknown_indexes;
  uint32_t free_pages_skipped, free_leaf_skips, free_owner_skips, free_target_skips;
} AMNP_AJKResult;
typedef void (*AMNP_AJKObserver)(uint32_t leaf, const AMNP_AJKResult *, void *context);

static inline uint16_t amnp_ajk_le16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t amnp_ajk_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
      | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline bool amnp_ajk_span(size_t limit, size_t offset, size_t length) {
  return offset <= limit && length <= limit - offset;
}
static inline bool amnp_ajk_view_ok(const AMNP_AJKView *v, const AMNP_AJKBudget *b) {
  return v && b && v->data && v->page_size == AMNP_AJK_PAGE_SIZE
      && ((v->version == 1 && !v->ace)
          || (v->ace && (v->version == 2 || v->version == 3
                        || v->version == 5 || v->version == 6)))
      && !v->encoding_key && !v->encoded && !v->unsupported_encoding
      && v->known_bytes >= 2u * AMNP_AJK_PAGE_SIZE
      && v->known_bytes % AMNP_AJK_PAGE_SIZE == 0
      && v->known_bytes / AMNP_AJK_PAGE_SIZE <= AMNP_AJK_MAX_PAGES
      && v->current_prefix_pages <= v->known_bytes / AMNP_AJK_PAGE_SIZE
      && b->page_tests_left <= AMNP_AJK_MAX_PAGE_TESTS
      && b->reference_tests_left <= AMNP_AJK_MAX_REFERENCE_TESTS;
}
static inline bool amnp_ajk_map_ok(const AMNP_AJKView *v) {
  if (!(v->allocated_pages && v->allocation_complete
      && v->allocation_pages >= 2 && v->allocation_pages <= AMNP_AJK_MAX_PAGES
      && v->allocation_pages <= v->allocation_capacity
      && v->known_bytes / AMNP_AJK_PAGE_SIZE <= v->allocation_pages
      && v->map_metadata_pages && v->map_metadata_count >= 2
      && v->map_metadata_count <= AMNP_AJK_MAX_PAGES)) { return false; }
  bool header = false, global = false;
  for (size_t i = 0; i < v->map_metadata_count; ++i) {
    uint32_t page = v->map_metadata_pages[i];
    if (page >= v->known_bytes / AMNP_AJK_PAGE_SIZE || !v->allocated_pages[page]) { return false; }
    header |= page == 0; global |= page == 1;
  }
  return header && global;
}
static inline const uint8_t *amnp_ajk_page(const AMNP_AJKView *v, uint32_t page,
                                     AMNP_AJKBudget *b, uint32_t *reason) {
  if (page < 2 || page >= v->allocation_pages
      || page >= v->known_bytes / AMNP_AJK_PAGE_SIZE) {
    *reason |= AMNP_AJK_U_DESTINATION;
    return NULL;
  }
  if (!b->page_tests_left) { *reason |= AMNP_AJK_U_BUDGET; return NULL; }
  --b->page_tests_left;
  if (!v->allocated_pages[page]) { *reason |= AMNP_AJK_U_FREE; return NULL; }
  return v->data + (size_t)page * AMNP_AJK_PAGE_SIZE;
}

typedef struct {
  uint16_t number, fixed_offset, variable_index, length;
  uint8_t type, flags, extended_flags;
  uint16_t lcid;
  uint8_t sort_reserved, sort_version;
} AMNP_AJKColumn;
typedef struct {
  uint16_t max_columns, variable_columns, fixed_extent, indexed_count;
  AMNP_AJKColumn indexed[AMNP_AJK_MAX_INDEX_COLUMNS];
  bool descending[AMNP_AJK_MAX_INDEX_COLUMNS];
} AMNP_AJKSchema;

typedef struct {
  const AMNP_AJKView *view;
  AMNP_AJKBudget *budget;
  bool allocation_failed;
  uint16_t incoming[AMNP_AJK_MAX_PAGES];
  uint32_t discovery_pages, chain_pages, chain_copies, schema_steps;
} AMNP_AMTContext;

static inline bool amnp_amt_step(AMNP_AMTContext *c, uint32_t *reason) {
  if (!c->budget->reference_tests_left) { *reason |= AMNP_AJK_U_BUDGET; return false; }
  --c->budget->reference_tests_left; ++c->schema_steps;
  return true;
}

/* Incoming links and complete chain bytes are read from this view, not a
 * previous census. Free origins never establish a chain relationship. */
static inline bool amnp_amt_incoming(AMNP_AMTContext *c, uint32_t *reason) {
  const AMNP_AJKView *v = c->view;
  for (uint32_t i = 2; i < v->known_bytes / AMNP_AJK_PAGE_SIZE; ++i) {
    if (!c->budget->page_tests_left) { *reason |= AMNP_AJK_U_BUDGET; return false; }
    --c->budget->page_tests_left; ++c->discovery_pages;
    if (!v->allocated_pages[i]) { continue; }
    const uint8_t *p = v->data + (size_t)i * AMNP_AJK_PAGE_SIZE;
    if (p[0] != 2 || p[1] != 1) { continue; }
    if (!amnp_amt_step(c, reason)) { return false; }
    uint32_t next = amnp_ajk_le32(p + 4);
    if (next >= 2 && next < AMNP_AJK_MAX_PAGES && c->incoming[next] < 2) {
      ++c->incoming[next];
    }
  }
  return true;
}

static inline uint8_t *amnp_amt_chain(AMNP_AMTContext *c, uint32_t root, size_t *bytes,
                                  uint32_t *required, uint32_t *reason) {
  *bytes = 0;
  if (root < 2 || root >= c->view->allocation_pages || c->incoming[root]) {
    *reason |= AMNP_AJK_U_CHAIN; return NULL;
  }
  uint8_t seen[AMNP_AJK_MAX_PAGES] = {0};
  uint8_t *data = malloc(c->view->known_bytes);
  if (!data) { c->allocation_failed = true; *reason |= AMNP_AJK_U_CHAIN; return NULL; }
  uint32_t current = root;
  while (current) {
    if (current < 2 || current >= c->view->allocation_pages || seen[current]
        || (current != root && c->incoming[current] != 1)) {
      *reason |= AMNP_AJK_U_CHAIN; goto fail;
    }
    seen[current] = 1;
    const uint8_t *p = amnp_ajk_page(c->view, current, c->budget, reason);
    if (!p) { goto fail; }
    ++c->chain_pages;
    if (p[0] != 2 || p[1] != 1) { *reason |= AMNP_AJK_U_CHAIN; goto fail; }
    if (!amnp_amt_step(c, reason)) { goto fail; }
    uint32_t next = amnp_ajk_le32(p + 4);
    if (next && (next < 2 || next >= c->view->allocation_pages)) {
      *reason |= AMNP_AJK_U_CHAIN; goto fail;
    }
    size_t skip = current == root ? 0 : 8;
    size_t count = AMNP_AJK_PAGE_SIZE - skip;
    if (!amnp_ajk_span(c->view->known_bytes, *bytes, count)) { *reason |= AMNP_AJK_U_CHAIN; goto fail; }
    if (!c->budget->page_tests_left) { *reason |= AMNP_AJK_U_BUDGET; goto fail; }
    --c->budget->page_tests_left; ++c->chain_copies;
    memcpy(data + *bytes, p + skip, count); *bytes += count;
    if (current > *required) { *required = current; }
    current = next;
  }
  return data;
fail:
  free(data); return NULL;
}

/* Names locate descriptors, never select them. Strict typed gates are applied
 * after actual continuation assembly, not inferred from metadata events. */
static inline bool amnp_amt_schema(AMNP_AMTContext *context, const uint8_t *p, size_t bytes,
                               uint32_t leaf, AMNP_AJKSchema *s, uint32_t *reason) {
  memset(s, 0, sizeof(*s));
  if (bytes < AMNP_AJK_PAGE_SIZE || p[0] != 2 || p[1] != 1) { return false; }
  const uint32_t maximum = amnp_ajk_le16(p + 41), variables = amnp_ajk_le16(p + 43);
  const uint32_t count = amnp_ajk_le16(p + 45), logical = amnp_ajk_le32(p + 47);
  const uint32_t physical = amnp_ajk_le32(p + 51);
  if (!count || maximum > AMNP_AJK_MAX_COLUMNS || count > maximum || variables > maximum
      || !physical || physical > 32 || logical > 32 || physical > logical) { return false; }
  size_t pos = 63 + 12 * physical;
  if (!amnp_ajk_span(bytes, pos, 25 * count)) { return false; }
  AMNP_AJKColumn columns[AMNP_AJK_MAX_COLUMNS];
  bool seen[AMNP_AJK_MAX_COLUMNS] = {false}, seen_variable[AMNP_AJK_MAX_COLUMNS] = {false};
  s->max_columns = (uint16_t)maximum; s->variable_columns = (uint16_t)variables;
  for (uint32_t i = 0; i < count; ++i, pos += 25) {
    if (!amnp_amt_step(context, reason)) { return false; }
    const uint8_t *c = p + pos;
    AMNP_AJKColumn col = {amnp_ajk_le16(c + 5), amnp_ajk_le16(c + 21), amnp_ajk_le16(c + 7),
                     amnp_ajk_le16(c + 23), c[0], c[15], c[16],
                     amnp_ajk_le16(c + 11), c[13], c[14]};
    if (col.number >= maximum || seen[col.number] || (col.extended_flags & 0xc0)
        || col.type == 0x12) { return false; }
    seen[col.number] = true; columns[col.number] = col;
    if (!(col.flags & 1)) {
      if (col.variable_index >= variables || seen_variable[col.variable_index]) { return false; }
      seen_variable[col.variable_index] = true;
    } else if (col.type != 1) {
      const uint32_t end = (uint32_t)col.fixed_offset + col.length;
      if (end > AMNP_AJK_PAGE_SIZE - 2) { return false; }
      if (end > s->fixed_extent) { s->fixed_extent = (uint16_t)end; }
    }
  }
  for (uint32_t i = 0; i < count; ++i) {
    if (!amnp_amt_step(context, reason) || !amnp_ajk_span(bytes, pos, 2)) { return false; }
    uint16_t n = amnp_ajk_le16(p + pos); pos += 2;
    if ((n & 1) || !amnp_ajk_span(bytes, pos, n)) { return false; }
    pos += n;
  }
  if (!amnp_ajk_span(bytes, pos, 52 * physical)) { return false; }
  const uint8_t *selected = NULL;
  for (uint32_t i = 0; i < physical; ++i) {
    if (!amnp_amt_step(context, reason)) { return false; }
    const uint8_t *d = p + pos + 52 * i;
    if (amnp_ajk_le32(d + 38) == leaf) {
      if (selected) { return false; }
      selected = d;
    }
  }
  if (!selected) { return false; }
  bool indexed[AMNP_AJK_MAX_COLUMNS] = {false}, unused = false;
  for (uint32_t i = 0; i < AMNP_AJK_MAX_INDEX_COLUMNS; ++i) {
    if (!amnp_amt_step(context, reason)) { return false; }
    uint16_t id = amnp_ajk_le16(selected + 4 + 3 * i);
    uint8_t direction = selected[6 + 3 * i];
    if (id == UINT16_MAX) { unused = true; continue; }
    if (unused || direction > 1 || id >= maximum || !seen[id] || indexed[id]) { return false; }
    indexed[id] = true;
    AMNP_AJKColumn col = columns[id];
    if (col.flags & ~0x17u) { return false; }
    if (col.type == 4) {
      if (col.length != 4 || col.extended_flags) { return false; }
    } else if (col.type == 0x0a) {
      if (!direction || col.lcid != 1033 || col.sort_reserved || col.sort_version
          || (col.extended_flags & ~1u) || !col.length || (col.length & 1)
          || col.length > 510) { return false; }
    } else { return false; }
    if ((col.flags & 1) && col.fixed_offset > AMNP_AJK_PAGE_SIZE - 2 - col.length) { return false; }
    s->descending[s->indexed_count] = direction == 0;
    s->indexed[s->indexed_count++] = col;
  }
  return s->indexed_count != 0;
}

static inline bool amnp_ajk_append(uint8_t *key, size_t *length, uint8_t byte) {
  if (*length >= AMNP_AJK_MAX_KEY_BYTES) { return false; }
  key[(*length)++] = byte;
  return true;
}

/* This LONG payload transform is identical to frozen Jet3 helper 5695.
 * Only its row/schema adapter differs. No collation resources are used. */
static inline bool amnp_ajk_long_payload(const uint8_t *value, uint8_t direction_mask,
                                    uint8_t *key, size_t *length) {
  return amnp_ajk_append(key, length, (uint8_t)(value[3] ^ 0x80 ^ direction_mask))
      && amnp_ajk_append(key, length, (uint8_t)(value[2] ^ direction_mask))
      && amnp_ajk_append(key, length, (uint8_t)(value[1] ^ direction_mask))
      && amnp_ajk_append(key, length, (uint8_t)(value[0] ^ direction_mask));
}

/* ColumnImpl.decodeTextValue splits at every zero byte after FF FE, switching
 * between one-byte Unicode and UTF16LE segments. Unsupported code units or
 * malformed segments are UNKNOWN; charset replacement is never guessed. */
static inline bool amnp_amt_text_segment(const uint8_t *p, size_t bytes, bool compressed,
                                     uint8_t *chars, size_t *count, size_t maximum) {
  if (!compressed && (bytes & 1)) { return false; }
  size_t stride = compressed ? 1 : 2;
  for (size_t i = 0; i < bytes; i += stride) {
    uint32_t code = compressed ? p[i] : amnp_ajk_le16(p + i);
    if (code < 32 || code > 126 || !amnp_amt_ascii[code - 32][0]
        || *count >= maximum || *count >= 255) { return false; }
    chars[(*count)++] = (uint8_t)code;
  }
  return true;
}

static inline bool amnp_amt_text_payload(const uint8_t *value, size_t bytes,
                                     uint16_t declared_length, uint8_t *key,
                                     size_t *length) {
  if (!declared_length || (declared_length & 1) || declared_length > 510) { return false; }
  uint8_t chars[255]; size_t count = 0;
  if (bytes >= 2 && value[0] == 0xff && value[1] == 0xfe) {
    size_t start = 2; bool compressed = true;
    for (size_t end = 2; end < bytes; ++end) {
      if (value[end]) { continue; }
      if (!amnp_amt_text_segment(value + start, end - start, compressed, chars,
                            &count, declared_length / 2)) { return false; }
      compressed = !compressed; start = end + 1;
    }
    if (!amnp_amt_text_segment(value + start, bytes - start, compressed, chars,
                          &count, declared_length / 2)) { return false; }
  } else if (!amnp_amt_text_segment(value, bytes, false, chars, &count, declared_length / 2)) {
    return false;
  }
  while (count && chars[count - 1] == ' ') { --count; }
  for (size_t i = 0; i < count; ++i) {
    const unsigned char *code = amnp_amt_ascii[chars[i] - 32];
    for (size_t j = 0; j < code[0]; ++j) {
      if (!amnp_ajk_append(key, length, code[1 + j])) { return false; }
    }
  }
  return amnp_ajk_append(key, length, 1) && amnp_ajk_append(key, length, 0);
}

/* Jet4 row adapter: LE16 count and reversed LE16 variable offsets, no Jet3
 * jump table. Validate the complete footer even for fixed-only/all-null keys. */
static inline bool amnp_amt_row_key(const uint8_t *page, uint32_t owner, uint8_t row,
                               const AMNP_AJKSchema *s, uint8_t *key, size_t *length,
                               uint32_t *reason) {
  *length = 0;
  if (page[0] != 1 || page[1] != 1 || amnp_ajk_le16(page + 2) > AMNP_AJK_PAGE_SIZE
      || amnp_ajk_le32(page + 4) != owner) { return false; }
  uint32_t count = amnp_ajk_le16(page + 12);
  size_t directory_end = 14 + (size_t)count * 2;
  if (count > 255 || row >= count || directory_end > AMNP_AJK_PAGE_SIZE) { return false; }
  size_t start = 0, stop = 0, previous = AMNP_AJK_PAGE_SIZE;
  for (uint32_t i = 0; i < count; ++i) {
    uint16_t word = amnp_ajk_le16(page + 14 + 2 * i);
    size_t offset = word & 0x1fff;
    if (offset < directory_end || offset > previous
        || (offset == previous && (i == row || (word & 0xe000) != 0xc000))) {
      return false;
    }
    if (i == row) {
      if (word & 0xe000) { return false; }
      start = offset; stop = previous;
    }
    previous = offset;
  }
  const uint8_t *r = page + start;
  const size_t row_length = stop - start;
  if (row_length < 2) { return false; }
  uint32_t columns = amnp_ajk_le16(r);
  if (columns > s->max_columns) { return false; }
  size_t null_bytes = (columns + 7) / 8;
  if (null_bytes > row_length - 2) { return false; }
  size_t null_start = row_length - null_bytes, fixed_limit = null_start;
  uint16_t offsets[AMNP_AJK_MAX_COLUMNS + 1];
  uint32_t variable_count = 0;
  if (s->variable_columns) {
    if (null_start < 4) { return false; }
    variable_count = amnp_ajk_le16(r + null_start - 2);
    if (variable_count > s->variable_columns || variable_count > AMNP_AJK_MAX_COLUMNS
        || null_start < 4 + 2 * (size_t)variable_count) { return false; }
    size_t top = null_start - 4, bottom = top - 2 * variable_count;
    if (!amnp_ajk_span(bottom, 2, s->fixed_extent)) { return false; }
    for (uint32_t i = 0; i <= variable_count; ++i) {
      offsets[i] = amnp_ajk_le16(r + top - 2 * i);
      if (offsets[i] < 2 + s->fixed_extent || offsets[i] > bottom
          || (i && offsets[i] < offsets[i - 1])) { return false; }
    }
    fixed_limit = offsets[0];
  }
  if (!amnp_ajk_span(fixed_limit, 2, s->fixed_extent)) { return false; }
  for (uint32_t i = 0; i < s->indexed_count; ++i) {
    const AMNP_AJKColumn *c = &s->indexed[i];
    const uint8_t direction_mask = s->descending[i] ? 0xff : 0;
    bool is_null = c->number >= columns
        || !(r[null_start + c->number / 8] & (1u << (c->number % 8)));
    if (is_null) {
      if (!amnp_ajk_append(key, length, direction_mask)) { return false; }
      continue;
    }
    if (!amnp_ajk_append(key, length, (uint8_t)(0x7f ^ direction_mask))) { return false; }
    size_t value, value_length;
    if (c->flags & 1) {
      value = 2 + c->fixed_offset;
      value_length = c->length;
      if (!amnp_ajk_span(fixed_limit, value, value_length)) { return false; }
    } else {
      if (c->variable_index >= variable_count) { return false; }
      value = offsets[c->variable_index];
      value_length = offsets[c->variable_index + 1] - offsets[c->variable_index];
    }
    if (c->type == 4) {
      if (value_length != 4 || !amnp_ajk_long_payload(r + value, direction_mask, key, length)) { return false; }
    } else if (c->type != 0x0a || direction_mask
               || !amnp_amt_text_payload(r + value, value_length, c->length, key, length)) {
      *reason |= AMNP_AJK_U_TEXT; return false;
    }
  }
  return true;
}

static inline AMNP_AJKCounts *amnp_ajk_direction(AMNP_AJKResult *r, const AMNP_AJKView *v,
                                       uint32_t leaf, uint32_t target) {
  bool old_leaf = leaf < v->current_prefix_pages;
  bool old_target = target < v->current_prefix_pages;
  if (old_leaf && !old_target) { return &r->old_to_new; }
  if (!old_leaf && old_target) { return &r->new_to_old; }
  return old_leaf ? &r->old_internal : &r->new_internal;
}

static inline AMNP_AJKResult amnp_amt_key_leaf(AMNP_AMTContext *context, uint32_t number) {
  const AMNP_AJKView *v = context->view; AMNP_AJKBudget *b = context->budget;
  AMNP_AJKResult r = {0}; r.unknown_indexes = 1;
  if (!amnp_ajk_view_ok(v, b)) { r.unknown_reasons = AMNP_AJK_U_VIEW; return r; }
  if (!amnp_ajk_map_ok(v)) { r.unknown_reasons = AMNP_AJK_U_ALLOCATION; return r; }
  const uint8_t *leaf = amnp_ajk_page(v, number, b, &r.unknown_reasons);
  if (!leaf) { r.free_leaf_skips = !!(r.unknown_reasons & AMNP_AJK_U_FREE); return r; }
  if (leaf[0] != 4 || leaf[1] != 1 || amnp_ajk_le16(leaf + 2) > AMNP_AJK_PAGE_SIZE
      || amnp_ajk_le32(leaf + 12) || amnp_ajk_le32(leaf + 16) || amnp_ajk_le32(leaf + 20)
      || amnp_ajk_le16(leaf + 24)) { r.unknown_reasons |= AMNP_AJK_U_LEAF; return r; }
  uint32_t owner = amnp_ajk_le32(leaf + 4);
  uint32_t required_page = number;
  for (size_t i = 0; i < v->map_metadata_count; ++i) {
    if (v->map_metadata_pages[i] > required_page) { required_page = v->map_metadata_pages[i]; }
  }
  size_t schema_bytes = 0;
  uint8_t *tdef = amnp_amt_chain(context, owner, &schema_bytes, &required_page, &r.unknown_reasons);
  AMNP_AJKSchema schema;
  bool schema_ok = tdef && amnp_amt_schema(context, tdef, schema_bytes, number, &schema, &r.unknown_reasons);
  free(tdef);
  if (!schema_ok) {
    r.free_owner_skips = !!(r.unknown_reasons & AMNP_AJK_U_FREE);
    r.unknown_reasons |= AMNP_AJK_U_SCHEMA; return r;
  }
  uint16_t ends[AMNP_AJK_MAX_ENTRIES]; uint32_t entries = 0;
  for (uint32_t end = 0; end < 453 * 8; ++end) {
    if (!(leaf[27 + end / 8] & (1u << (end % 8)))) { continue; }
    if (entries == AMNP_AJK_MAX_ENTRIES) { r.unknown_reasons |= AMNP_AJK_U_ENTRY_CAP; return r; }
    if (end > AMNP_AJK_PAGE_SIZE - 480 || end < (entries ? ends[entries - 1] : 0) + 5u) {
      r.unknown_reasons |= AMNP_AJK_U_LEAF; return r;
    }
    ends[entries++] = (uint16_t)end;
  }
  if (!entries) { r.unknown_reasons |= AMNP_AJK_U_EMPTY; return r; }
  size_t start = 480;
  for (uint32_t i = 0; i < entries; ++i) {
    if (!b->reference_tests_left) {
      r.unknown_reasons |= AMNP_AJK_U_BUDGET;
      r.unvisited_references = entries - i;
      break;
    }
    --b->reference_tests_left;
    ++r.references;
    size_t end = 480 + ends[i];
    uint32_t target = ((uint32_t)leaf[end - 4] << 16)
        | ((uint32_t)leaf[end - 3] << 8) | leaf[end - 2];
    uint8_t row = leaf[end - 1];
    AMNP_AJKCounts *direction = amnp_ajk_direction(&r, v, number, target);
    uint32_t reason = 0; bool supported = false;
    uint8_t key[AMNP_AJK_MAX_KEY_BYTES]; size_t key_length = 0;
    const uint8_t *page = amnp_ajk_page(v, target, b, &reason);
    if (page) {
      supported = amnp_amt_row_key(page, owner, row, &schema, key, &key_length, &reason);
      if (!supported) { reason |= AMNP_AJK_U_ROW; }
    }
    if (!supported) {
      ++r.unknowns; ++direction->unknowns; r.unknown_reasons |= reason;
      r.free_target_skips += !!(reason & AMNP_AJK_U_FREE);
    } else if (key_length != end - start - 4 || memcmp(key, leaf + start, key_length)) {
      ++r.conflicts; ++direction->conflicts;
    } else {
      ++r.matches; ++direction->matches;
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
      if (target > required_page) { required_page = target; }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
    }
    start = end;
  }
  if (r.conflicts) {
    r.state = AMNP_AJK_KNOWN_CONFLICT; r.conflicting_indexes = 1; r.unknown_indexes = 0;
  } else if (!r.unknowns && !r.unvisited_references) {
    r.state = AMNP_AJK_COMPLETE_SUPPORTED; r.complete_indexes = 1; r.unknown_indexes = 0;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
  if (r.state == AMNP_AJK_COMPLETE_SUPPORTED && (r.old_to_new.matches || r.new_to_old.matches)) {
    r.required_known_pages = required_page + 1;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
  return r;
}

static inline void amnp_ajk_add_counts(AMNP_AJKCounts *to, const AMNP_AJKCounts *from) {
  to->matches += from->matches; to->conflicts += from->conflicts; to->unknowns += from->unknowns;
}
static inline AMNP_AJKResult amnp_access_modern_text_scan(const AMNP_AJKView *v, AMNP_AJKBudget *b,
                                                AMNP_AJKObserver observe, void *opaque,
                                                AMNP_AMTContext *work) {
  AMNP_AJKResult total = {0};
  if (!work) { total.unknown_reasons = AMNP_AJK_U_VIEW; return total; }
  memset(work, 0, sizeof(*work)); work->view = v; work->budget = b;
  if (!amnp_ajk_view_ok(v, b)) { total.unknown_reasons = AMNP_AJK_U_VIEW; return total; }
  if (!amnp_ajk_map_ok(v)) { total.unknown_reasons = AMNP_AJK_U_ALLOCATION; return total; }
  if (!amnp_amt_incoming(work, &total.unknown_reasons)) { return total; }
  for (uint32_t page = 2; page < v->known_bytes / AMNP_AJK_PAGE_SIZE; ++page) {
    if (!b->page_tests_left) { total.unknown_reasons |= AMNP_AJK_U_BUDGET; ++total.unknown_indexes; break; }
    --b->page_tests_left;
    if (!v->allocated_pages[page]) { ++total.free_pages_skipped; continue; }
    const uint8_t *p = v->data + (size_t)page * AMNP_AJK_PAGE_SIZE;
    if ((p[0] & 7) != 4) { continue; }
    AMNP_AJKResult one = amnp_amt_key_leaf(work, page);
    if (observe) { observe(page, &one, opaque); }
    total.unknown_reasons |= one.unknown_reasons;
#define AMNP_AJK_SUM(field) total.field += one.field
    AMNP_AJK_SUM(references); AMNP_AJK_SUM(matches); AMNP_AJK_SUM(conflicts); AMNP_AJK_SUM(unknowns);
    AMNP_AJK_SUM(unvisited_references);
    AMNP_AJK_SUM(complete_indexes); AMNP_AJK_SUM(conflicting_indexes); AMNP_AJK_SUM(unknown_indexes);
    AMNP_AJK_SUM(free_leaf_skips); AMNP_AJK_SUM(free_owner_skips); AMNP_AJK_SUM(free_target_skips);
#undef AMNP_AJK_SUM
    amnp_ajk_add_counts(&total.old_to_new, &one.old_to_new);
    amnp_ajk_add_counts(&total.new_to_old, &one.new_to_old);
    amnp_ajk_add_counts(&total.old_internal, &one.old_internal);
    amnp_ajk_add_counts(&total.new_internal, &one.new_internal);
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
    if (one.required_known_pages > total.required_known_pages) {
      total.required_known_pages = one.required_known_pages;
    }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
  }
  if (total.conflicts) { total.state = AMNP_AJK_KNOWN_CONFLICT; }
  else if (total.complete_indexes && !total.unknown_indexes && !total.unknown_reasons) {
    total.state = AMNP_AJK_COMPLETE_SUPPORTED;
  } else if (!total.complete_indexes && !total.unknown_indexes) {
    total.unknown_reasons |= AMNP_AJK_U_EMPTY;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_BEGIN */
  /* Earlier callbacks are local evidence; only the final scan can clear vetoes. */
  if (total.conflicts || (total.unknown_reasons & (AMNP_AJK_U_BUDGET | AMNP_AJK_U_ENTRY_CAP))
      || total.unvisited_references) {
    total.required_known_pages = 0;
  }
/* ACCESS_REQUIRED_KNOWN_PAGES_END */
  return total;
}
#endif

static inline bool amnp_core_take(AMNP_AJKBudget *b, size_t pages, size_t refs) {
  if (pages > b->page_tests_left || refs > b->reference_tests_left) {
    return false;
  }
  b->page_tests_left -= (uint32_t)pages;
  b->reference_tests_left -= (uint32_t)refs; return true;
}
/* Read-only modern table usage-map witness. No recovery policy or mutation.
 * Format semantics: pinned Jackcess UsageMap/TableImpl/JetFormat, Apache-2.0.
 * See the inherited LICENSE-JACKCESS.txt and NOTICE.txt. */
#ifndef ACCESS_MODERN_OWNED_MAP_H
#define ACCESS_MODERN_OWNED_MAP_H

typedef enum {
  AMNP_AMRO_UNKNOWN = 0, AMNP_AMRO_OWNED, AMNP_AMRO_NOT_OWNED
} AMNP_AMROwnedState;
typedef struct {
  AMNP_AMROwnedState state;
  uint32_t reasons, required_pages, pages, steps;
} AMNP_AMROwnedResult;

static inline bool amnp_amro_step(AMNP_AMTContext *c, AMNP_AMROwnedResult *r);
static inline const uint8_t *amnp_amro_page(AMNP_AMTContext *c, uint32_t page,
                                      AMNP_AMROwnedResult *r);
static inline AMNP_AMROwnedResult amnp_amr_owned(AMNP_AMTContext *c, uint32_t owner,
                                      uint32_t target);

// Every traversal step shares the caller's reference allowance.
static inline bool amnp_amro_step(AMNP_AMTContext *c, AMNP_AMROwnedResult *r) {
  if (!c->budget->reference_tests_left) {
    r->reasons |= AMNP_AJK_U_BUDGET;
    return false;
  }
  c->budget->reference_tests_left--;
  r->steps++;
  return true;
}

// Usage-map rows may live on page one, unlike ordinary table/index targets.
static inline const uint8_t *amnp_amro_page(AMNP_AMTContext *c, uint32_t page,
                                      AMNP_AMROwnedResult *r) {
  if (!c->budget->page_tests_left) {
    r->reasons |= AMNP_AJK_U_BUDGET;
    return NULL;
  }
  c->budget->page_tests_left--;
  r->pages++;
  if (!page || page >= c->view->allocation_pages
      || page >= c->view->known_bytes / AMNP_AJK_PAGE_SIZE) {
    r->reasons |= AMNP_AJK_U_DESTINATION;
    return NULL;
  }
  if (!c->view->allocated_pages[page]) {
    r->reasons |= AMNP_AJK_U_FREE;
    return NULL;
  }
  if (page + 1 > r->required_pages) {
    r->required_pages = page + 1;
  }
  return c->view->data + (size_t)page * AMNP_AJK_PAGE_SIZE;
}

// Positive table-owned bits differ from the inverted global free-space map.
// A missing/unsupported dependency is UNKNOWN, never absence or contradiction.
static inline AMNP_AMROwnedResult amnp_amr_owned(AMNP_AMTContext *c, uint32_t owner,
                                      uint32_t target) {
  AMNP_AMROwnedResult r = {0};
  if (!c || !amnp_ajk_view_ok(c->view, c->budget) || !amnp_ajk_map_ok(c->view)
      || owner < 2 || target < 2 || target >= c->view->allocation_pages
      || target >= c->view->known_bytes / AMNP_AJK_PAGE_SIZE
      || !c->view->allocated_pages[target]) {
    r.reasons = AMNP_AJK_U_VIEW;
    return r;
  }
  const uint8_t *table = amnp_amro_page(c, owner, &r);
  if (!table) {
    return r;
  }
  if (table[0] != 2 || table[1] != 1) {
    r.reasons |= AMNP_AJK_U_SCHEMA;
    return r;
  }
  if (!amnp_amro_step(c, &r)) {
    return r;
  }
  const uint32_t row = table[55];
  const uint32_t page_number = (uint32_t)table[56]
      | ((uint32_t)table[57] << 8) | ((uint32_t)table[58] << 16);
  const uint8_t *page = amnp_amro_page(c, page_number, &r);
  if (!page) {
    return r;
  }
  const uint32_t count = amnp_ajk_le16(page + 12);
  if (page[0] != 1 || page[1] != 1 || amnp_ajk_le16(page + 2) > AMNP_AJK_PAGE_SIZE
      || count > 255 || row >= count) {
    r.reasons |= AMNP_AJK_U_ROW;
    return r;
  }
  const size_t first = 14 + 2 * (size_t)count;
  size_t previous = AMNP_AJK_PAGE_SIZE, length = 0;
  const uint8_t *map = NULL;
  for (uint32_t i = 0; i < count; i++) {
    if (!amnp_amro_step(c, &r)) {
      return r;
    }
    const uint16_t word = amnp_ajk_le16(page + 14 + 2 * (size_t)i);
    const size_t start = word & 0x1fff;
    if (start < first || start > previous
        || (start == previous && (word & 0xe000) != 0xc000)) {
      r.reasons |= AMNP_AJK_U_ROW;
      return r;
    }
    if (i == row) {
      if (word & 0xe000) {
        r.reasons |= AMNP_AJK_U_ROW;
        return r;
      }
      map = page + start;
      length = previous - start;
    }
    previous = start;
  }
  if (!map || length < 5) {
    r.reasons |= AMNP_AJK_U_ROW;
    return r;
  }
  if (!amnp_amro_step(c, &r)) {
    return r;
  }
  if (map[0] == 0) {
    const uint64_t first_page = amnp_ajk_le32(map + 1);
    if (target < first_page || target - first_page >= (length - 5) * 8) {
      r.state = AMNP_AMRO_NOT_OWNED;
      return r;
    }
    const size_t bit = target - first_page;
    r.state = (map[5 + bit / 8] & (1u << (bit % 8))) ? AMNP_AMRO_OWNED : AMNP_AMRO_NOT_OWNED;
    return r;
  }
  if (map[0] != 1) {
    r.reasons |= AMNP_AJK_U_ROW;
    return r;
  }
  const uint32_t bits = (AMNP_AJK_PAGE_SIZE - 4) * 8;
  const size_t pointer = 1 + 4 * (size_t)(target / bits);
  if (!amnp_ajk_span(length, pointer, 4)) {
    r.state = AMNP_AMRO_NOT_OWNED;
    return r;
  }
  const uint32_t bitmap_page = amnp_ajk_le32(map + pointer);
  if (!bitmap_page) {
    r.state = AMNP_AMRO_NOT_OWNED;
    return r;
  }
  const uint8_t *indirect = amnp_amro_page(c, bitmap_page, &r);
  if (!indirect) {
    return r;
  }
  if (indirect[0] != 5 || indirect[1] != 1) {
    r.reasons |= AMNP_AJK_U_ROW;
    return r;
  }
  const size_t bit = target % bits;
  r.state = (indirect[4 + bit / 8] & (1u << (bit % 8))) ? AMNP_AMRO_OWNED : AMNP_AMRO_NOT_OWNED;
  return r;
}
#endif

/* Diagnostic consistency evidence only. No admission or block selection.
 * Reuses the frozen Apache-2.0 modern schema and key encoder; see its notices. */
#ifndef ACCESS_MODERN_MEMBERSHIP_DIAGNOSTIC_H
#define ACCESS_MODERN_MEMBERSHIP_DIAGNOSTIC_H

typedef struct {
  bool eligible, complete;
  uint32_t reasons, entries, data_pages, decoded_rows, present, missing;
  uint32_t unsupported_rows, flagged_rows, unsupported_pages, lookups;
  uint32_t first_missing_page, first_missing_row, required_pages;
  uint32_t not_owned, ownership_unknown, ownership_pages, ownership_steps;
} AMNP_AMRResult;
typedef void (*AMNP_AMRMissing)(uint32_t, uint32_t, uint32_t, uint32_t, void *);

static inline bool amnp_amr_flags(AMNP_AMTContext *c, const uint8_t *table, size_t length,
                             uint32_t leaf, uint8_t *flags, uint32_t *reason);
static inline bool amnp_amr_directory(const uint8_t *page, uint32_t owner);
static inline AMNP_AMRResult amnp_amr_leaf(AMNP_AMTContext *c, uint32_t number,
                                AMNP_AMRMissing observe, void *opaque);

/* Called only after the exact typed schema parser accepts this assembled TDEF.
 * Charge the repeated descriptor traversal; never infer flags from row counts. */
static inline bool amnp_amr_flags(AMNP_AMTContext *c, const uint8_t *table, size_t length,
                             uint32_t leaf, uint8_t *flags, uint32_t *reason) {
  const uint32_t physical = amnp_ajk_le32(table + 51);
  const uint32_t columns = amnp_ajk_le16(table + 45);
  size_t pos = 63 + 12 * (size_t)physical + 25 * (size_t)columns;
  for (uint32_t i = 0; i < columns; i++) {
    if (!amnp_amt_step(c, reason) || !amnp_ajk_span(length, pos, 2)) {
      return false;
    }
    const size_t bytes = amnp_ajk_le16(table + pos);
    pos += 2;
    if ((bytes & 1) || !amnp_ajk_span(length, pos, bytes)) {
      return false;
    }
    pos += bytes;
  }
  if (!amnp_ajk_span(length, pos, (size_t)physical * 52)) {
    return false;
  }
  uint32_t matches = 0;
  for (uint32_t i = 0; i < physical; i++) {
    if (!amnp_amt_step(c, reason)) {
      return false;
    }
    const uint8_t *descriptor = table + pos + (size_t)i * 52;
    if (amnp_ajk_le32(descriptor + 38) == leaf) {
      *flags = descriptor[46];
      matches++;
    }
  }
  return matches == 1 && !(*flags & ~0x8bu) && !(*flags & 2u);
}

/* An unsupported page never supplies a missing-record witness. */
static inline bool amnp_amr_directory(const uint8_t *page, uint32_t owner) {
  if (page[0] != 1 || page[1] != 1 || amnp_ajk_le16(page + 2) > AMNP_AJK_PAGE_SIZE
      || amnp_ajk_le32(page + 4) != owner) {
    return false;
  }
  const uint32_t count = amnp_ajk_le16(page + 12);
  const size_t first = 14 + 2 * (size_t)count;
  if (count > 255 || first > AMNP_AJK_PAGE_SIZE) {
    return false;
  }
  size_t previous = AMNP_AJK_PAGE_SIZE;
  for (uint32_t i = 0; i < count; i++) {
    const uint16_t word = amnp_ajk_le16(page + 14 + 2 * (size_t)i);
    const size_t offset = word & 0x1fff;
    if (offset < first || offset > previous
        || (offset == previous && (word & 0xe000) != 0xc000)) {
      return false;
    }
    previous = offset;
  }
  return true;
}

/* A complete single-leaf index which includes NULLs must contain every known,
 * supported live table-owned row. Unknown rows, overflow/storage rows and unknown
 * key encodings do not prove a contradiction. Extra stale entries are not
 * rejected by this observation, nor are declared scalar counts compared. */
static inline AMNP_AMRResult amnp_amr_leaf(AMNP_AMTContext *c, uint32_t number,
                                AMNP_AMRMissing observe, void *opaque) {
  AMNP_AMRResult result = {0};
  if (!c || !c->view || !c->budget) {
    result.reasons = AMNP_AJK_U_VIEW;
    return result;
  }
  const AMNP_AJKView *view = c->view;
  AMNP_AJKBudget *budget = c->budget;
  if (!amnp_ajk_view_ok(view, budget) || !amnp_ajk_map_ok(view)) {
    result.reasons = AMNP_AJK_U_VIEW;
    return result;
  }
  const uint8_t *leaf = amnp_ajk_page(view, number, budget, &result.reasons);
  if (!leaf) {
    return result;
  }
  if (leaf[0] != 4 || leaf[1] != 1 || amnp_ajk_le16(leaf + 2) > AMNP_AJK_PAGE_SIZE
      || amnp_ajk_le32(leaf + 12) || amnp_ajk_le32(leaf + 16) || amnp_ajk_le32(leaf + 20)
      || amnp_ajk_le16(leaf + 24)) {
    result.reasons |= AMNP_AJK_U_LEAF;
    return result;
  }
  const uint32_t owner = amnp_ajk_le32(leaf + 4);
  uint32_t required = number;
  size_t length = 0;
  uint8_t *table = amnp_amt_chain(c, owner, &length, &required, &result.reasons);
  AMNP_AJKSchema schema;
  uint8_t flags = 0;
  const bool schema_ok = table && amnp_amt_schema(c, table, length, number, &schema, &result.reasons)
      && amnp_amr_flags(c, table, length, number, &flags, &result.reasons);
  free(table);
  if (!schema_ok) {
    result.reasons |= AMNP_AJK_U_SCHEMA;
    return result;
  }
  uint32_t targets[AMNP_AJK_MAX_ENTRIES];
  uint8_t rows[AMNP_AJK_MAX_ENTRIES];
  uint32_t previous = 0;
  for (uint32_t end = 0; end < 453 * 8; end++) {
    if (!(leaf[27 + end / 8] & (1u << (end % 8)))) {
      continue;
    }
    if (end < previous + 5 || end > AMNP_AJK_PAGE_SIZE - 480
        || result.entries == AMNP_AJK_MAX_ENTRIES) {
      result.reasons |= AMNP_AJK_U_LEAF;
      return result;
    }
    if (!budget->reference_tests_left) {
      result.reasons |= AMNP_AJK_U_BUDGET;
      return result;
    }
    budget->reference_tests_left--;
    const uint8_t *reference = leaf + 480 + end - 4;
    targets[result.entries] = ((uint32_t)reference[0] << 16)
        | ((uint32_t)reference[1] << 8) | reference[2];
    rows[result.entries++] = reference[3];
    previous = end;
  }
  result.eligible = true;
  for (uint32_t page = 2; page < view->known_bytes / AMNP_AJK_PAGE_SIZE; page++) {
    if (!budget->page_tests_left) {
      result.reasons |= AMNP_AJK_U_BUDGET;
      return result;
    }
    budget->page_tests_left--;
    if (!view->allocated_pages[page]) {
      continue;
    }
    const uint8_t *data = view->data + (size_t)page * AMNP_AJK_PAGE_SIZE;
    if (data[0] != 1 || data[1] != 1 || amnp_ajk_le32(data + 4) != owner) {
      continue;
    }
    if (!amnp_amr_directory(data, owner)) {
      result.unsupported_pages++;
      continue;
    }
    result.data_pages++;
    bool present[256] = {false};
    for (uint32_t entry = 0; entry < result.entries; entry++) {
      if (!budget->reference_tests_left) {
        result.reasons |= AMNP_AJK_U_BUDGET;
        return result;
      }
      budget->reference_tests_left--;
      result.lookups++;
      if (targets[entry] == page) {
        present[rows[entry]] = true;
      }
    }
    const uint32_t count = amnp_ajk_le16(data + 12);
    for (uint32_t row = 0; row < count; row++) {
      if (!budget->reference_tests_left) {
        result.reasons |= AMNP_AJK_U_BUDGET;
        return result;
      }
      budget->reference_tests_left--;
      if (amnp_ajk_le16(data + 14 + (size_t)row * 2) & 0xe000) {
        result.flagged_rows++;
        continue;
      }
      uint8_t key[AMNP_AJK_MAX_KEY_BYTES];
      size_t key_length = 0;
      uint32_t reason = 0;
      if (!amnp_amt_row_key(data, owner, (uint8_t)row, &schema, key, &key_length, &reason)) {
        result.unsupported_rows++;
        continue;
      }
      result.decoded_rows++;
      if (present[row]) {
        result.present++;
        continue;
      }
      const AMNP_AMROwnedResult owned = amnp_amr_owned(c, owner, page);
      result.ownership_pages += owned.pages;
      result.ownership_steps += owned.steps;
      if (owned.state != AMNP_AMRO_OWNED) {
        result.not_owned += owned.state == AMNP_AMRO_NOT_OWNED;
        result.ownership_unknown += owned.state == AMNP_AMRO_UNKNOWN;
        result.reasons |= owned.reasons;
        if (owned.reasons & AMNP_AJK_U_BUDGET) {
          return result;
        }
        continue;
      }
      if (owned.required_pages > result.required_pages) {
        result.required_pages = owned.required_pages;
      }
      if (!result.missing) {
        result.first_missing_page = page;
        result.first_missing_row = row;
      }
      result.missing++;
      const uint32_t dependency = (required > page ? required : page) + 1;
      if (dependency > result.required_pages) {
        result.required_pages = dependency;
      }
      if (observe) {
        observe(number, owner, page, row, opaque);
      }
    }
  }
  result.complete = true;
  return result;
}
#endif

/* SPDX-License-Identifier: Apache-2.0
 * Rooted-index evidence; not row-membership or general file validation.
 * Index format/order derives from Jackcess 629675eb2c3c2801b669a418637a53fc391f3ef8.
 * See THIRD_PARTY_NOTICES. Unsupported is always UNKNOWN.
 */
#ifndef ACCESS_ROOTED_INDEX_DIAGNOSTIC_H
#define ACCESS_ROOTED_INDEX_DIAGNOSTIC_H

enum {
  AMNP_ARI_U_VIEW=1u, AMNP_ARI_U_SCHEMA=2u, AMNP_ARI_U_UNREAD=4u, AMNP_ARI_U_FREE=8u,
  AMNP_ARI_U_PAGE=16u, AMNP_ARI_U_ENTRY=32u, AMNP_ARI_U_CYCLE=64u, AMNP_ARI_U_SHARED=128u,
  AMNP_ARI_U_DANGLING=256u, AMNP_ARI_U_EMPTY=512u, AMNP_ARI_U_BUDGET=1024u,
  AMNP_ARI_U_MEMORY=2048u, AMNP_ARI_U_ROOT=4096u, AMNP_ARI_U_ROWID=8192u
};
enum { AMNP_ARI_C_ORDER=1u, AMNP_ARI_C_SEPARATOR=2u, AMNP_ARI_C_PEER=4u, AMNP_ARI_C_TYPE=8u };
typedef struct {
  AMNP_AJKState state;
  uint32_t unknown, conflicts, conflict_kinds, index_pages, entries;
  uint32_t comparisons, edges, required_known_pages, page_work, reference_work;
  uint8_t dependencies[AMNP_AJK_MAX_PAGES/8];
} AMNP_ARIResult;
typedef struct {
  const uint8_t *page;
  uint16_t start, stored, prefix, key_bytes;
  uint32_t row_page, child;
  uint8_t row;
} AMNP_ARIEntry;
typedef struct {
  bool leaf, parsed;
  uint32_t previous, next, tail, count;
  bool edge_valid[AMNP_AJK_MAX_ENTRIES+1];
  AMNP_ARIEntry *first, *last;
  AMNP_ARIEntry entries[AMNP_AJK_MAX_ENTRIES];
} AMNP_ARIPage;
typedef struct {
  const AMNP_AJKView *view;
  AMNP_AJKBudget *budget;
  AMNP_ARIResult result;
  AMNP_ARIPage *pages[AMNP_AJK_MAX_PAGES];
  uint32_t parent[AMNP_AJK_MAX_PAGES], stack[AMNP_AJK_MAX_PAGES], cursor[AMNP_AJK_MAX_PAGES];
  uint8_t color[AMNP_AJK_MAX_PAGES];
  uint32_t leaves[AMNP_AJK_MAX_PAGES], leaf_count;
  uint32_t owner;
} AMNP_ARIWork;
typedef struct { uint32_t owner, index, root, required; } AMNP_ARIRoot;
typedef struct {
  bool complete_scan;
  uint32_t tables, unsupported_tables, roots, compatible, conflicting, unknown;
  uint32_t discovery_page_work, discovery_reference_work, page_work, reference_work;
  uint32_t discovery_pages, chain_pages, chain_copies, schema_steps;
} AMNP_ARIScan;
typedef void (*AMNP_ARIObserve)(const AMNP_ARIRoot *, const AMNP_ARIResult *, void *);

static inline bool amnp_ari_step(AMNP_ARIWork *w);
static inline uint8_t amnp_ari_byte(const AMNP_ARIEntry *e, size_t offset);
static inline bool amnp_ari_compare(AMNP_ARIWork *w, const AMNP_ARIEntry *a, const AMNP_ARIEntry *b, int *order);
static inline AMNP_ARIPage *amnp_ari_page(AMNP_ARIWork *w, uint32_t number);
static inline AMNP_ARIResult amnp_ari_tree(const AMNP_AJKView *v, AMNP_AJKBudget *b, const AMNP_ARIRoot *root);
static inline AMNP_ARIScan amnp_ari_scan(const AMNP_AJKView *v, AMNP_AJKBudget *b, AMNP_ARIObserve observer, void *opaque);

static inline bool amnp_ari_step(AMNP_ARIWork *w) {
  if (!w->budget->reference_tests_left) {
    w->result.unknown |= AMNP_ARI_U_BUDGET;
    return false;
  }
  w->budget->reference_tests_left--;
  return true;
}

static inline void amnp_ari_dependency(AMNP_ARIWork *w, uint32_t page) {
  w->result.dependencies[page/8] |= (uint8_t)(1u << (page%8));
  if (page+1 > w->result.required_known_pages) {
    w->result.required_known_pages = page+1;
  }
}

static inline void amnp_ari_conflict(AMNP_ARIWork *w, uint32_t kind) {
  w->result.conflicts++;
  w->result.conflict_kinds |= kind;
}

/* The prefix belongs to the first full entry, not to the preceding entry. */
static inline uint8_t amnp_ari_byte(const AMNP_ARIEntry *e, size_t offset) {
  return offset < e->prefix ? e->page[480+offset]
      : e->page[480+e->start+offset-e->prefix];
}

static inline uint32_t amnp_ari_be(const AMNP_ARIEntry *e, size_t offset, size_t count) {
  uint32_t value = 0;
  for (size_t i = 0; i < count; i++) {
    value = (value << 8) | amnp_ari_byte(e,offset+i);
  }
  return value;
}

/* Encoded key order followed by original (page,row), never the node child id. */
static inline bool amnp_ari_compare(AMNP_ARIWork *w, const AMNP_ARIEntry *a, const AMNP_ARIEntry *b, int *order) {
  if (!amnp_ari_step(w)) {
    return false;
  }
  w->result.comparisons++;
  size_t n = a->key_bytes < b->key_bytes ? a->key_bytes : b->key_bytes;
  for (size_t i = 0; i < n; i++) {
    if (!amnp_ari_step(w)) {
      return false;
    }
    const uint8_t x = amnp_ari_byte(a,i), y = amnp_ari_byte(b,i);
    if (x != y) {
      *order = x < y ? -1 : 1;
      return true;
    }
  }
  *order = a->key_bytes < b->key_bytes ? -1 : a->key_bytes > b->key_bytes ? 1
      : a->row_page < b->row_page ? -1 : a->row_page > b->row_page ? 1
      : a->row < b->row ? -1 : a->row > b->row ? 1 : 0;
  return true;
}

static inline AMNP_ARIPage *amnp_ari_page(AMNP_ARIWork *w, uint32_t number) {
  const AMNP_AJKView *v = w->view;
  if (number < 2 || number >= v->allocation_pages || number >= v->known_bytes/AMNP_AJK_PAGE_SIZE) {
    w->result.unknown |= AMNP_ARI_U_UNREAD;
    return NULL;
  }
  if (w->pages[number]) {
    return w->pages[number]->parsed ? w->pages[number] : NULL;
  }
  if (!w->budget->page_tests_left) {
    w->result.unknown |= AMNP_ARI_U_BUDGET;
    return NULL;
  }
  w->budget->page_tests_left--;
  if (!v->allocated_pages[number]) {
    w->result.unknown |= AMNP_ARI_U_FREE;
    return NULL;
  }
  amnp_ari_dependency(w,number);
  const uint8_t *p = v->data + (size_t)number*AMNP_AJK_PAGE_SIZE;
  if (!amnp_core_take(w->budget, (sizeof(AMNP_ARIPage)+4095)/4096, 0)) {
    w->result.unknown |= AMNP_ARI_U_BUDGET; return NULL;
  }
  AMNP_ARIPage *out = calloc(1,sizeof(*out));
  if (!out) {
    w->result.unknown |= AMNP_ARI_U_MEMORY;
    return NULL;
  }
  w->pages[number] = out;
  w->result.index_pages++;
  if ((p[0] != 3 && p[0] != 4) || p[1] != 1 || amnp_ajk_le32(p+4) != w->owner
      || amnp_ajk_le16(p+2) > AMNP_AJK_PAGE_SIZE) {
    /* Required by a discovered TDEF root or parsed node child link.
     * Keep old UNKNOWN/traversal accounting; only type is contradictory. */
    if (p[0] != 3 && p[0] != 4) {
      amnp_ari_conflict(w,AMNP_ARI_C_TYPE);
    }
    w->result.unknown |= AMNP_ARI_U_PAGE;
    return NULL;
  }
  out->leaf = p[0] == 4;
  out->previous = amnp_ajk_le32(p+12); out->next = amnp_ajk_le32(p+16); out->tail = amnp_ajk_le32(p+20);
  if (out->leaf && out->tail) {
    w->result.unknown |= AMNP_ARI_U_PAGE;
    return NULL;
  }
  uint32_t previous = 0;
  const uint32_t common = amnp_ajk_le16(p+24), trailer = out->leaf ? 4 : 8;
  for (uint32_t byte = 0; byte < 453; byte++) {
    if (!amnp_ari_step(w)) {
      return NULL;
    }
    for (uint32_t bit = 0; bit < 8; bit++) {
      if (!(p[27+byte] & (1u << bit))) {
        continue;
      }
      if (!amnp_ari_step(w)) {
        return NULL;
      }
      const uint32_t end = byte*8+bit, prefix = out->count ? common : 0;
      if (end <= previous || end > AMNP_AJK_PAGE_SIZE-480 || out->count == AMNP_AJK_MAX_ENTRIES
          || prefix > AMNP_AJK_PAGE_SIZE-480 || end-previous+prefix < trailer
          || end-previous+prefix > AMNP_AJK_PAGE_SIZE-480
          || (!out->count && common > end)) {
        w->result.unknown |= AMNP_ARI_U_ENTRY;
        return NULL;
      }
      AMNP_ARIEntry *entry = &out->entries[out->count];
      *entry = (AMNP_ARIEntry){.page=p,.start=(uint16_t)previous,.stored=(uint16_t)(end-previous),
          .prefix=(uint16_t)prefix,.key_bytes=(uint16_t)(end-previous+prefix-trailer)};
      entry->row_page = amnp_ari_be(entry,entry->key_bytes,3);
      entry->row = amnp_ari_byte(entry,entry->key_bytes+3);
      if (!out->leaf) {
        entry->child = amnp_ari_be(entry,entry->key_bytes+4,4);
      }
      if (entry->row_page < 2 || entry->row_page >= v->allocation_pages
          || !v->allocated_pages[entry->row_page]) {
        w->result.unknown |= AMNP_ARI_U_ROWID;
      }
      if (out->count) {
        int cmp;
        if (!amnp_ari_compare(w,&out->entries[out->count-1],entry,&cmp)) {
          return NULL;
        }
        if (cmp >= 0) {
          amnp_ari_conflict(w,AMNP_ARI_C_ORDER);
        }
      }
      previous = end; out->count++; w->result.entries++;
    }
  }
  if (!out->count && (common || !out->leaf)) {
    w->result.unknown |= AMNP_ARI_U_EMPTY;
    return NULL;
  }
  out->parsed = true;
  if (out->count) {
    out->first = &out->entries[0];
    if (out->leaf || !out->tail) {
      out->last = &out->entries[out->count-1];
    }
  }
  return out;
}

static inline uint32_t amnp_ari_children(const AMNP_ARIPage *p) {
  return p->leaf ? 0 : p->count+(p->tail != 0);
}

static inline uint32_t amnp_ari_child(const AMNP_ARIPage *p, uint32_t i) {
  return i < p->count ? p->entries[i].child : p->tail;
}

static inline AMNP_ARIResult amnp_ari_tree(const AMNP_AJKView *v, AMNP_AJKBudget *b, const AMNP_ARIRoot *root) {
  AMNP_ARIResult failure = {.unknown=AMNP_ARI_U_VIEW};
  if (!root || !amnp_ajk_view_ok(v,b) || !amnp_ajk_map_ok(v)) {
    return failure;
  }
  const uint32_t pages_before = b->page_tests_left, refs_before = b->reference_tests_left;
  if (!amnp_core_take(b, (sizeof(AMNP_ARIWork)+4095)/4096,
      2*AMNP_AJK_MAX_PAGES + v->map_metadata_count)) {
    failure.unknown = AMNP_ARI_U_BUDGET; return failure;
  }
  AMNP_ARIWork *w = calloc(1,sizeof(*w));
  if (!w) {
    failure.unknown = AMNP_ARI_U_MEMORY;
    return failure;
  }
  w->view=v; w->budget=b; w->owner=root->owner;
  for (size_t i=0;i<v->map_metadata_count;i++) {
    amnp_ari_dependency(w,v->map_metadata_pages[i]);
  }
  /* Descriptor discovery inspects the complete known view. Do not advertise
   * a shorter certificate than this conservative discovery dependency scope. */
  for (uint32_t i=0;i<root->required && i<v->known_bytes/AMNP_AJK_PAGE_SIZE;i++) {
    amnp_ari_dependency(w,i);
  }
  uint32_t depth=0;
  AMNP_ARIPage *first = amnp_ari_page(w,root->root);
  if (first) {
    w->stack[depth++]=root->root; w->color[root->root]=1;
    if (first->leaf) {
      w->leaves[w->leaf_count++]=root->root;
    }
  }
  while (depth && !(w->result.unknown & AMNP_ARI_U_BUDGET)) {
    const uint32_t number=w->stack[depth-1];
    AMNP_ARIPage *p=w->pages[number];
    if (w->cursor[number] < amnp_ari_children(p)) {
      const uint32_t edge=w->cursor[number]++, child=amnp_ari_child(p,edge);
      if (!amnp_ari_step(w)) {
        break;
      }
      w->result.edges++;
      if (child < 2 || child >= v->allocation_pages) {
        w->result.unknown |= AMNP_ARI_U_DANGLING;
        continue;
      }
      if (w->color[child]) {
        w->result.unknown |= w->color[child]==1 ? AMNP_ARI_U_CYCLE : AMNP_ARI_U_SHARED;
        continue;
      }
      w->parent[child]=number;
      AMNP_ARIPage *cp=amnp_ari_page(w,child);
      w->color[child]=cp ? 1 : 2;
      if (cp) {
        p->edge_valid[edge]=true;
        if (cp->leaf) {
          w->leaves[w->leaf_count++]=child;
        }
        w->stack[depth++]=child;
      }
      continue;
    }
    if (!p->leaf) {
      AMNP_ARIEntry *previous_last=NULL;
      uint32_t previous_child=0;
      for (uint32_t i=0;i<amnp_ari_children(p);i++) {
        uint32_t child=amnp_ari_child(p,i);
        AMNP_ARIPage *cp=child<AMNP_AJK_MAX_PAGES ? w->pages[child] : NULL;
        if (!p->edge_valid[i] || !cp || !cp->parsed || w->color[child]!=2 || w->parent[child]!=number
            || !cp->first || !cp->last) {
          w->result.unknown |= AMNP_ARI_U_EMPTY|AMNP_ARI_U_DANGLING;
          previous_last=NULL; previous_child=0;
          continue;
        }
        int cmp;
        if (i<p->count && amnp_ari_compare(w,&p->entries[i],cp->last,&cmp) && cmp!=0) {
          amnp_ari_conflict(w,AMNP_ARI_C_SEPARATOR);
        }
        if (previous_last) {
          if (amnp_ari_compare(w,previous_last,cp->first,&cmp) && cmp>=0) {
            amnp_ari_conflict(w,AMNP_ARI_C_ORDER);
          }
          if (w->pages[previous_child]->next!=child || cp->previous!=previous_child) {
            amnp_ari_conflict(w,AMNP_ARI_C_PEER);
          }
        }
        previous_last=cp->last; previous_child=child;
        if (i==p->count) {
          p->last=cp->last;
          if (p->count && amnp_ari_compare(w,&p->entries[p->count-1],p->last,&cmp) && cmp>=0) {
            amnp_ari_conflict(w,AMNP_ARI_C_ORDER);
          }
        }
      }
    }
    w->color[number]=2; depth--;
  }
  for (uint32_t number=2;number<v->known_bytes/AMNP_AJK_PAGE_SIZE;number++) {
    AMNP_ARIPage *p=w->pages[number];
    if (!p || !p->parsed || !w->color[number]) {
      continue;
    }
    for (unsigned direction=0;direction<2;direction++) {
      uint32_t peer=direction ? p->next : p->previous;
      if (!peer) {
        continue;
      }
      if (!amnp_ari_step(w)) {
        break;
      }
      w->result.edges++;
      if (peer==number) {
        w->result.unknown |= AMNP_ARI_U_CYCLE;
        continue;
      }
      /* Only root-reachable peers belong to this index. Do not manufacture a
       * completed tree by following links into an otherwise unproved branch. */
      AMNP_ARIPage *q=peer<AMNP_AJK_MAX_PAGES ? w->pages[peer] : NULL;
      if (!q || !q->parsed || !w->color[peer] || p->leaf!=q->leaf
          || (!p->leaf && w->parent[number]!=w->parent[peer])) {
        w->result.unknown |= AMNP_ARI_U_DANGLING;
        continue;
      }
      if ((direction ? q->previous : q->next)!=number) {
        amnp_ari_conflict(w,AMNP_ARI_C_PEER);
      }
      AMNP_ARIEntry *left=direction ? p->last : q->last, *right=direction ? q->first : p->first;
      int cmp;
      if (!left || !right) {
        w->result.unknown |= AMNP_ARI_U_EMPTY;
      } else if (amnp_ari_compare(w,left,right,&cmp) && cmp>=0) {
        amnp_ari_conflict(w,AMNP_ARI_C_ORDER);
      }
    }
  }
  if (!w->result.unknown) {
    for (uint32_t i=0;i<w->leaf_count;i++) {
      if (!amnp_ari_step(w)) {
        break;
      }
      AMNP_ARIPage *p=w->pages[w->leaves[i]];
      const uint32_t previous=i ? w->leaves[i-1] : 0;
      const uint32_t next=i+1<w->leaf_count ? w->leaves[i+1] : 0;
      if (p->previous!=previous || p->next!=next) {
        amnp_ari_conflict(w,AMNP_ARI_C_PEER);
      }
      if (i) {
        AMNP_ARIPage *left=w->pages[previous];
        int cmp;
        if (!left->last || !p->first) {
          w->result.unknown |= AMNP_ARI_U_EMPTY;
        } else if (amnp_ari_compare(w,left->last,p->first,&cmp) && cmp>=0) {
          amnp_ari_conflict(w,AMNP_ARI_C_ORDER);
        }
      }
    }
  }
  w->result.state=w->result.conflicts ? AMNP_AJK_KNOWN_CONFLICT
      : w->result.unknown ? AMNP_AJK_UNKNOWN : AMNP_AJK_COMPLETE_SUPPORTED;
  w->result.page_work=pages_before-b->page_tests_left;
  w->result.reference_work=refs_before-b->reference_tests_left;
  AMNP_ARIResult result=w->result;
  for (uint32_t i=0;i<AMNP_AJK_MAX_PAGES;i++) {
    free(w->pages[i]);
  }
  free(w);
  return result;
}

/* Discover physical roots without choosing a codec or column name. Root
 * descriptors are not row-membership or ownership proofs. */
static inline AMNP_ARIScan amnp_ari_scan(const AMNP_AJKView *v, AMNP_AJKBudget *b, AMNP_ARIObserve observer, void *opaque) {
  AMNP_ARIScan result={0};
  if (!amnp_ajk_view_ok(v,b) || !amnp_ajk_map_ok(v)) {
    return result;
  }
  const uint32_t pages_before=b->page_tests_left,refs_before=b->reference_tests_left;
  if (!amnp_core_take(b, (sizeof(AMNP_AMTContext) +
      (size_t)AMNP_AJK_MAX_PAGES*32*sizeof(AMNP_ARIRoot) +
      AMNP_AJK_MAX_PAGES*sizeof(uint32_t)+4095)/4096, 0)) { return result; }
  AMNP_AMTContext *c=calloc(1,sizeof(*c));
  AMNP_ARIRoot *roots=calloc((size_t)AMNP_AJK_MAX_PAGES*32,sizeof(*roots));
  uint32_t *root_counts=calloc(AMNP_AJK_MAX_PAGES,sizeof(*root_counts));
  if (!c || !roots || !root_counts) {
    free(c); free(roots); free(root_counts);
    return result;
  }
  c->view=v; c->budget=b;
  uint32_t reason=0;
  result.complete_scan=amnp_amt_incoming(c,&reason);
  for (uint32_t owner=2;owner<v->known_bytes/AMNP_AJK_PAGE_SIZE && result.complete_scan;owner++) {
    if (!b->page_tests_left) {
      result.complete_scan=false;
      break;
    }
    b->page_tests_left--;
    const uint8_t *header=v->data+(size_t)owner*AMNP_AJK_PAGE_SIZE;
    if (!v->allocated_pages[owner] || header[0]!=2 || header[1]!=1 || c->incoming[owner]) {
      continue;
    }
    result.tables++;
    uint32_t required=owner;
    size_t length=0;
    uint8_t *table=amnp_amt_chain(c,owner,&length,&required,&reason);
    bool okay=table!=NULL;
    uint32_t columns=okay ? amnp_ajk_le16(table+45) : 0;
    uint32_t physical=okay ? amnp_ajk_le32(table+51) : 0;
    uint32_t logical=okay ? amnp_ajk_le32(table+47) : 0;
    okay=okay && columns<=AMNP_AJK_MAX_COLUMNS && physical<=32 && physical<=logical && logical<=32;
    size_t offset=63+12*(size_t)physical+25*(size_t)columns;
    okay=okay && amnp_ajk_span(length,0,offset);
    for (uint32_t i=0;i<columns && okay;i++) {
      okay=amnp_amt_step(c,&reason) && amnp_ajk_span(length,offset,2);
      if (!okay) {
        break;
      }
      const size_t bytes=amnp_ajk_le16(table+offset);
      offset+=2;
      okay=!(bytes&1) && amnp_ajk_span(length,offset,bytes);
      offset+=bytes;
    }
    okay=okay && amnp_ajk_span(length,offset,52*(size_t)physical);
    if (!okay) {
      result.unsupported_tables++;
    } else {
      for (uint32_t i=0;i<physical;i++) {
        if (!amnp_amt_step(c,&reason)) {
          result.complete_scan=false;
          break;
        }
        uint32_t root=amnp_ajk_le32(table+offset+52*(size_t)i+38);
        roots[result.roots++]=(AMNP_ARIRoot){owner,i,root,(uint32_t)(v->known_bytes/AMNP_AJK_PAGE_SIZE)};
        if (root<AMNP_AJK_MAX_PAGES) {
          root_counts[root]++;
        }
      }
    }
    free(table);
    if (reason&AMNP_AJK_U_BUDGET) {
      result.complete_scan=false;
    }
  }
  if (c->allocation_failed) { result.complete_scan=false; }
  result.discovery_page_work=pages_before-b->page_tests_left;
  result.discovery_reference_work=refs_before-b->reference_tests_left;
  result.discovery_pages=c->discovery_pages; result.chain_pages=c->chain_pages;
  result.chain_copies=c->chain_copies; result.schema_steps=c->schema_steps;
  for (uint32_t i=0;i<result.roots;i++) {
    AMNP_ARIRoot *root=&roots[i];
    AMNP_ARIResult one={0};
    if (!result.complete_scan || root->root<2 || root->root>=v->allocation_pages
        || root_counts[root->root]!=1) {
      one.unknown=AMNP_ARI_U_ROOT;
    } else {
      one=amnp_ari_tree(v,b,root);
    }
    result.compatible+=one.state==AMNP_AJK_COMPLETE_SUPPORTED;
    result.conflicting+=one.state==AMNP_AJK_KNOWN_CONFLICT;
    result.unknown+=one.state==AMNP_AJK_UNKNOWN;
    if (observer) {
      observer(root,&one,opaque);
    }
  }
  result.page_work=pages_before-b->page_tests_left;
  result.reference_work=refs_before-b->reference_tests_left;
  free(c); free(roots); free(root_counts);
  return result;
}
#endif

#endif

/* Optional modern proposal proof with caller-reserved work. Unsupported evidence
 * is not a contradiction. See THIRD_PARTY_NOTICES. No publication/parser policy. */
#ifndef ACCESS_MODERN_NATIVE_PROOF_H
#define ACCESS_MODERN_NATIVE_PROOF_H



typedef enum {
  AMNP_UNKNOWN = 0, AMNP_CONTRADICTION, AMNP_CERTIFIED
} AccessModernProofState;
enum {
  AMNP_U_VIEW = 1u, AMNP_U_BUDGET = 2u, AMNP_U_MEMORY = 4u,
  AMNP_U_NO_CROSS = 8u, AMNP_U_CHANGED = 16u, AMNP_U_CERTIFICATE = 32u
};
enum { AMNP_C_KEY = 1u, AMNP_C_MEMBERSHIP = 2u, AMNP_C_TYPE = 4u };

/* Only the existing native inline allocation witness is supported initially.
 * physical[] holds REAL block numbers, not apparent indexes. */
typedef struct {
  AMNP_AJKView logical;
  size_t data_capacity;
  const uint64_t *physical;
  size_t physical_count;
  uint64_t image_blocks;
  uint32_t retained_pages;
} AccessModernProofView;
typedef struct {
  uint32_t page_allowance, reference_allowance;
} AccessModernProofAllowance;
typedef struct {
  uint32_t leaf, owner, fields[27];
  unsigned char leaf_sha256[SHA256_DIGEST_LENGTH];
} AccessModernProofCertificate;
typedef struct {
  AccessModernProofState state;
  uint32_t reasons, contradictions, required_pages, certificates;
  uint32_t key_unknown, membership_unknown, root_unknown, other_root_conflicts;
  uint32_t key_conflicts, missing_rows, type_conflicts;
  uint32_t membership_eligible, membership_complete, roots;
  uint32_t membership_unsupported_rows, membership_unsupported_pages;
  uint32_t membership_flagged_rows, membership_ownership_unknown;
  uint32_t key_unknown_leaves, root_unknown_roots, unsupported_tables;
  bool traversal_complete;
  uint64_t reserved_copies, reserved_pages, reserved_references;
  uint64_t helper_pages, helper_references, helper_chain_copies;
  unsigned char dependency_sha256[SHA256_DIGEST_LENGTH];
  unsigned char physical_sha256[SHA256_DIGEST_LENGTH];
  unsigned char certificates_sha256[SHA256_DIGEST_LENGTH];
} AccessModernProofResult;
typedef struct {
  AccessModernProofState state;
  uint32_t reasons, contradictions, required_pages;
  AccessModernProofResult full, fresh;
} AccessModernProofPair;
typedef struct {
  AccessModernProofResult *result;
} AccessModernProofRoots;

static inline bool access_modern_proof_shape(const AccessModernProofView *v);
static inline bool access_modern_proof_reserve(const AccessModernProofView *v,
    const AccessModernProofAllowance *allowance, AccessPendingProgress *lifetime,
    AccessModernProofResult *result);
static inline void access_modern_proof_fields(const AMNP_AJKResult *r,
                                             uint32_t fields[27]);
static inline void access_modern_proof_root(const AMNP_ARIRoot *root,
    const AMNP_ARIResult *r, void *opaque);
static inline AccessModernProofResult access_modern_proof_view(
    const AccessModernProofView *v, const AccessModernProofAllowance *allowance,
    AccessPendingProgress *lifetime, AccessModernProofCertificate *certificates,
    size_t capacity);
static inline AccessModernProofPair access_modern_proof_pair(
    const AccessModernProofView *full, const AccessModernProofView *fresh,
    const AccessModernProofAllowance *allowance, AccessPendingProgress *lifetime);

/* Scalar checks only: no view/map bytes are accessed before reservation. */
static inline bool access_modern_proof_shape(const AccessModernProofView *v) {
  if (!v) {
    return false;
  }
  const AMNP_AJKView *x = &v->logical;
  const size_t known = x->known_bytes / AMNP_AJK_PAGE_SIZE;
  return x->data && x->allocated_pages && x->map_metadata_pages && v->physical
      && x->page_size == AMNP_AJK_PAGE_SIZE
      && x->known_bytes % AMNP_AJK_PAGE_SIZE == 0
      && known >= 2 && known <= AMNP_AJK_MAX_PAGES
      && v->data_capacity >= x->known_bytes
      && x->current_prefix_pages >= 2 && x->current_prefix_pages <= known
      && v->retained_pages >= x->current_prefix_pages && v->retained_pages <= known
      && x->allocation_pages >= known && x->allocation_pages <= AMNP_AJK_MAX_PAGES
      && x->allocation_capacity >= x->allocation_pages && x->allocation_complete
      && x->map_metadata_count == 2 && v->physical_count == known
      && v->image_blocks > 0 && v->image_blocks <= INT64_MAX
      && !x->encoding_key && !x->encoded && !x->unsupported_encoding
      && ((x->version == 1 && !x->ace)
          || (x->ace && (x->version == 2 || x->version == 3
                        || x->version == 5 || x->version == 6)));
}

/* Conservative reservations are SPENT, never refunded. Inherited page work
 * already charges schema copies; reserve a copy for every possible page unit.
 * Map uniqueness is bounded quadratic work and is reserved before traversal. */
static inline bool access_modern_proof_reserve(const AccessModernProofView *v,
    const AccessModernProofAllowance *allowance, AccessPendingProgress *lifetime,
    AccessModernProofResult *result) {
  if (!allowance || !lifetime || !allowance->page_allowance
      || !allowance->reference_allowance) {
    return false;
  }
  const uint64_t known = v->physical_count;
  const uint64_t comparisons = known * (known - 1) / 2;
  const uint64_t copies = (uint64_t)allowance->page_allowance + known;
  const uint64_t pages = (uint64_t)allowance->page_allowance + 4 * known + 32;
  const uint64_t refs = (uint64_t)allowance->reference_allowance
      + comparisons + 4 * known + 32;
  if (!access_directed_charge(lifetime, 1, copies, pages, refs)) {
    return false;
  }
  result->reserved_copies = copies;
  result->reserved_pages = pages;
  result->reserved_references = refs;
  return true;
}

static inline void access_modern_proof_fields(const AMNP_AJKResult *r,
                                             uint32_t fields[27]) {
  size_t n = 0;
#define AMNP_FIELD(f) fields[n++] = (uint32_t)r->f
  AMNP_FIELD(state); AMNP_FIELD(unknown_reasons); AMNP_FIELD(references);
  AMNP_FIELD(matches); AMNP_FIELD(conflicts); AMNP_FIELD(unknowns);
  AMNP_FIELD(unvisited_references); AMNP_FIELD(complete_indexes);
  AMNP_FIELD(conflicting_indexes); AMNP_FIELD(unknown_indexes);
  AMNP_FIELD(free_pages_skipped); AMNP_FIELD(free_leaf_skips);
  AMNP_FIELD(free_owner_skips); AMNP_FIELD(free_target_skips);
  AMNP_FIELD(old_to_new.matches); AMNP_FIELD(old_to_new.conflicts);
  AMNP_FIELD(old_to_new.unknowns); AMNP_FIELD(new_to_old.matches);
  AMNP_FIELD(new_to_old.conflicts); AMNP_FIELD(new_to_old.unknowns);
  AMNP_FIELD(old_internal.matches); AMNP_FIELD(old_internal.conflicts);
  AMNP_FIELD(old_internal.unknowns); AMNP_FIELD(new_internal.matches);
  AMNP_FIELD(new_internal.conflicts); AMNP_FIELD(new_internal.unknowns);
  AMNP_FIELD(required_known_pages);
#undef AMNP_FIELD
}

static inline void access_modern_proof_root(const AMNP_ARIRoot *root,
    const AMNP_ARIResult *r, void *opaque) {
  AccessModernProofResult *out = ((AccessModernProofRoots *)opaque)->result;
  (void)root;
  out->roots++;
  out->root_unknown |= r->unknown;
  out->root_unknown_roots += r->unknown != 0;
  if (r->conflict_kinds & AMNP_ARI_C_TYPE) {
    out->type_conflicts++;
    out->contradictions |= AMNP_C_TYPE;
  }
  /* Other encoded-tree conflicts are observations, not newly authorized vetoes. */
  out->other_root_conflicts |= r->conflict_kinds & ~AMNP_ARI_C_TYPE;
  if (r->unknown & (AMNP_ARI_U_BUDGET | AMNP_ARI_U_MEMORY)) {
    out->reasons |= (r->unknown & AMNP_ARI_U_BUDGET) ? AMNP_U_BUDGET : AMNP_U_MEMORY;
  }
}

static inline AccessModernProofResult access_modern_proof_view(
    const AccessModernProofView *v, const AccessModernProofAllowance *allowance,
    AccessPendingProgress *lifetime, AccessModernProofCertificate *certificates,
    size_t capacity) {
  AccessModernProofResult out = {0};
  if (!access_modern_proof_shape(v) || !certificates
      || capacity < v->physical_count) {
    out.reasons = AMNP_U_VIEW;
    return out;
  }
  if (!access_modern_proof_reserve(v, allowance, lifetime, &out)) {
    out.reasons = AMNP_U_BUDGET;
    return out;
  }
  const AMNP_AJKView *x = &v->logical;
  const uint32_t known = (uint32_t)v->physical_count;
  if (x->map_metadata_pages[0] != 0 || x->map_metadata_pages[1] != 1
      || !x->allocated_pages[0] || !x->allocated_pages[1]) {
    out.reasons = AMNP_U_VIEW;
    return out;
  }
  for (uint32_t page = 0; page < known; page++) {
    if (v->physical[page] >= v->image_blocks) {
      out.reasons = AMNP_U_VIEW;
      return out;
    }
    for (uint32_t previous = 0; previous < page; previous++) {
      if (v->physical[page] == v->physical[previous]) {
        out.reasons = AMNP_U_VIEW;
        return out;
      }
    }
  }
  AMNP_AJKBudget budget = {allowance->page_allowance, allowance->reference_allowance};
  AMNP_AMTContext *context = calloc(1, sizeof(*context));
  if (!context) {
    out.reasons = AMNP_U_MEMORY;
    return out;
  }
  context->view = x;
  context->budget = &budget;
  uint32_t incoming_reason = 0;
  out.traversal_complete = amnp_amt_incoming(context, &incoming_reason);
  out.key_unknown |= incoming_reason;
  out.required_pages = v->retained_pages;
  if (!out.traversal_complete) {
    out.reasons |= AMNP_U_BUDGET;
  }
  for (uint32_t page = 2; page < known && out.traversal_complete; page++) {
    if (!budget.page_tests_left) {
      out.reasons |= AMNP_U_BUDGET;
      out.traversal_complete = false;
      break;
    }
    budget.page_tests_left--;
    if (!x->allocated_pages[page] || (x->data[(size_t)page * AMNP_AJK_PAGE_SIZE] & 7) != 4) {
      continue;
    }
    const AMNP_AJKResult key = amnp_amt_key_leaf(context, page);
    out.key_unknown |= key.unknown_reasons;
    out.key_unknown_leaves += key.state == AMNP_AJK_UNKNOWN;
    out.key_conflicts += key.conflicts;
    if (key.conflicts) {
      out.contradictions |= AMNP_C_KEY;
    }
    if (key.state == AMNP_AJK_COMPLETE_SUPPORTED
        && (key.old_to_new.matches || key.new_to_old.matches)) {
      AccessModernProofCertificate *cert = &certificates[out.certificates++];
      cert->leaf = page;
      cert->owner = amnp_ajk_le32(x->data + (size_t)page * AMNP_AJK_PAGE_SIZE + 4);
      SHA256(x->data + (size_t)page * AMNP_AJK_PAGE_SIZE,
             AMNP_AJK_PAGE_SIZE, cert->leaf_sha256);
      access_modern_proof_fields(&key, cert->fields);
      if (key.required_known_pages > out.required_pages) {
        out.required_pages = key.required_known_pages;
      }
    }
    const AMNP_AMRResult member = amnp_amr_leaf(context, page, NULL, NULL);
    out.membership_eligible += member.eligible;
    out.membership_complete += member.complete;
    out.membership_unsupported_rows += member.unsupported_rows;
    out.membership_unsupported_pages += member.unsupported_pages;
    out.membership_flagged_rows += member.flagged_rows;
    out.membership_ownership_unknown += member.ownership_unknown;
    out.membership_unknown |= member.reasons;
    out.missing_rows += member.missing;
    if (member.missing) {
      out.contradictions |= AMNP_C_MEMBERSHIP;
    }
    if ((key.unknown_reasons | member.reasons) & (AMNP_AJK_U_BUDGET | AMNP_AJK_U_ENTRY_CAP)
        || key.unvisited_references) {
      out.reasons |= AMNP_U_BUDGET;
      out.traversal_complete = false;
    }
  }
  out.helper_chain_copies = context->chain_copies;
  if (context->allocation_failed) {
    out.reasons |= AMNP_U_MEMORY;
    out.traversal_complete = false;
  }
  free(context);
  /* UNKNOWN at an earlier leaf never hides a later known TYPE contradiction.
   * A genuinely exhausted allowance cannot inspect unseen bytes or certify. */
  if (!(out.reasons & AMNP_U_BUDGET)) {
    AccessModernProofRoots roots = {&out};
    const AMNP_ARIScan scan = amnp_ari_scan(x, &budget, access_modern_proof_root, &roots);
    out.unsupported_tables = scan.unsupported_tables;
    out.helper_chain_copies += scan.chain_copies;
    if (!scan.complete_scan) {
      out.reasons |= AMNP_U_BUDGET;
      out.traversal_complete = false;
    }
  }
  out.helper_pages = (uint64_t)allowance->page_allowance - budget.page_tests_left;
  out.helper_references = (uint64_t)allowance->reference_allowance - budget.reference_tests_left;
  if (out.contradictions) {
    out.state = AMNP_CONTRADICTION;
  }
  else if (!out.reasons && out.traversal_complete && out.certificates
      && out.required_pages > x->current_prefix_pages && out.required_pages <= known) {
    const size_t record_size = 29 * 4 + SHA256_DIGEST_LENGTH;
    uint8_t *encoded = malloc((size_t)out.certificates * record_size);
    if (!encoded) {
      out.reasons |= AMNP_U_MEMORY;
      return out;
    }
    for (uint32_t i = 0; i < out.certificates; i++) {
      for (uint32_t field = 0; field < 29; field++) {
        const uint32_t value = field == 0 ? certificates[i].leaf
            : field == 1 ? certificates[i].owner : certificates[i].fields[field - 2];
        for (uint32_t byte = 0; byte < 4; byte++) {
          encoded[(size_t)i * record_size + field * 4 + byte] = (uint8_t)(value >> (8 * byte));
        }
      }
      memcpy(encoded + (size_t)i * record_size + 29 * 4,
             certificates[i].leaf_sha256, SHA256_DIGEST_LENGTH);
    }
    SHA256(encoded, (size_t)out.certificates * record_size, out.certificates_sha256);
    free(encoded);
    out.state = AMNP_CERTIFIED;
    SHA256(x->data, (size_t)out.required_pages * AMNP_AJK_PAGE_SIZE,
           out.dependency_sha256);
    uint8_t map_bytes[AMNP_AJK_MAX_PAGES * 8];
    for (uint32_t i = 0; i < out.required_pages; i++) {
      for (uint32_t byte = 0; byte < 8; byte++) {
        map_bytes[(size_t)i * 8 + byte] = (uint8_t)(v->physical[i] >> (8 * byte));
      }
    }
    SHA256(map_bytes, (size_t)out.required_pages * 8, out.physical_sha256);
  }
  else if (!out.certificates) {
    out.reasons |= AMNP_U_NO_CROSS;
  }
  return out;
}

/* Full and fresh are separately materialized buffers supplied by the child.
 * Actual native reading/availability/structure/parser work remains caller-owned
 * and must be charged BEFORE that work, in addition to these proof reservations. */
static inline AccessModernProofPair access_modern_proof_pair(
    const AccessModernProofView *full, const AccessModernProofView *fresh,
    const AccessModernProofAllowance *allowance, AccessPendingProgress *lifetime) {
  AccessModernProofPair out = {0};
  if (!access_modern_proof_shape(full) || !access_modern_proof_shape(fresh)
      || full->logical.data == fresh->logical.data) {
    out.reasons = AMNP_U_VIEW;
    return out;
  }
  const uintptr_t first = (uintptr_t)full->logical.data;
  const uintptr_t second = (uintptr_t)fresh->logical.data;
  if (full->logical.known_bytes > UINTPTR_MAX - first
      || fresh->logical.known_bytes > UINTPTR_MAX - second
      || (first < second + fresh->logical.known_bytes
          && second < first + full->logical.known_bytes)) {
    out.reasons = AMNP_U_VIEW;
    return out;
  }
  AccessModernProofCertificate *a = malloc(full->physical_count * sizeof(*a));
  AccessModernProofCertificate *b = malloc(fresh->physical_count * sizeof(*b));
  if (!a || !b) {
    free(a);
    free(b);
    out.reasons = AMNP_U_MEMORY;
    return out;
  }
  out.full = access_modern_proof_view(full, allowance, lifetime, a, full->physical_count);
  out.contradictions = out.full.contradictions;
  if (out.full.state != AMNP_CERTIFIED) {
    out.state = out.full.state;
    out.reasons = out.full.reasons;
    goto done;
  }
  out.fresh = access_modern_proof_view(fresh, allowance, lifetime, b, fresh->physical_count);
  out.contradictions |= out.fresh.contradictions;
  if (out.fresh.state != AMNP_CERTIFIED) {
    out.state = out.fresh.state;
    out.reasons = out.fresh.reasons;
    goto done;
  }
  const AMNP_AJKView *x = &full->logical, *y = &fresh->logical;
  if (fresh->physical_count != out.full.required_pages
      || out.fresh.required_pages != out.full.required_pages
      || full->retained_pages != fresh->retained_pages
      || x->current_prefix_pages != y->current_prefix_pages
      || x->allocation_pages != y->allocation_pages || x->version != y->version
      || x->ace != y->ace || full->image_blocks != fresh->image_blocks
      || memcmp(x->allocated_pages, y->allocated_pages, x->allocation_pages)
      || memcmp(full->physical, fresh->physical, fresh->physical_count * sizeof(uint64_t))
      || memcmp(x->data, y->data, y->known_bytes)) {
    out.reasons = AMNP_U_CHANGED;
    goto done;
  }
  if (out.full.certificates != out.fresh.certificates) {
    out.reasons = AMNP_U_CERTIFICATE;
    goto done;
  }
  for (uint32_t i = 0; i < out.full.certificates; i++) {
    if (a[i].leaf != b[i].leaf || a[i].owner != b[i].owner
        || memcmp(a[i].fields, b[i].fields, sizeof(a[i].fields))
        || memcmp(a[i].leaf_sha256, b[i].leaf_sha256, SHA256_DIGEST_LENGTH)) {
      out.reasons = AMNP_U_CERTIFICATE;
      goto done;
    }
  }
  if (memcmp(out.full.dependency_sha256, out.fresh.dependency_sha256, SHA256_DIGEST_LENGTH)
      || memcmp(out.full.physical_sha256, out.fresh.physical_sha256, SHA256_DIGEST_LENGTH)
      || memcmp(out.full.certificates_sha256, out.fresh.certificates_sha256, SHA256_DIGEST_LENGTH)) {
    out.reasons = AMNP_U_CHANGED;
    goto done;
  }
  out.state = AMNP_CERTIFIED;
  out.required_pages = out.full.required_pages;
done:
  free(a);
  free(b);
  return out;
}
#endif

/* Optional modern Access run discovery. This establishes structural
 * compatibility only; typed proof, fresh reads and publication are separate. */
#ifndef ACCESS_MODERN_NATIVE_RUN_H
#define ACCESS_MODERN_NATIVE_RUN_H

typedef enum {
  ACCESS_MODERN_RUN_UNKNOWN = 0,
  ACCESS_MODERN_RUN_COMPATIBLE,
  ACCESS_MODERN_RUN_CONFLICT
} AccessModernRunState;

typedef size_t (*AccessModernRunRead)(void *, uint64_t, uint8_t *);
typedef struct {
  const uint8_t *prefix;
  const uint64_t *physical;
  const AccessLayout *layout;
  uint32_t original_pages, retained_pages, total_pages;
  uint64_t image_blocks;
  AccessModernRunRead read;
  void *opaque;
} AccessModernRunInput;
typedef struct {
  AccessModernRunState state;
  uint32_t known, local_extent, structure_calls;
  bool capped, unavailable, collision, local_bad, prefix_bad;
} AccessModernRunResult;

static inline bool access_modern_run_shape(const AccessModernRunInput *input);
static inline AccessModernRunState access_modern_run_structure(
    const AccessModernRunInput *input, const uint8_t *data, uint32_t known,
    AccessPendingProgress *lifetime, AccessModernRunResult *result);
static inline AccessModernRunResult access_modern_run_materialize(
    const AccessModernRunInput *input, uint64_t source, uint8_t *data,
    uint64_t *physical, size_t capacity, AccessPendingProgress *lifetime);
static inline AccessModernRunResult access_modern_run_maximal(
    const AccessModernRunInput *input, uint64_t source, uint8_t *data,
    uint64_t *physical, size_t capacity, AccessPendingProgress *lifetime);
static inline AccessModernRunResult access_modern_run_refine(
    const AccessModernRunInput *input, const uint8_t *data,
    AccessPendingProgress *lifetime, AccessModernRunResult result);

// Caller authenticates the immutable original-prefix allocation witness.
// Conditional retained pages never become the original proof prefix.
static inline bool access_modern_run_shape(const AccessModernRunInput *input) {
  return input && input->prefix && input->physical && input->layout && input->read
      && input->original_pages >= 2
      && input->original_pages <= input->retained_pages
      && input->retained_pages < input->total_pages
      && input->total_pages <= 4096 && input->image_blocks > 0
      && input->image_blocks <= INT64_MAX
      && input->layout->page_size == ACCESS_JET4_PAGE_SIZE
      && input->layout->available_pages == input->total_pages
      && input->layout->used_pages && !input->layout->encoding_key
      && !input->layout->encoded && !input->layout->unsupported_encoding
      && ((input->layout->version == 1 && !input->layout->ace)
          || (input->layout->ace && (input->layout->version == 2
              || input->layout->version == 3 || input->layout->version == 5
              || input->layout->version == 6)));
}

// Reserve the entire bounded scan before inspecting it. Reservations are spent
// even on early conflicts; they are never refunded on failure or restart.
static inline AccessModernRunState access_modern_run_structure(
    const AccessModernRunInput *input, const uint8_t *data, uint32_t known,
    AccessPendingProgress *lifetime, AccessModernRunResult *result) {
  if (!access_modern_run_shape(input) || !data || !lifetime || !result
      || known < input->retained_pages || known > input->total_pages) {
    return ACCESS_MODERN_RUN_UNKNOWN;
  }
  const uint32_t pages = ACCESS_MODERN_PENDING_MAX_PAGE_VISITS;
  const uint32_t references = ACCESS_MODERN_PENDING_MAX_REFERENCE_VISITS;
  if (!access_directed_charge(lifetime, 1, pages, pages, references)) {
    result->capped = true;
    return ACCESS_MODERN_RUN_UNKNOWN;
  }
  const AccessModernPendingStructureView view = {
    .data = data, .known_bytes = (uint64_t)known * ACCESS_JET4_PAGE_SIZE,
    .prefix_bytes = (uint64_t)input->original_pages * ACCESS_JET4_PAGE_SIZE,
    .layout = input->layout, .map_capacity = input->total_pages, .map_complete = true
  };
  AccessModernPendingStructureBudget budget = {pages, references};
  const AccessModernPendingStructureResult structure =
      access_modern_pending_structure_inspect(&view, &budget);
  result->structure_calls++;
  if (structure.state == ACCESS_MODERN_PENDING_CONFLICTING
      || structure.local_bad || structure.bad_references) {
    return ACCESS_MODERN_RUN_CONFLICT;
  }
  if (!structure.complete_known_scan
      || (structure.reasons & ~ACCESS_MODERN_PENDING_UNKNOWN_BYTES)) {
    result->capped |= (structure.reasons & (ACCESS_MODERN_PENDING_PAGE_CAP
                                          | ACCESS_MODERN_PENDING_REFERENCE_CAP)) != 0;
    return ACCESS_MODERN_RUN_UNKNOWN;
  }
  return ACCESS_MODERN_RUN_COMPATIBLE;
}

// Every source is a REAL physical start. The callback must reject covered,
// unavailable or short blocks. No zero padding, reservation override or inferred
// bytes are permitted. Only the newly appended span is physically contiguous.
static inline AccessModernRunResult access_modern_run_materialize(
    const AccessModernRunInput *input, uint64_t source, uint8_t *data,
    uint64_t *physical, size_t capacity, AccessPendingProgress *lifetime) {
  AccessModernRunResult result = {0};
  if (!access_modern_run_shape(input) || !data || !physical || !lifetime
      || capacity < input->total_pages || source >= input->image_blocks) {
    return result;
  }
  const uint64_t prefix = input->retained_pages;
  if (!access_directed_charge(lifetime, 1, prefix, prefix,
                              prefix * (prefix - 1) / 2)) {
    result.capped = true;
    return result;
  }
  for (uint32_t i = 0; i < prefix; i++) {
    if (input->physical[i] >= input->image_blocks) {
      result.prefix_bad = true;
      return result;
    }
    for (uint32_t j = 0; j < i; j++) {
      if (input->physical[i] == input->physical[j]) {
        result.prefix_bad = true;
        return result;
      }
    }
  }
  memcpy(data, input->prefix, (size_t)prefix * ACCESS_JET4_PAGE_SIZE);
  memcpy(physical, input->physical, (size_t)prefix * sizeof(*physical));
  result.known = input->retained_pages;
  for (uint32_t at = input->retained_pages; at < input->total_pages; at++) {
    const uint64_t offset = at - input->retained_pages;
    if (offset >= input->image_blocks - source) {
      result.unavailable = true;
      break;
    }
    if (!access_directed_charge(lifetime, 0, 1, 1, prefix)) {
      result.capped = true;
      return result;
    }
    const uint64_t actual = source + offset;
    for (uint32_t prior = 0; prior < prefix; prior++) {
      if (physical[prior] == actual) {
        result.collision = true;
        break;
      }
    }
    if (result.collision) {
      break;
    }
    uint8_t *page = data + (size_t)at * ACCESS_JET4_PAGE_SIZE;
    if (input->read(input->opaque, actual, page) != ACCESS_JET4_PAGE_SIZE) {
      result.unavailable = true;
      break;
    }
    if (input->layout->used_pages[at] && !access_page_valid(page, input->layout)) {
      result.local_bad = true;
      break;
    }
    physical[at] = actual;
    result.known = at + 1;
  }
  result.local_extent = result.known;
  if (result.known > input->retained_pages) {
    result.state = ACCESS_MODERN_RUN_COMPATIBLE;
  }
  return result;
}

// In a fixed prefix of one physical run, a known structural contradiction is
// monotone: later bytes cannot repair the earlier origin/target bytes. Locate
// the last conflict-free extent by binary search. UNKNOWN never acts as a
// contradiction or as a usable boundary. This narrow domain does not enumerate
// internal cuts in a run that remains structurally compatible throughout.
static inline AccessModernRunResult access_modern_run_maximal(
    const AccessModernRunInput *input, uint64_t source, uint8_t *data,
    uint64_t *physical, size_t capacity, AccessPendingProgress *lifetime) {
  AccessModernRunResult result = access_modern_run_materialize(input, source,
      data, physical, capacity, lifetime);
  return access_modern_run_refine(input, data, lifetime, result);
}

// Separating materialization permits a cheap necessary-condition filter before
// these whole-prefix structural scans. It does not change any boundary rule.
static inline AccessModernRunResult access_modern_run_refine(
    const AccessModernRunInput *input, const uint8_t *data,
    AccessPendingProgress *lifetime, AccessModernRunResult result) {
  if (!access_modern_run_shape(input) || !data || !lifetime
      || result.known < input->retained_pages || result.known > input->total_pages) {
    result.state = ACCESS_MODERN_RUN_UNKNOWN;
    return result;
  }
  if (result.state != ACCESS_MODERN_RUN_COMPATIBLE || result.capped) {
    return result;
  }
  const AccessModernRunState baseline = access_modern_run_structure(input, data,
      input->retained_pages, lifetime, &result);
  if (baseline != ACCESS_MODERN_RUN_COMPATIBLE) {
    result.state = ACCESS_MODERN_RUN_UNKNOWN;
    result.prefix_bad = baseline == ACCESS_MODERN_RUN_CONFLICT;
    return result;
  }
  uint32_t lower = input->retained_pages, upper = result.known;
  const AccessModernRunState whole = access_modern_run_structure(input, data,
      upper, lifetime, &result);
  if (whole == ACCESS_MODERN_RUN_COMPATIBLE) {
    return result;
  }
  if (whole == ACCESS_MODERN_RUN_UNKNOWN) {
    result.state = ACCESS_MODERN_RUN_UNKNOWN;
    return result;
  }
  while (upper - lower > 1) {
    const uint32_t middle = lower + (upper - lower) / 2;
    const AccessModernRunState step = access_modern_run_structure(input, data,
        middle, lifetime, &result);
    if (step == ACCESS_MODERN_RUN_UNKNOWN) {
      result.state = ACCESS_MODERN_RUN_UNKNOWN;
      return result;
    }
    if (step == ACCESS_MODERN_RUN_CONFLICT) {
      upper = middle;
    }
    else {
      lower = middle;
    }
  }
  result.known = lower;
  result.state = lower > input->retained_pages
      ? ACCESS_MODERN_RUN_COMPATIBLE : ACCESS_MODERN_RUN_CONFLICT;
  return result;
}
#endif

/* Owned immutable-prefix materialization with metered trial work. */
#ifndef ACCESS_MODERN_RUN_CONTEXT_H
#define ACCESS_MODERN_RUN_CONTEXT_H

typedef enum {
  AMRC_READY = 0, AMRC_INPUT, AMRC_BUDGET, AMRC_MEMORY, AMRC_PREFIX_BAD
} AccessModernRunContextStatus;
typedef struct {
  AccessModernRunInput input;
  AccessLayout layout;
  uint8_t *bytes, *allocation;
  uint64_t *physical;
  bool prefix_bad;
} AccessModernRunContext;

static inline uint64_t access_modern_context_pages(uint64_t bytes);
static inline void access_modern_context_clear(AccessModernRunContext *context);
static inline AccessModernRunContext *access_modern_context_prepare(
    const AccessModernRunInput *input, AccessPendingProgress *lifetime,
    AccessModernRunContextStatus *status);
static inline const AccessModernRunInput *access_modern_context_input(
    const AccessModernRunContext *context);
static inline AccessModernRunResult access_modern_context_materialize(
    const AccessModernRunContext *context, uint64_t source, uint8_t *data,
    uint64_t *physical, size_t capacity, AccessPendingProgress *lifetime);

static inline uint64_t access_modern_context_pages(uint64_t bytes) {
  return bytes / 4096 + (bytes % 4096 != 0);
}
static inline void access_modern_context_clear(AccessModernRunContext *context) {
  if (context) {
    free(context->bytes);
    free(context->allocation);
    free(context->physical);
    free(context);
  }
}

/* Caller owns the reader/opaque lifetime. All view/map/layout data is copied.
 * No caller may mutate the context or the const view returned below. */
static inline AccessModernRunContext *access_modern_context_prepare(
    const AccessModernRunInput *input, AccessPendingProgress *lifetime,
    AccessModernRunContextStatus *status) {
  if (!status) {
    return NULL;
  }
  *status = AMRC_INPUT;
  if (!access_modern_run_shape(input) || !lifetime) {
    return NULL;
  }
  const uint64_t q = input->retained_pages;
  const uint64_t map_bytes = q * sizeof(uint64_t);
  const uint64_t storage = q + access_modern_context_pages(map_bytes)
      + access_modern_context_pages(input->total_pages)
      + access_modern_context_pages(sizeof(AccessModernRunContext));
  const uint64_t comparisons = q + q * (q - 1) / 2;
  if (!access_directed_charge(lifetime, 0, storage, storage, comparisons)) {
    *status = AMRC_BUDGET;
    return NULL;
  }
  AccessModernRunContext *context = calloc(1, sizeof(*context));
  if (!context) {
    *status = AMRC_MEMORY;
    return NULL;
  }
  context->bytes = malloc((size_t)q * 4096);
  context->physical = malloc((size_t)map_bytes);
  context->allocation = malloc(input->total_pages);
  if (!context->bytes || !context->physical || !context->allocation) {
    access_modern_context_clear(context);
    *status = AMRC_MEMORY;
    return NULL;
  }
  memcpy(context->bytes, input->prefix, (size_t)q * 4096);
  memcpy(context->physical, input->physical, (size_t)map_bytes);
  memcpy(context->allocation, input->layout->used_pages, input->total_pages);
  context->layout = *input->layout;
  context->layout.used_pages = context->allocation;
  context->input = *input;
  context->input.prefix = context->bytes;
  context->input.physical = context->physical;
  context->input.layout = &context->layout;
  for (uint32_t i = 0; i < q; i++) {
    if (context->physical[i] >= input->image_blocks) {
      context->prefix_bad = true;
      break;
    }
    for (uint32_t j = 0; j < i; j++) {
      if (context->physical[i] == context->physical[j]) {
        context->prefix_bad = true;
        break;
      }
    }
    if (context->prefix_bad) {
      break;
    }
  }
  *status = context->prefix_bad ? AMRC_PREFIX_BAD : AMRC_READY;
  return context;
}

static inline const AccessModernRunInput *access_modern_context_input(
    const AccessModernRunContext *context) {
  return context ? &context->input : NULL;
}

static inline AccessModernRunResult access_modern_context_materialize(
    const AccessModernRunContext *context, uint64_t source, uint8_t *data,
    uint64_t *physical, size_t capacity, AccessPendingProgress *lifetime) {
  AccessModernRunResult result = {0};
  const AccessModernRunInput *input = access_modern_context_input(context);
  if (!access_modern_run_shape(input) || !data || !physical || !lifetime
      || capacity < input->total_pages || source >= input->image_blocks) {
    return result;
  }
  const uint64_t q = input->retained_pages;
  const uint64_t copies = q + access_modern_context_pages(q * sizeof(uint64_t));
  /* Entire immutable-map collision pass is prepaid once per source. */
  if (!access_directed_charge(lifetime, 1, copies, copies, q)) {
    result.capped = true;
    return result;
  }
  if (context->prefix_bad) {
    result.prefix_bad = true;
    return result;
  }
  memcpy(data, input->prefix, (size_t)q * 4096);
  memcpy(physical, input->physical, (size_t)q * sizeof(*physical));
  const uint64_t remaining = input->total_pages - q;
  const uint64_t backed = input->image_blocks - source;
  const uint64_t extent = remaining < backed ? remaining : backed;
  uint64_t earliest = UINT64_MAX;
  for (uint32_t i = 0; i < q; i++) {
    const uint64_t actual = input->physical[i];
    if (actual >= source) {
      const uint64_t offset = actual - source;
      if (offset < extent && offset < earliest) {
        earliest = offset;
      }
    }
  }
  result.known = input->retained_pages;
  for (uint32_t at = input->retained_pages; at < input->total_pages; at++) {
    const uint64_t offset = at - input->retained_pages;
    if (offset >= backed) {
      result.unavailable = true;
      break;
    }
    if (!access_directed_charge(lifetime, 0, 1, 1, 0)) {
      result.capped = true;
      return result;
    }
    if (offset == earliest) {
      result.collision = true;
      break;
    }
    const uint64_t actual = source + offset;
    uint8_t *page = data + (size_t)at * 4096;
    if (input->read(input->opaque, actual, page) != 4096) {
      result.unavailable = true;
      break;
    }
    if (input->layout->used_pages[at] && !access_page_valid(page, input->layout)) {
      result.local_bad = true;
      break;
    }
    physical[at] = actual;
    result.known = at + 1;
  }
  result.local_extent = result.known;
  if (result.known > input->retained_pages) {
    result.state = ACCESS_MODERN_RUN_COMPATIBLE;
  }
  return result;
}
#endif

/* Inexpensive necessary positive-evidence gate before complete proof. It does
 * not perform membership/TYPE/fresh/parser checks and cannot admit a file. */
#ifndef ACCESS_MODERN_NATIVE_KEY_GATE_H
#define ACCESS_MODERN_NATIVE_KEY_GATE_H

typedef struct {
  uint32_t certificates;
} AccessModernKeyGate;
static inline void access_modern_key_gate_observe(uint32_t leaf,
    const AMNP_AJKResult *result, void *opaque);
static inline bool access_modern_key_gate(const AccessModernProofView *view,
    AccessPendingProgress *lifetime, bool *capped);
static inline bool access_modern_key_gate_status(const AccessModernProofView *view,
    AccessPendingProgress *lifetime, bool *capped, bool *incomplete);
static inline bool access_modern_raw_cross(const AccessModernProofView *view,
    AccessPendingProgress *lifetime, bool *capped);

// A complete supported cross-P key certificate must include a known allocated
// leaf-to-data reference crossing P, with the row and owner below. This is only
// a necessary condition. No schema/key match, ownership or acceptance is claimed.
static inline bool access_modern_raw_cross(const AccessModernProofView *view,
    AccessPendingProgress *lifetime, bool *capped) {
  if (!access_modern_proof_shape(view) || !lifetime || !capped) {
    return false;
  }
  const AMNP_AJKView *v = &view->logical;
  for (uint32_t leaf_number = 2; leaf_number < view->physical_count; leaf_number++) {
    if (!access_directed_charge(lifetime, 0, 0, 1, 0)) {
      *capped = true;
      return false;
    }
    if (!v->allocated_pages[leaf_number]) {
      continue;
    }
    const uint8_t *leaf = v->data + (size_t)leaf_number * 4096;
    if (leaf[0] != 4 || leaf[1] != 1) {
      continue;
    }
    const uint32_t owner = amnp_ajk_le32(leaf + 4);
    for (uint32_t relative = 4; relative < 453 * 8; relative++) {
      if (!(leaf[27 + relative / 8] & (1u << (relative % 8)))) {
        continue;
      }
      if (!access_directed_charge(lifetime, 0, 0, 1, 1)) {
        *capped = true;
        return false;
      }
      const uint32_t end = 480 + relative;
      // Out-of-page markers cannot supply a supported reference. Later proof
      // still decides whether the leaf as a whole is usable.
      if (end > 4096) {
        continue;
      }
      const uint32_t target = ((uint32_t)leaf[end - 4] << 16)
          | ((uint32_t)leaf[end - 3] << 8) | leaf[end - 2];
      if (target >= view->physical_count || !v->allocated_pages[target]
          || ((leaf_number < v->current_prefix_pages) == (target < v->current_prefix_pages))) {
        continue;
      }
      const uint8_t *page = v->data + (size_t)target * 4096;
      if (page[0] == 1 && page[1] == 1 && amnp_ajk_le32(page + 4) == owner
          && leaf[end - 1] < amnp_ajk_le16(page + 12)) {
        return true;
      }
    }
  }
  return false;
}

static inline void access_modern_key_gate_observe(uint32_t leaf,
    const AMNP_AJKResult *result, void *opaque) {
  (void)leaf;
  AccessModernKeyGate *gate = opaque;
  if (result->state == AMNP_AJK_COMPLETE_SUPPORTED
      && (result->old_to_new.matches || result->new_to_old.matches)) {
    gate->certificates++;
  }
}

static inline bool access_modern_key_gate(const AccessModernProofView *view,
    AccessPendingProgress *lifetime, bool *capped) {
  bool incomplete = false;
  return access_modern_key_gate_status(view, lifetime, capped, &incomplete);
}

static inline bool access_modern_key_gate_status(const AccessModernProofView *view,
    AccessPendingProgress *lifetime, bool *capped, bool *incomplete) {
  if (!incomplete) {
    return false;
  }
  if (!access_modern_proof_shape(view) || !lifetime || !capped) {
    return false;
  }
  const uint32_t pages = 4096, references = 32768;
  const uint64_t setup = (sizeof(AMNP_AMTContext) + 4095) / 4096;
  if (!access_directed_charge(lifetime, 1, pages + view->physical_count,
                              pages + setup + view->physical_count,
                              references + view->physical_count)) {
    *capped = true;
    return false;
  }
  AMNP_AMTContext *context = malloc(sizeof(*context));
  if (!context) {
    *incomplete = true;
    return false;
  }
  AMNP_AJKBudget budget = {pages, references};
  AccessModernKeyGate gate = {0};
  const AMNP_AJKResult result = amnp_access_modern_text_scan(&view->logical,
      &budget, access_modern_key_gate_observe, &gate, context);
  const bool failed = context->allocation_failed;
  *incomplete |= failed;
  free(context);
  if ((result.unknown_reasons & (AMNP_AJK_U_BUDGET | AMNP_AJK_U_ENTRY_CAP))
      || result.unvisited_references) {
    *capped = true;
    return false;
  }
  return !failed && !result.conflicts && gate.certificates
      && result.required_known_pages > view->logical.current_prefix_pages
      && result.required_known_pages <= view->physical_count;
}
#endif

/* Preserve every complete cross-original-prefix certificate established for
 * conditional Q. Additional certificates in a larger view do not replace it. */
#ifndef ACCESS_MODERN_PRIOR_CERTIFICATES_H
#define ACCESS_MODERN_PRIOR_CERTIFICATES_H

static inline bool access_modern_prior_check(const AccessModernProofCertificate *certificates,
    uint32_t count, uint32_t known, const uint64_t bits[64], uint32_t expected_count,
    const unsigned char expected_sha256[SHA256_DIGEST_LENGTH],
    AccessPendingProgress *lifetime, bool *capped);
static inline bool access_modern_prior_check_status(const AccessModernProofCertificate *certificates,
    uint32_t count, uint32_t known, const uint64_t bits[64], uint32_t expected_count,
    const unsigned char expected_sha256[SHA256_DIGEST_LENGTH],
    AccessPendingProgress *lifetime, bool *capped, bool *incomplete);

static inline bool access_modern_prior_check(const AccessModernProofCertificate *certificates,
    uint32_t count, uint32_t known, const uint64_t bits[64], uint32_t expected_count,
    const unsigned char expected_sha256[SHA256_DIGEST_LENGTH],
    AccessPendingProgress *lifetime, bool *capped) {
  bool incomplete = false;
  return access_modern_prior_check_status(certificates, count, known, bits,
      expected_count, expected_sha256, lifetime, capped, &incomplete);
}

static inline bool access_modern_prior_check_status(const AccessModernProofCertificate *certificates,
    uint32_t count, uint32_t known, const uint64_t bits[64], uint32_t expected_count,
    const unsigned char expected_sha256[SHA256_DIGEST_LENGTH],
    AccessPendingProgress *lifetime, bool *capped, bool *incomplete) {
  if (!incomplete) {
    return false;
  }
  if (!certificates || !bits || !expected_sha256 || !lifetime || !capped
      || known < 2 || known > 4096 || !count || count > known
      || !expected_count || expected_count > count) {
    return false;
  }
  const size_t record_size = 29 * 4 + SHA256_DIGEST_LENGTH;
  const uint64_t metadata_pages = ((uint64_t)count * sizeof(*certificates)
      + (uint64_t)expected_count * record_size + 511 + 4096) / 4096;
  if (!access_directed_charge(lifetime, 0, metadata_pages, metadata_pages,
                              4096 + count)) {
    *capped = true;
    return false;
  }
  uint32_t marked = 0;
  for (uint32_t leaf = 0; leaf < 4096; leaf++) {
    if ((bits[leaf / 64] & (UINT64_C(1) << (leaf % 64))) != 0) {
      if (leaf < 2 || leaf >= known) {
        return false;
      }
      marked++;
    }
  }
  if (marked != expected_count) {
    return false;
  }
  uint8_t *encoded = malloc((size_t)expected_count * record_size);
  if (!encoded) {
    *incomplete = true;
    return false;
  }
  uint32_t selected = 0;
  bool valid = true;
  for (uint32_t i = 0; i < count; i++) {
    const AccessModernProofCertificate *cert = &certificates[i];
    if (cert->leaf < 2 || cert->leaf >= known
        || (i && cert->leaf <= certificates[i - 1].leaf)) {
      valid = false;
      break;
    }
    if (!(bits[cert->leaf / 64] & (UINT64_C(1) << (cert->leaf % 64)))) {
      continue;
    }
    if (selected >= expected_count) {
      valid = false;
      break;
    }
    for (uint32_t field = 0; field < 29; field++) {
      const uint32_t value = field == 0 ? cert->leaf
          : field == 1 ? cert->owner : cert->fields[field - 2];
      for (uint32_t byte = 0; byte < 4; byte++) {
        encoded[(size_t)selected * record_size + field * 4 + byte] =
            (uint8_t)(value >> (8 * byte));
      }
    }
    memcpy(encoded + (size_t)selected * record_size + 29 * 4,
           cert->leaf_sha256, SHA256_DIGEST_LENGTH);
    selected++;
  }
  unsigned char digest[SHA256_DIGEST_LENGTH];
  if (valid && selected == expected_count) {
    SHA256(encoded, (size_t)selected * record_size, digest);
    valid = !memcmp(digest, expected_sha256, sizeof(digest));
  }
  else {
    valid = false;
  }
  free(encoded);
  return valid;
}
#endif

/* Native adapters for optional modern conditional search. The caller owns
 * the saved cursor/ledger. None of these helpers alter the active proposal. */
#ifndef ACCESS_MODERN_NATIVE_ADAPTER_H
#define ACCESS_MODERN_NATIVE_ADAPTER_H

typedef struct {
  CarveInfo *candidate;
  bool unavailable, unreadable;
} AccessModernNativeRead;

static inline size_t access_modern_native_read(void *opaque, uint64_t actual,
                                               uint8_t *out);
static inline bool access_modern_native_fresh(const CarveInfo *candidate,
    const uint64_t *physical, uint32_t pages, uint8_t *data,
    AccessPendingProgress *lifetime, bool *capped);
static inline bool access_modern_native_parse(const uint8_t *data,
    const AccessLayout *original, uint32_t total, AccessPendingProgress *lifetime,
    AccessLayout *parsed, bool *capped);
static inline bool access_modern_native_publish(CarveInfo *candidate,
    uint32_t original_pages, uint32_t total, XXH128_hash_t original_view,
    XXH128_hash_t prefix_view, const uint64_t *physical, const uint8_t *snapshot,
    AccessProfile profile, AccessPendingProgress *lifetime, bool *capped);
static inline bool access_modern_native_publish_status(CarveInfo *candidate,
    uint32_t original_pages, uint32_t total, XXH128_hash_t original_view,
    XXH128_hash_t prefix_view, const uint64_t *physical, const uint8_t *snapshot,
    AccessProfile profile, AccessPendingProgress *lifetime, bool *capped,
    bool *writer_attempted, bool *incomplete);

// Use the existing real/apparent/coverage/short-read checks. The run helper or
// fresh reader prepays each copy before calling this adapter.
static inline size_t access_modern_native_read(void *opaque, uint64_t actual,
                                               uint8_t *out) {
  AccessModernNativeRead *reader = opaque;
  uint64_t apparent = 0;
  const uint8_t *bytes = NULL;
  bool unreadable = false;
  if (!reader || !reader->candidate || !out) {
    return 0;
  }
  if (!access_jet3_paired_locate(reader->candidate, actual, &apparent, &bytes, &unreadable)) {
    reader->unavailable = true;
    reader->unreadable |= unreadable;
    return 0;
  }
  memcpy(out, bytes, ACCESS_JET4_PAGE_SIZE);
  return ACCESS_JET4_PAGE_SIZE;
}

// Re-read every page, including P, from current physical backing. This is not a
// copy from the speculative trial or an inflated candidate cache.
static inline bool access_modern_native_fresh(const CarveInfo *candidate,
    const uint64_t *physical, uint32_t pages, uint8_t *data,
    AccessPendingProgress *lifetime, bool *capped) {
  if (!candidate || !physical || !data || !lifetime || !capped
      || pages < 2 || pages > 4096) {
    return false;
  }
  if (!access_directed_charge(lifetime, 0, pages, pages, 0)) {
    *capped = true;
    return false;
  }
  for (uint32_t page = 0; page < pages; page++) {
    uint64_t apparent = 0;
    const uint8_t *bytes = NULL;
    bool unreadable = false;
    if (!access_jet3_paired_locate(candidate, physical[page], &apparent,
                                   &bytes, &unreadable)) {
      return false;
    }
    memcpy(data + (size_t)page * ACCESS_JET4_PAGE_SIZE, bytes, ACCESS_JET4_PAGE_SIZE);
  }
  return true;
}

// This is the unchanged parser, not an absence-of-conflict promotion. The
// allocation-derived complete size and profile must agree with original P.
// Original must come from access_modern_pending_usage with a complete T-byte
// map. Parsed is a distinct zero-initialized destination; the caller clears it
// on either success or failure because access_parse can allocate before failing.
static inline bool access_modern_native_parse(const uint8_t *data,
    const AccessLayout *original, uint32_t total, AccessPendingProgress *lifetime,
    AccessLayout *parsed, bool *capped) {
  if (!data || !original || !lifetime || !parsed || !capped
      || total < 2 || total > 4096 || parsed == original || parsed->used_pages
      || !original->used_pages || original->page_size != ACCESS_JET4_PAGE_SIZE
      || original->available_pages != total || original->required_pages != total) {
    return false;
  }
  const uint64_t pages = (ACCESS_JET4_PAGE_SIZE / 4 + 8) * (uint64_t)total + 16;
  const uint64_t refs = (ACCESS_JET4_PAGE_SIZE / 4 + 4) * (uint64_t)total + 16;
  if (!access_directed_charge(lifetime, 1, pages, pages, refs)) {
    *capped = true;
    return false;
  }
  const uint64_t length = (uint64_t)total * ACCESS_JET4_PAGE_SIZE;
  return access_parse(data, length, parsed)
      && parsed->page_size == original->page_size
      && parsed->version == original->version && parsed->ace == original->ace
      && !parsed->encoded && !parsed->encoding_key && !parsed->unsupported_encoding
      && parsed->available_pages == total && parsed->required_pages == total
      && parsed->inferred_size == length && parsed->used_pages
      && !memcmp(parsed->used_pages, original->used_pages, total);
}

// Adapt the qualified clone-publication lifecycle to whole modern4K pages.
// Preserve the parent's proposal/profile and never cover blocks or validate the
// clone here. A true result means submitted; the writer can still deduplicate.
static inline bool access_modern_native_publish(CarveInfo *candidate,
    uint32_t original_pages, uint32_t total, XXH128_hash_t original_view,
    XXH128_hash_t prefix_view, const uint64_t *physical, const uint8_t *snapshot,
    AccessProfile profile, AccessPendingProgress *lifetime, bool *capped) {
  bool attempted = false, incomplete = false;
  return access_modern_native_publish_status(candidate, original_pages, total,
      original_view, prefix_view, physical, snapshot, profile, lifetime, capped,
      &attempted, &incomplete);
}

static inline bool access_modern_native_publish_status(CarveInfo *candidate,
    uint32_t original_pages, uint32_t total, XXH128_hash_t original_view,
    XXH128_hash_t prefix_view, const uint64_t *physical, const uint8_t *snapshot,
    AccessProfile profile, AccessPendingProgress *lifetime, bool *capped,
    bool *writer_attempted, bool *incomplete) {
  if (!writer_attempted || !incomplete) {
    return false;
  }
  *writer_attempted = false;
  if (!candidate || !candidate->b || !physical || !snapshot || !lifetime || !capped
      || !scalpel_state.write_promising || scalpel_state.blocksize != ACCESS_JET4_PAGE_SIZE
      || original_pages < 2 || total <= original_pages || total > 4096
      || blockvector_get_num_blocks(candidate->b) != original_pages
      || (uint64_t)total * ACCESS_JET4_PAGE_SIZE
          > scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
    *incomplete = true;
    return false;
  }
  // Map, cloned data, equality and live backing checks have a separate charge;
  // these are not hidden inside the typed helper's reservations.
  // Shared search-view checks additionally walk image metadata and hash P;
  // that existing framework overhead is outside this local publication charge.
  if (!access_directed_charge(lifetime, 1, 4*(uint64_t)total, 4*(uint64_t)total,
                              (uint64_t)total * (total-1) / 2)) {
    *capped = true;
    return false;
  }
  for (uint32_t i = 0; i < total; i++) {
    for (uint32_t j = 0; j < i; j++) {
      if (physical[i] == physical[j]) {
        *incomplete = true;
        return false;
      }
    }
  }
  CarveInfo parent_view = *candidate;
  BlockVector *parent = candidate->b, *hypothesis = NULL;
  const CarveInfoFlavor flavor = candidate->flavor;
  const int32_t needle = candidate->needleidx;
  const uint64_t best = candidate->best_validates_to;
  char *filetype = candidate->filetype;
  bool submitted = false, identical = true;
  const uint64_t length = (uint64_t)total * ACCESS_JET4_PAGE_SIZE;
  clone_blockvector(parent, &hypothesis, false);
  candidate->b = hypothesis;
  resize_blockvector(hypothesis, total);
  for (uint32_t i = 0; identical && i < total; i++) {
    uint64_t apparent = 0;
    const uint8_t *bytes = NULL;
    bool unreadable = false;
    identical = access_jet3_paired_locate(&parent_view, physical[i], &apparent,
                                         &bytes, &unreadable);
    if (identical) {
      blockvector_set_apparent_blocknumber(hypothesis, i, (int64_t)apparent);
    }
  }
  if (identical) {
    blockvector_set_data_length(hypothesis, length);
    normalize_blockvector(hypothesis);
    inflate_blockvector(hypothesis);
    const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(hypothesis);
    identical = data && blockvector_get_num_blocks(hypothesis) == total
        && blockvector_get_data_length(hypothesis) == length
        && !memcmp(data, snapshot, (size_t)length);
    for (uint32_t i = 0; identical && i < total; i++) {
      uint64_t apparent = 0;
      const uint8_t *bytes = NULL;
      bool unreadable = false;
      identical = access_jet3_paired_locate(&parent_view, physical[i], &apparent,
                                           &bytes, &unreadable)
          && blockvector_get_actual_blocknumber(hypothesis, i) == (int64_t)physical[i]
          && blockvector_get_apparent_blocknumber(hypothesis, i) == (int64_t)apparent
          && !memcmp(data + (size_t)i * ACCESS_JET4_PAGE_SIZE, bytes, ACCESS_JET4_PAGE_SIZE);
      if (identical && i < original_pages) {
        identical = blockvector_get_actual_blocknumber(parent, i) == (int64_t)physical[i]
            && blockvector_get_apparent_blocknumber(parent, i) == (int64_t)apparent;
      }
    }
    if (identical && XXH128_isEqual(original_view, validator_search_view(&parent_view))
        && XXH128_isEqual(prefix_view, access_prefix_view(&parent_view))) {
      access_assign_candidate_profile(candidate, profile);
      if (length <= scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
        candidate->best_validates_to = length-1;
        candidate->flavor = PROMISING;
        *writer_attempted = true;
        write_candidate(&candidate, true);
        submitted = true;
      }
    }
  }
  free_blockvector(&candidate->b);
  candidate->b = parent;
  candidate->flavor = flavor;
  candidate->needleidx = needle;
  candidate->best_validates_to = best;
  candidate->filetype = filetype;
  *incomplete |= !*writer_attempted;
  return submitted;
}
#endif

/* SPDX-License-Identifier: Apache-2.0
 * Optional full-proposal negative witness only. No validator/state policy.
 * See THIRD_PARTY_NOTICES. */
#ifndef ACCESS_MODERN_LVAL_ROLE_H
#define ACCESS_MODERN_LVAL_ROLE_H
/* SPDX-License-Identifier: Apache-2.0
 * Metered typed long-value descriptor observations. Format source:
 * Jackcess629675eb2c3c2801b669a418637a53fc391f3ef8, TableImpl/ColumnImpl/
 * LongValueColumnImpl. See THIRD_PARTY_NOTICES for the retained Apache license. */
#ifndef ACCESS_MODERN_LVAL_METERED_H
#define ACCESS_MODERN_LVAL_METERED_H

enum { AMLD_UNKNOWN=0, AMLD_COMPATIBLE=1, AMLD_OBSERVED_ISSUE=2 };
enum {
  AMLD_OK=0, AMLD_SCHEMA=1, AMLD_ROW_FORMAT=2, AMLD_SELECTED_FLAGS=3,
  AMLD_NULL=4, AMLD_DESCRIPTOR=5, AMLD_FREE=6, AMLD_UNAVAILABLE=7,
  AMLD_TARGET_TYPE=8, AMLD_TARGET_HEADER=9, AMLD_TARGET_ROW=10,
  AMLD_SHORT_VALUE=11, AMLD_CYCLE=12, AMLD_NO_PROGRESS=13, AMLD_CAP=14,
  AMLD_MEMORY=15, AMLD_OWNER=16, AMLD_NO_LONG_COLUMNS=17
};
typedef struct {
  uint16_t maximum, variables, fixed_extent, count, long_count;
  AMNP_AJKColumn columns[255];
} AMLDTable;
typedef struct {
  uint32_t owner, page, row, column, column_type, source_start, source_length;
  uint32_t mode, declared, target, target_row, remaining, hops;
  uint32_t initial_target, initial_row;
  uint32_t state, reason, actual_type, actual_signature, actual_marker;
  uint32_t row_bytes, take, next_page, next_row;
  bool source_before_P, schema_before_P, target_before_P, next_ignored;
  bool target_header_known, target_row_known;
} AMLDEvent;
typedef void (*AMLDObserver)(const char *, const AMLDEvent *, void *);
typedef struct {
  uint32_t data_pages, skipped_pages, schema_unknown, rows, row_unknown;
  uint32_t columns, nulls, empty_values, descriptors, compatible, issues, unknown;
  uint32_t hops, incoming_reason, setup_pages, allocations;
  bool traversal_complete, memory_failed;
} AMLDResult;

/* Private declarations added for native project style. */
static inline void amld_emit(AMLDObserver callback, const char *kind,
    const AMLDEvent *event, void *opaque);
static inline bool amld_take(AMNP_AJKBudget *b, uint32_t pages, uint32_t refs);
static inline bool amld_schema(AMNP_AMTContext *ctx, const uint8_t *p, size_t n,
    AMLDTable *s, uint32_t *reason);
static inline uint32_t amld_row(const uint8_t *page, uint32_t selected,
    size_t *start, size_t *stop, AMNP_AJKBudget *budget);
static inline uint32_t amld_value(const uint8_t *r, size_t n, const AMLDTable *s,
    const AMNP_AJKColumn *c, size_t *offset, size_t *length, AMNP_AJKBudget *budget);
static inline void amld_follow(const AMNP_AJKView *view, AMNP_AJKBudget *budget,
    const uint8_t *definition, size_t bytes, AMLDEvent *event, AMLDResult *summary,
    AMLDObserver callback, void *opaque);
static inline AMLDResult amld_scan(const AMNP_AJKView *view, AMNP_AJKBudget *budget,
    AMLDObserver callback, void *opaque);

static inline void amld_emit(AMLDObserver callback, const char *kind,
                             const AMLDEvent *event, void *opaque) {
  if (callback) {
    callback(kind, event, opaque);
  }
}

static inline bool amld_take(AMNP_AJKBudget *b, uint32_t pages, uint32_t refs) {
  if (b->page_tests_left < pages || b->reference_tests_left < refs) {
    return false;
  }
  b->page_tests_left -= pages; b->reference_tests_left -= refs;
  return true;
}

/* Same25-byte Jet4 descriptor offsets and conservative historical-row bounds
 * as amt_schema/amt_row_key, but ALL OLE/MEMO columns rather than index columns.
 * Names/index descriptors are not needed to locate typed row values. */
static inline bool amld_schema(AMNP_AMTContext *ctx, const uint8_t *p, size_t n,
                               AMLDTable *s, uint32_t *reason) {
  /* Native-only metering: table scratch plus both column-presence arrays. */
  if (!amld_take(ctx->budget, (uint32_t)((sizeof(*s)+510*sizeof(bool)+4095)/4096), 0)) {
    *reason |= AMNP_AJK_U_BUDGET;
    return false;
  }
  memset(s, 0, sizeof(*s));
  if (n < 4096 || p[0] != 2 || p[1] != 1) {
    return false;
  }
  const uint32_t maximum=amnp_ajk_le16(p+41), variables=amnp_ajk_le16(p+43);
  const uint32_t count=amnp_ajk_le16(p+45), logical=amnp_ajk_le32(p+47), physical=amnp_ajk_le32(p+51);
  if (!count || maximum>255 || count>maximum || variables>maximum
      || physical>32 || logical>32 || physical>logical) {
    return false;
  }
  size_t pos=63+12*(size_t)physical;
  if (!amnp_ajk_span(n,pos,25*(size_t)count)) {
    return false;
  }
  bool seen[255]={false}, variable_seen[255]={false};
  s->maximum=(uint16_t)maximum; s->variables=(uint16_t)variables;
  for (uint32_t i=0;i<count;i++,pos+=25) {
    if (!amnp_amt_step(ctx,reason)) {
      return false;
    }
    const uint8_t *pcol=p+pos;
    AMNP_AJKColumn c={amnp_ajk_le16(pcol+5),amnp_ajk_le16(pcol+21),amnp_ajk_le16(pcol+7),
      amnp_ajk_le16(pcol+23),pcol[0],pcol[15],pcol[16],amnp_ajk_le16(pcol+11),pcol[13],pcol[14]};
    if (c.number>=maximum || seen[c.number] || (c.extended_flags&0xc0) || c.type==0x12) {
      return false;
    }
    seen[c.number]=true;
    if (!(c.flags&1)) {
      if (c.variable_index>=variables || variable_seen[c.variable_index]) {
        return false;
      }
      variable_seen[c.variable_index]=true;
    } else if (c.type!=1) {
      const uint32_t end=(uint32_t)c.fixed_offset+c.length;
      if (end>4094) {
        return false;
      }
      if (end>s->fixed_extent) {
        s->fixed_extent=(uint16_t)end;
      }
    }
    if (c.type==0x0b || c.type==0x0c) {
      /* Hyperlink and Unicode-compression flags do not alter the external
       * MEMO descriptor. No text-value or collation decoding is performed. */
      const unsigned allowed_flags=c.type==0x0c ? 0x97u : 0x17u;
      const unsigned allowed_extra=c.type==0x0c ? 1u : 0u;
      if ((c.flags&1) || (c.flags&~allowed_flags) || (c.extended_flags&~allowed_extra)) {
        return false;
      }
      s->long_count++;
    }
    s->columns[s->count++]=c;
  }
  return true;
}

/* Page-local row geometry. No overflow following or deleted-row interpretation.
 * A selected row outside count is distinguishable from unsupported geometry. */
static inline uint32_t amld_row(const uint8_t *page, uint32_t selected,
                                size_t *start, size_t *stop, AMNP_AJKBudget *budget) {
  const uint32_t count=amnp_ajk_le16(page+12);
  if (count>255 || 14+2*(size_t)count>4096) {
    return AMLD_ROW_FORMAT;
  }
  if (selected>=count) {
    return AMLD_TARGET_ROW;
  }
  size_t previous=4096;
  for (uint32_t i=0;i<count;i++) {
    if (!amld_take(budget,0,1)) {
      return AMLD_CAP;
    }
    const uint16_t word=amnp_ajk_le16(page+14+2*(size_t)i);
    const size_t offset=word&0x1fff;
    if (offset<14+2*(size_t)count || offset>previous
        || (offset==previous && (i==selected || (word&0xe000)!=0xc000))) {
      return AMLD_ROW_FORMAT;
    }
    if (i==selected) {
      if (word&0xe000) {
        return AMLD_SELECTED_FLAGS;
      }
      *start=offset; *stop=previous;
    }
    previous=offset;
  }
  return AMLD_OK;
}

/* Typed source value extraction: same LE16 count/null mask/reversed LE16
 * variable offsets as the qualified Jet4 row helper. Unsupported stays UNKNOWN. */
static inline uint32_t amld_value(const uint8_t *r, size_t n, const AMLDTable *s,
                                  const AMNP_AJKColumn *c, size_t *offset,
                                  size_t *length, AMNP_AJKBudget *budget) {
  if (n<2) {
    return AMLD_ROW_FORMAT;
  }
  const uint32_t columns=amnp_ajk_le16(r);
  if (columns>s->maximum) {
    return AMLD_ROW_FORMAT;
  }
  const size_t null_bytes=(columns+7)/8;
  if (null_bytes>n-2) {
    return AMLD_ROW_FORMAT;
  }
  const size_t null_start=n-null_bytes;
  uint16_t offsets[256]; uint32_t variables=0;
  if (s->variables) {
    if (null_start<4) {
      return AMLD_ROW_FORMAT;
    }
    variables=amnp_ajk_le16(r+null_start-2);
    if (variables>s->variables || variables>255 || null_start<4+2*(size_t)variables) {
      return AMLD_ROW_FORMAT;
    }
    const size_t top=null_start-4, bottom=top-2*variables;
    if (!amnp_ajk_span(bottom,2,s->fixed_extent)) {
      return AMLD_ROW_FORMAT;
    }
    for (uint32_t i=0;i<=variables;i++) {
      if (!amld_take(budget,0,1)) {
        return AMLD_CAP;
      }
      offsets[i]=amnp_ajk_le16(r+top-2*i);
      if (offsets[i]<2+s->fixed_extent || offsets[i]>bottom || (i && offsets[i]<offsets[i-1])) {
        return AMLD_ROW_FORMAT;
      }
    }
  }
  if (c->number>=columns || !(r[null_start+c->number/8]&(1u<<(c->number%8)))) {
    return AMLD_NULL;
  }
  if (c->variable_index>=variables) {
    return AMLD_ROW_FORMAT;
  }
  *offset=offsets[c->variable_index];
  *length=offsets[c->variable_index+1]-*offset;
  return AMLD_OK;
}

/* Only a known typed external descriptor licenses any target read. No pointer
 * sniffing, global table-owner requirement, or physical/logical adjacency rule. */
static inline void amld_follow(const AMNP_AJKView *view, AMNP_AJKBudget *budget,
                               const uint8_t *definition, size_t bytes,
                               AMLDEvent *event, AMLDResult *summary,
                               AMLDObserver callback, void *opaque) {
  event->state=AMLD_UNKNOWN; event->reason=AMLD_DESCRIPTOR;
  if (bytes<12) {
    return;
  }
  const uint32_t word=amnp_ajk_le32(definition);
  event->mode=word>>30; event->declared=word&0x3fffffff;
  event->remaining=event->declared;
  if (event->mode==2) {
    event->state=bytes-12>=event->declared ? AMLD_COMPATIBLE : AMLD_OBSERVED_ISSUE;
    event->reason=event->state==AMLD_COMPATIBLE ? AMLD_OK : AMLD_SHORT_VALUE;
    event->take=(uint32_t)((bytes-12)<event->declared ? bytes-12 : event->declared);
    event->remaining-=event->take;
    event->next_ignored=true;
    return;
  }
  if (event->mode==3 || bytes!=12) {
    return;
  }
  event->target_row=definition[4];
  event->target=(uint32_t)definition[5]|((uint32_t)definition[6]<<8)|((uint32_t)definition[7]<<16);
  event->initial_target=event->target; event->initial_row=event->target_row;
  const size_t known=view->known_bytes/4096;
  const uint32_t allocation_pages=(uint32_t)((known*32+4095)/4096);
  if (!amld_take(budget,allocation_pages,0)) {
    event->reason=AMLD_CAP; return;
  }
  summary->setup_pages+=allocation_pages; summary->allocations++;
  uint8_t *seen=calloc(known,32);
  if (!seen) {
    event->reason=AMLD_MEMORY; summary->memory_failed=true; return;
  }
  while (event->remaining) {
    event->target_header_known=false; event->target_row_known=false;
    event->actual_type=0; event->actual_signature=0; event->actual_marker=0;
    event->row_bytes=0; event->take=0; event->next_page=0; event->next_row=0;
    if (!amld_take(budget,1,1)) {
      event->reason=AMLD_CAP; break;
    }
    const uint32_t target=event->target, row=event->target_row;
    event->target_before_P=target<view->current_prefix_pages;
    if (target<2 || target>=view->allocation_pages || target>=known) {
      event->reason=AMLD_UNAVAILABLE; break;
    }
    if (!view->allocated_pages[target]) {
      event->reason=AMLD_FREE; break;
    }
    const size_t bit=(size_t)target*32+row/8;
    if (seen[bit]&(1u<<(row%8))) {
      event->state=AMLD_OBSERVED_ISSUE; event->reason=AMLD_CYCLE; break;
    }
    seen[bit]|=1u<<(row%8);
    const uint8_t *page=view->data+(size_t)target*4096;
    event->target_header_known=true;
    event->actual_type=page[0]; event->actual_signature=page[1];
    event->actual_marker=amnp_ajk_le32(page+4);
    if ((page[0]&7)!=1) {
      event->state=AMLD_OBSERVED_ISSUE; event->reason=AMLD_TARGET_TYPE; break;
    }
    if (page[0]!=1 || page[1]!=1 || amnp_ajk_le16(page+2)>4096) {
      event->reason=AMLD_TARGET_HEADER; break;
    }
    size_t start=0, stop=0;
    event->reason=amld_row(page,row,&start,&stop,budget);
    if (event->reason!=AMLD_OK) {
      if (event->reason==AMLD_TARGET_ROW) {
        event->state=AMLD_OBSERVED_ISSUE;
      }
      break;
    }
    event->hops++; summary->hops++;
    event->target_row_known=true;
    event->row_bytes=(uint32_t)(stop-start);
    if (event->mode==1) {
      event->take=event->remaining<event->row_bytes ? event->remaining : event->row_bytes;
      event->state=event->row_bytes>=event->remaining ? AMLD_COMPATIBLE : AMLD_OBSERVED_ISSUE;
      event->reason=event->state==AMLD_COMPATIBLE ? AMLD_OK : AMLD_SHORT_VALUE;
      event->remaining-=event->take; event->next_ignored=true;
      amld_emit(callback,"hop",event,opaque); break;
    }
    if (event->row_bytes<4) {
      event->state=AMLD_OBSERVED_ISSUE; event->reason=AMLD_SHORT_VALUE;
      amld_emit(callback,"hop",event,opaque); break;
    }
    const uint32_t chunk=event->row_bytes-4;
    if (!chunk) {
      event->state=AMLD_OBSERVED_ISSUE; event->reason=AMLD_NO_PROGRESS;
      amld_emit(callback,"hop",event,opaque); break;
    }
    event->take=chunk<event->remaining ? chunk : event->remaining;
    event->remaining-=event->take;
    event->next_ignored=event->remaining==0;
    if (event->remaining) {
      event->next_row=page[start];
      event->next_page=(uint32_t)page[start+1]|((uint32_t)page[start+2]<<8)|((uint32_t)page[start+3]<<16);
    }
    amld_emit(callback,"hop",event,opaque);
    if (event->remaining) {
      event->target=event->next_page; event->target_row=event->next_row;
    }
  }
  if (!event->remaining) {
    event->state=AMLD_COMPATIBLE; event->reason=AMLD_OK; event->next_ignored=true;
  }
  free(seen);
}

static inline AMLDResult amld_scan(const AMNP_AJKView *view, AMNP_AJKBudget *budget,
                                   AMLDObserver callback, void *opaque) {
  AMLDResult result={0};
  if (!amnp_ajk_view_ok(view,budget) || !amnp_ajk_map_ok(view)) {
    return result;
  }
  const uint32_t setup=(uint32_t)((sizeof(AMNP_AMTContext)+sizeof(AMLDTable)+4095)/4096);
  if (!amld_take(budget,setup,0)) {
    return result;
  }
  result.setup_pages=setup; result.allocations=2;
  AMNP_AMTContext *ctx=calloc(1,sizeof(*ctx));
  AMLDTable *schema=calloc(1,sizeof(*schema));
  if (!ctx || !schema) {
    free(ctx); free(schema); result.memory_failed=true; return result;
  }
  ctx->view=view; ctx->budget=budget;
  result.traversal_complete=amnp_amt_incoming(ctx,&result.incoming_reason);
  const uint32_t known=(uint32_t)(view->known_bytes/4096);
  for (uint32_t page_number=2;page_number<known && result.traversal_complete;page_number++) {
    if (!amld_take(budget,1,0)) {
      result.traversal_complete=false; break;
    }
    if (!view->allocated_pages[page_number]) {
      continue;
    }
    const uint8_t *page=view->data+(size_t)page_number*4096;
    if (page[0]!=1 || page[1]!=1 || amnp_ajk_le32(page+4)==UINT32_C(0x4c41564c)) {
      continue;
    }
    result.data_pages++;
    AMLDEvent base={.page=page_number,.owner=amnp_ajk_le32(page+4),
      .source_before_P=page_number<view->current_prefix_pages};
    if (base.owner<2 || base.owner>=known) {
      result.skipped_pages++; base.reason=AMLD_OWNER;
      amld_emit(callback,"page_unknown",&base,opaque); continue;
    }
    size_t schema_bytes=0; uint32_t required=base.owner, reason=0;
    uint8_t *table=amnp_amt_chain(ctx,base.owner,&schema_bytes,&required,&reason);
    const bool schema_ok=table && amld_schema(ctx,table,schema_bytes,schema,&reason);
    free(table);
    base.schema_before_P=required<view->current_prefix_pages;
    if (!schema_ok) {
      result.schema_unknown++; base.reason=(reason&AMNP_AJK_U_BUDGET) ? AMLD_CAP : AMLD_SCHEMA;
      amld_emit(callback,"schema_unknown",&base,opaque);
      if (base.reason==AMLD_CAP || ctx->allocation_failed) {
        result.traversal_complete=false;
      }
      continue;
    }
    base.column=schema->long_count;
    amld_emit(callback,"schema",&base,opaque);
    if (!schema->long_count) {
      continue;
    }
    const uint32_t count=amnp_ajk_le16(page+12);
    if (count>255 || amnp_ajk_le16(page+2)>4096) {
      base.reason=AMLD_ROW_FORMAT; result.row_unknown++;
      amld_emit(callback,"page_unknown",&base,opaque); continue;
    }
    for (uint32_t row=0;row<count && result.traversal_complete;row++) {
      result.rows++;
      AMLDEvent event=base; event.row=row;
      size_t start=0,stop=0;
      event.reason=amld_row(page,row,&start,&stop,budget);
      if (event.reason!=AMLD_OK) {
        result.row_unknown++; amld_emit(callback,"row_unknown",&event,opaque);
        if (event.reason==AMLD_CAP) {
          result.traversal_complete=false;
        }
        continue;
      }
      for (uint32_t c=0;c<schema->count && result.traversal_complete;c++) {
        /* Native-only metering includes skipped non-long-value columns. */
        if (!amld_take(budget,0,1)) {
          result.traversal_complete=false;
          break;
        }
        const AMNP_AJKColumn *column=&schema->columns[c];
        if (column->type!=0x0b && column->type!=0x0c) {
          continue;
        }
        result.columns++; event=base; event.row=row; event.column=column->number; event.column_type=column->type;
        size_t offset=0,length=0;
        event.reason=amld_value(page+start,stop-start,schema,column,&offset,&length,budget);
        if (event.reason==AMLD_NULL) {
          result.nulls++; amld_emit(callback,"null",&event,opaque); continue;
        }
        if (event.reason!=AMLD_OK) {
          result.row_unknown++; amld_emit(callback,"value_unknown",&event,opaque);
          if (event.reason==AMLD_CAP) {
            result.traversal_complete=false;
          }
          continue;
        }
        if (!length) {
          result.empty_values++; amld_emit(callback,"empty_value",&event,opaque); continue;
        }
        result.descriptors++;
        event.source_start=(uint32_t)(start+offset); event.source_length=(uint32_t)length;
        amld_emit(callback,"descriptor_source",&event,opaque);
        amld_follow(view,budget,page+start+offset,length,&event,&result,callback,opaque);
        if (event.state==AMLD_COMPATIBLE) {
          result.compatible++;
        } else if (event.state==AMLD_OBSERVED_ISSUE) {
          result.issues++;
        } else {
          result.unknown++;
        }
        amld_emit(callback,"descriptor_result",&event,opaque);
        if (event.reason==AMLD_CAP || event.reason==AMLD_MEMORY) {
          result.traversal_complete=false;
        }
      }
    }
  }
  result.memory_failed|=ctx->allocation_failed;
  free(ctx); free(schema);
  return result;
}
#endif

typedef struct {
  uint32_t owner, source_page, source_row, column, column_type;
  uint32_t source_start, source_length, mode, declared;
  uint32_t target_page, target_row, remaining, actual_type, actual_signature;
  bool source_before_P, schema_before_P;
} AccessModernLvalRoleWitness;

typedef struct {
  bool contradiction, complete, memory_failed, budget_exhausted, unknown_view;
  uint32_t pages, references, descriptors, role_conflicts, other_issues;
  uint32_t unknown_descriptors, unknown_schemas, unknown_rows, unknown_owners;
  AccessModernLvalRoleWitness witness;
} AccessModernLvalRoleResult;

static inline AccessModernLvalRoleResult access_modern_lval_role(
    const AMNP_AJKView *view, uint32_t page_allowance, uint32_t reference_allowance);
static inline bool access_modern_lval_known_role(const AMLDEvent *event);
static inline void access_modern_lval_role_observe(const char *kind,
    const AMLDEvent *event, void *opaque);

static inline bool access_modern_lval_known_role(const AMLDEvent *event) {
  return event->state == AMLD_OBSERVED_ISSUE && event->reason == AMLD_TARGET_TYPE
      && event->target_header_known && !event->target_row_known
      && (event->column_type == 11 || event->column_type == 12)
      && (event->mode == 0 || event->mode == 1) && event->source_length == 12
      && event->remaining > 0 && event->actual_signature == 1
      && (event->actual_type == 2 || event->actual_type == 3 || event->actual_type == 4);
}

static inline void access_modern_lval_role_observe(const char *kind,
    const AMLDEvent *event, void *opaque) {
  AccessModernLvalRoleResult *out = opaque;
  if (event->reason == AMLD_CAP) {
    out->budget_exhausted = true;
  }
  if (strcmp(kind, "descriptor_result") || !access_modern_lval_known_role(event)) {
    return;
  }
  if (!out->role_conflicts) {
    out->witness = (AccessModernLvalRoleWitness){
      .owner=event->owner, .source_page=event->page, .source_row=event->row,
      .column=event->column, .column_type=event->column_type,
      .source_start=event->source_start, .source_length=event->source_length,
      .mode=event->mode, .declared=event->declared, .target_page=event->target,
      .target_row=event->target_row, .remaining=event->remaining,
      .actual_type=event->actual_type, .actual_signature=event->actual_signature,
      .source_before_P=event->source_before_P, .schema_before_P=event->schema_before_P
    };
  }
  out->role_conflicts++;
}

/* Caller spends this view's fixed allowance in the existing lifetime BEFORE
 * calling. Full/fresh checks share one atomic trial with no intervening poll;
 * a fresh cap prevents publication, never completes a negative trial.
 * Counts below describe this view; no refund is implied.
 * The logical view and allocation witness must remain immutable during the call.
 * This helper neither rereads an image nor certifies physical-map identity. */
static inline AccessModernLvalRoleResult access_modern_lval_role(
    const AMNP_AJKView *view, uint32_t page_allowance, uint32_t reference_allowance) {
  AccessModernLvalRoleResult out = {0};
  AMNP_AJKBudget budget = {page_allowance, reference_allowance};
  if (!amnp_ajk_view_ok(view, &budget) || !view->allocated_pages
      || !view->allocation_complete || view->allocation_pages < 2
      || view->allocation_pages > AMNP_AJK_MAX_PAGES
      || view->allocation_capacity < view->allocation_pages
      || view->known_bytes / AMNP_AJK_PAGE_SIZE > view->allocation_pages
      || !view->map_metadata_pages || view->map_metadata_count < 2
      || view->map_metadata_count > AMNP_AJK_MAX_PAGES) {
    out.unknown_view = true;
    return out;
  }
  /* Both this call and the unchanged scan preflight visit the map provenance. */
  if (!amld_take(&budget, 0, 2 * view->map_metadata_count)) {
    out.budget_exhausted = true;
    return out;
  }
  if (!amnp_ajk_map_ok(view)) {
    out.unknown_view = true;
    goto done;
  }
  const AMLDResult scan = amld_scan(view, &budget, access_modern_lval_role_observe, &out);
  out.complete = scan.traversal_complete;
  out.memory_failed = scan.memory_failed;
  out.descriptors = scan.descriptors;
  out.unknown_descriptors = scan.unknown;
  out.unknown_schemas = scan.schema_unknown;
  out.unknown_rows = scan.row_unknown;
  out.unknown_owners = scan.skipped_pages;
  out.other_issues = scan.issues - out.role_conflicts;
  /* On a valid immutable view only cap/OOM can stop the scan. Keep any observed
   * witness, but never turn an incomplete trial into a completed exclusion. */
  if (!out.complete && !out.memory_failed) {
    out.budget_exhausted = true;
  }
  out.contradiction = out.complete && !out.memory_failed && !out.budget_exhausted
      && out.role_conflicts != 0;
done:
  out.pages = page_allowance - budget.page_tests_left;
  out.references = reference_allowance - budget.reference_tests_left;
  return out;
}
#endif

/* Complete-proposal role check; no ordinary validation or Q-proof changes. */
#ifndef ACCESS_MODERN_NATIVE_LVAL_ADAPTER_H
#define ACCESS_MODERN_NATIVE_LVAL_ADAPTER_H

static inline bool access_modern_native_lval_check(
    const AccessModernProofView *view, AccessPendingProgress *lifetime,
    bool *capped, bool *incomplete);

// Reserve work before inspecting bytes, and never refund an unused allowance.
// Unsupported fields remain unknown; only a completed role contradiction vetoes.
static inline bool access_modern_native_lval_check(
    const AccessModernProofView *view, AccessPendingProgress *lifetime,
    bool *capped, bool *incomplete) {
  const uint32_t page_allowance = 16384;
  const uint32_t reference_allowance = 65536;
  if (!view || !lifetime || !capped || !incomplete) {
    if (incomplete) {
      *incomplete = true;
    }
    return false;
  }
  if (!access_directed_charge(lifetime, 0, page_allowance, page_allowance,
                              reference_allowance)) {
    *capped = true;
    return false;
  }
  const AccessModernLvalRoleResult result = access_modern_lval_role(
      &view->logical, page_allowance, reference_allowance);
  if (result.budget_exhausted) {
    *capped = true;
    return false;
  }
  if (result.memory_failed || !result.complete) {
    *incomplete = true;
    return false;
  }
  return !result.contradiction;
}

#endif

/* Optional modern conditional search; publishes independent outputs. */
#ifndef ACCESS_MODERN_NATIVE_SEARCH_H
#define ACCESS_MODERN_NATIVE_SEARCH_H

typedef struct {
  uint8_t *data, *fresh;
  uint64_t *physical, *fresh_physical;
  AccessModernProofCertificate *certificates, *fresh_certificates;
} AccessModernScratch;

static inline void access_modern_native_account(AccessModernProgress *p,
    const AccessPendingProgress *budget, AccessPendingProgress *accounted);
static inline void access_modern_native_next(AccessModernProgress *p);
static inline AccessModernProofView access_modern_native_view(
    const AccessModernRunInput *in, const uint8_t *data, const uint64_t *physical,
    const AccessLayout *layout, uint32_t known);
static inline bool access_modern_native_allocation(const uint8_t *data,
    uint32_t known, uint32_t total, AccessLayout *layout,
    AccessPendingProgress *budget, bool *capped);
static inline bool access_modern_native_complete(CarveInfo *candidate,
    const AccessModernRunInput *in, AccessModernProgress *p,
    AccessPendingProgress *budget, AccessModernScratch *scratch, bool *capped,
    bool *incomplete);
static inline AccessRecoveryResult access_modern_native_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations);

static inline void access_modern_native_account(AccessModernProgress *p,
    const AccessPendingProgress *budget, AccessPendingProgress *accounted) {
  p->scope_pairs += budget->pairs - accounted->pairs;
  p->scope_copies += budget->copies - accounted->copies;
  p->scope_pages += budget->pages - accounted->pages;
  p->scope_references += budget->references - accounted->references;
  *accounted = *budget;
}

// Finish one outer branch without discarding cumulative work or output history.
static inline void access_modern_native_next(AccessModernProgress *p) {
  p->flags &= ~ACCESS_MODERN_ACTIVE;
  p->next_first_source++;
  p->first_source = p->q_blocks = p->q_bytes = 0;
  p->q_view = p->q_map_view = (XXH128_hash_t){0};
  p->next_second_source = p->second_base = p->q_certificate_count = 0;
  memset(p->q_certificate_bits, 0, sizeof(p->q_certificate_bits));
  memset(p->q_certificate_sha256, 0, sizeof(p->q_certificate_sha256));
}

static inline AccessModernProofView access_modern_native_view(
    const AccessModernRunInput *in, const uint8_t *data, const uint64_t *physical,
    const AccessLayout *layout, uint32_t known) {
  static const uint32_t metadata[] = {0, 1};
  const AccessModernProofView view = {
    .logical = {.data = data, .known_bytes = (size_t)known * 4096,
      .current_prefix_pages = in->original_pages, .page_size = 4096,
      .version = layout->version, .ace = layout->ace,
      .allocated_pages = layout->used_pages, .allocation_pages = in->total_pages,
      .allocation_capacity = in->total_pages, .allocation_complete = true,
      .map_metadata_pages = metadata, .map_metadata_count = 2},
    .data_capacity = (size_t)in->total_pages * 4096,
    .physical = physical, .physical_count = known,
    .image_blocks = in->image_blocks, .retained_pages = known
  };
  return view;
}

static inline bool access_modern_native_allocation(const uint8_t *data,
    uint32_t known, uint32_t total, AccessLayout *layout,
    AccessPendingProgress *budget, bool *capped) {
  if (!access_directed_charge(budget, 0, 4, 4, 32768)) {
    *capped = true;
    return false;
  }
  return access_modern_pending_usage(data, (uint64_t)known * 4096,
                                    (uint64_t)total * 4096, layout);
}

// A full proposal needs positive cross-original-prefix proof, unchanged Q
// certificates, a separate physical reread, and the unchanged complete parser.
static inline bool access_modern_native_complete(CarveInfo *candidate,
    const AccessModernRunInput *in, AccessModernProgress *p,
    AccessPendingProgress *budget, AccessModernScratch *s, bool *capped,
    bool *incomplete) {
  const uint32_t n = in->total_pages;
  const AccessModernProofAllowance grant = {8192, 524288};
  AccessLayout fresh_layout = {0}, parsed = {0};
  bool submitted = false;
  AccessModernProofView full = access_modern_native_view(in, s->data,
      s->physical, in->layout, n);
  const AccessModernProofResult first = access_modern_proof_view(&full, &grant,
      budget, s->certificates, n);
  *capped |= (first.reasons & AMNP_U_BUDGET) != 0;
  *incomplete |= (first.reasons & AMNP_U_MEMORY) != 0;
  if (first.state != AMNP_CERTIFIED) {
    goto done;
  }
  if ((p->flags & ACCESS_MODERN_ACTIVE)
      && !access_modern_prior_check_status(s->certificates, first.certificates, n,
          p->q_certificate_bits, p->q_certificate_count, p->q_certificate_sha256,
          budget, capped, incomplete)) {
    goto done;
  }
  if (!access_modern_native_lval_check(&full, budget, capped, incomplete)) {
    goto done;
  }
  const uint64_t map_pages = access_modern_context_pages((uint64_t)n * sizeof(uint64_t));
  if (!access_directed_charge(budget, 0, map_pages, map_pages, n)) {
    *capped = true;
    goto done;
  }
  memcpy(s->fresh_physical, s->physical, (size_t)n * sizeof(uint64_t));
  if (!access_modern_native_fresh(candidate, s->fresh_physical, n, s->fresh,
                                  budget, capped)) {
    *incomplete |= !*capped;
    goto done;
  }
  if (!access_modern_native_allocation(s->fresh, n, n, &fresh_layout, budget, capped)) {
    *incomplete |= !*capped;
    goto done;
  }
  AccessModernProofView fresh = access_modern_native_view(in, s->fresh,
      s->fresh_physical, &fresh_layout, n);
  const AccessModernProofResult second = access_modern_proof_view(&fresh, &grant,
      budget, s->fresh_certificates, n);
  *capped |= (second.reasons & AMNP_U_BUDGET) != 0;
  *incomplete |= (second.reasons & AMNP_U_MEMORY) != 0;
  if (second.state != AMNP_CERTIFIED || first.certificates != second.certificates
      || first.required_pages != n || second.required_pages != n) {
    *incomplete |= !*capped;
    goto done;
  }
  if ((p->flags & ACCESS_MODERN_ACTIVE)
      && !access_modern_prior_check_status(s->fresh_certificates, second.certificates, n,
          p->q_certificate_bits, p->q_certificate_count, p->q_certificate_sha256,
          budget, capped, incomplete)) {
    *incomplete |= !*capped;
    goto done;
  }
  if (!access_modern_native_lval_check(&fresh, budget, capped, incomplete)) {
    *incomplete |= !*capped;
    goto done;
  }
  if (!access_directed_charge(budget, 0, 0, 2 * (uint64_t)n + 2 * map_pages + 2,
                              3 * (uint64_t)n + 29 * first.certificates)) {
    *capped = true;
    goto done;
  }
  if (memcmp(s->data, s->fresh, (size_t)n * 4096)
      || memcmp(s->physical, s->fresh_physical, (size_t)n * sizeof(uint64_t))
      || memcmp(in->layout->used_pages, fresh_layout.used_pages, n)
      || memcmp(first.dependency_sha256, second.dependency_sha256, SHA256_DIGEST_LENGTH)
      || memcmp(first.physical_sha256, second.physical_sha256, SHA256_DIGEST_LENGTH)
      || memcmp(first.certificates_sha256, second.certificates_sha256, SHA256_DIGEST_LENGTH)) {
    *incomplete = true;
    goto done;
  }
  for (uint32_t i = 0; i < first.certificates; i++) {
    const AccessModernProofCertificate *a = &s->certificates[i];
    const AccessModernProofCertificate *b = &s->fresh_certificates[i];
    if (a->leaf != b->leaf || a->owner != b->owner
        || memcmp(a->fields, b->fields, sizeof(a->fields))
        || memcmp(a->leaf_sha256, b->leaf_sha256, SHA256_DIGEST_LENGTH)) {
      *incomplete = true;
      goto done;
    }
  }
  if (!access_modern_native_parse(s->fresh, in->layout, n, budget, &parsed, capped)) {
    goto done;
  }
  bool attempted = false;
  submitted = access_modern_native_publish_status(candidate, in->original_pages, n,
      p->view, p->prefix_view, s->physical, s->fresh, parsed.profile, budget, capped,
      &attempted, incomplete);
  if (attempted) {
    p->publication_attempts++;
    p->publication_outcome = submitted ? ACCESS_MODERN_PUBLICATION_SUBMITTED
                                      : ACCESS_MODERN_PUBLICATION_FAILED;
  }
done:
  access_layout_clear(&fresh_layout);
  access_layout_clear(&parsed);
  return submitted;
}

static inline AccessRecoveryResult access_modern_native_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations) {
  if (!candidate || !*candidate || !(*candidate)->b || !state || !iterations
      || !scalpel_state.write_promising || scalpel_state.blocksize != 4096
      || blocks < 2 || blocks >= total || total > 4096
      || target != total * 4096
      || target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || blockvector_get_num_blocks((*candidate)->b) != blocks
      || blockvector_get_data_length((*candidate)->b) != blocks * 4096) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint8_t *prefix = (const uint8_t *)blockvector_get_data_pointer((*candidate)->b);
  AccessLayout header = {0}, layout = {0};
  if (!prefix || !access_header_parse(prefix, blocks * 4096, &header)
      || header.page_size != 4096 || header.encoded || header.encoding_key
      || header.unsupported_encoding || (!header.ace && header.version != 1)
      || (header.ace && header.version != 2 && header.version != 3
          && header.version != 5 && header.version != 6)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t image = filemirror_filesize(scalpel_state.filemirror) / 4096;
  if (image > INT64_MAX || total > image) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  AccessModernProgress *p = &state->modern;
  AccessPendingProgress *budget = &state->modern_budget;
  const XXH128_hash_t view = validator_search_view(*candidate);
  const XXH128_hash_t prefix_view = access_prefix_view(*candidate);
  if ((p->flags & ACCESS_MODERN_STARTED)
      && (!XXH128_isEqual(p->view, view) || !XXH128_isEqual(p->prefix_view, prefix_view)
          || p->prefix_blocks != blocks || p->total_blocks != total
          || p->target_length != target || p->image_blocks != image)) {
    access_modern_reset(p);
  }
  if (!(p->flags & ACCESS_MODERN_STARTED)) {
    p->policy = ACCESS_MODERN_POLICY;
    p->view = view;
    p->prefix_view = prefix_view;
    p->version = header.version;
    p->image_blocks = image;
    p->prefix_blocks = blocks;
    p->total_blocks = total;
    p->target_length = target;
    p->flags = ACCESS_MODERN_STARTED;
  }
  const uint64_t terminal = ACCESS_MODERN_FINISHED | ACCESS_MODERN_CAPPED | ACCESS_MODERN_INCOMPLETE;
  if (!access_modern_state_valid(p, budget, 4096) || (p->flags & terminal)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  AccessPendingProgress accounted = *budget;
  AccessModernScratch scratch = {0};
  AccessModernRunContext *original = NULL, *conditional = NULL;
  uint64_t *original_map = NULL;
  AccessRecoveryResult result = ACCESS_RECOVERY_NO_MATCH;
  bool capped = false;
  const size_t bytes = (size_t)total * 4096;
  const uint64_t storage = 2 * total
      + 3 * access_modern_context_pages(total * sizeof(uint64_t))
      + 2 * access_modern_context_pages(total * sizeof(AccessModernProofCertificate));
  if (!access_directed_charge(budget, 0, storage, storage, blocks)) {
    p->flags |= ACCESS_MODERN_CAPPED;
    goto done;
  }
  if (!access_modern_native_allocation(prefix, blocks, total, &layout, budget, &capped)) {
    p->flags |= capped ? ACCESS_MODERN_CAPPED : ACCESS_MODERN_INCOMPLETE;
    goto done;
  }
  scratch.data = malloc(bytes);
  scratch.fresh = malloc(bytes);
  scratch.physical = malloc((size_t)total * sizeof(uint64_t));
  scratch.fresh_physical = malloc((size_t)total * sizeof(uint64_t));
  scratch.certificates = calloc(total, sizeof(AccessModernProofCertificate));
  scratch.fresh_certificates = calloc(total, sizeof(AccessModernProofCertificate));
  original_map = malloc((size_t)blocks * sizeof(uint64_t));
  check_memory_allocation(scratch.data, __LINE__, __FILE__, "Access modern trial");
  check_memory_allocation(scratch.fresh, __LINE__, __FILE__, "Access modern reread");
  check_memory_allocation(scratch.physical, __LINE__, __FILE__, "Access modern mapping");
  check_memory_allocation(scratch.fresh_physical, __LINE__, __FILE__, "Access modern fresh mapping");
  check_memory_allocation(scratch.certificates, __LINE__, __FILE__, "Access modern certificates");
  check_memory_allocation(scratch.fresh_certificates, __LINE__, __FILE__, "Access modern fresh certificates");
  check_memory_allocation(original_map, __LINE__, __FILE__, "Access modern prefix map");
  for (uint32_t i = 0; i < blocks; i++) {
    const int64_t actual = blockvector_get_actual_blocknumber((*candidate)->b, i);
    if (actual < 0) {
      p->flags |= ACCESS_MODERN_INCOMPLETE;
      goto done;
    }
    original_map[i] = (uint64_t)actual;
  }
  if (!access_modern_native_fresh(*candidate, original_map, blocks, scratch.fresh, budget, &capped)
      || memcmp(scratch.fresh, prefix, (size_t)blocks * 4096)) {
    p->flags |= capped ? ACCESS_MODERN_CAPPED : ACCESS_MODERN_INCOMPLETE;
    goto done;
  }
  AccessModernNativeRead reader = {.candidate = *candidate};
  const AccessModernRunInput input = {.prefix = prefix, .physical = original_map,
    .layout = &layout, .original_pages = blocks, .retained_pages = blocks,
    .total_pages = total, .image_blocks = image, .read = access_modern_native_read,
    .opaque = &reader};
  AccessModernRunContextStatus preparation;
  original = access_modern_context_prepare(&input, budget, &preparation);
  if (!original || preparation != AMRC_READY) {
    p->flags |= preparation == AMRC_BUDGET ? ACCESS_MODERN_CAPPED : ACCESS_MODERN_INCOMPLETE;
    goto done;
  }
  if (p->flags & ACCESS_MODERN_ACTIVE) {
    // Rebuild only the saved Q bytes/map, not its completed discovery or proof.
    const uint64_t map_pages = access_modern_context_pages(p->q_blocks * sizeof(uint64_t));
    if (!access_directed_charge(budget, 0, map_pages, p->q_blocks + map_pages, p->q_blocks)) {
      p->flags |= ACCESS_MODERN_CAPPED;
      goto done;
    }
    for (uint32_t i = 0; i < p->q_blocks; i++) {
      scratch.physical[i] = i < blocks ? original_map[i] : p->first_source + i - blocks;
    }
    if (!access_modern_native_fresh(*candidate, scratch.physical, p->q_blocks,
          scratch.data, budget, &capped)
        || !XXH128_isEqual(p->q_view, XXH3_128bits(scratch.data, p->q_bytes))
        || !XXH128_isEqual(p->q_map_view,
            XXH3_128bits(scratch.physical, p->q_blocks * sizeof(uint64_t)))) {
      p->flags |= capped ? ACCESS_MODERN_CAPPED : ACCESS_MODERN_INCOMPLETE;
      goto done;
    }
    AccessModernRunInput saved = input;
    saved.prefix = scratch.data;
    saved.physical = scratch.physical;
    saved.retained_pages = p->q_blocks;
    conditional = access_modern_context_prepare(&saved, budget, &preparation);
    if (!conditional || preparation != AMRC_READY) {
      p->flags |= preparation == AMRC_BUDGET ? ACCESS_MODERN_CAPPED : ACCESS_MODERN_INCOMPLETE;
      goto done;
    }
  }
  while (!(p->flags & terminal)) {
    capped = false;
    bool incomplete = false;
    reader.unavailable = reader.unreadable = false;
    if (p->flags & ACCESS_MODERN_ACTIVE) {
      if (p->next_second_source == image) {
        access_modern_context_clear(conditional);
        conditional = NULL;
        access_modern_native_next(p);
        continue;
      }
      const AccessModernRunInput *in = access_modern_context_input(conditional);
      AccessModernRunResult trial = access_modern_context_materialize(conditional,
          p->next_second_source, scratch.data, scratch.physical, total, budget);
      capped = trial.capped;
      incomplete = reader.unreadable;
      if (!capped && !incomplete
          && trial.state == ACCESS_MODERN_RUN_COMPATIBLE && trial.known == total
          && access_modern_run_structure(in, scratch.data, total, budget, &trial)
              == ACCESS_MODERN_RUN_COMPATIBLE) {
        AccessModernProofView full = access_modern_native_view(in, scratch.data,
            scratch.physical, in->layout, total);
        if (access_modern_key_gate_status(&full, budget, &capped, &incomplete)) {
          (void)access_modern_native_complete(*candidate, in, p, budget, &scratch,
                                             &capped, &incomplete);
        }
      }
      capped |= trial.capped;
      if (!capped && !incomplete) {
        p->next_second_source++;
        p->scope_second_trials++;
      }
    }
    else {
      if (p->next_first_source == image) {
        p->flags |= ACCESS_MODERN_FINISHED;
        break;
      }
      const AccessModernRunInput *in = access_modern_context_input(original);
      AccessModernRunResult trial = access_modern_context_materialize(original,
          p->next_first_source, scratch.data, scratch.physical, total, budget);
      capped = trial.capped;
      incomplete = reader.unreadable;
      if (!capped && !incomplete && trial.state == ACCESS_MODERN_RUN_COMPATIBLE) {
        AccessModernProofView proposal = access_modern_native_view(in, scratch.data,
            scratch.physical, in->layout, trial.known);
        if (access_modern_raw_cross(&proposal, budget, &capped)) {
          trial = access_modern_run_refine(in, scratch.data, budget, trial);
          capped |= trial.capped;
          proposal = access_modern_native_view(in, scratch.data, scratch.physical,
                                               in->layout, trial.known);
          if (!capped && trial.state == ACCESS_MODERN_RUN_COMPATIBLE
              && access_modern_key_gate_status(&proposal, budget, &capped, &incomplete)) {
            if (trial.known == total) {
              (void)access_modern_native_complete(*candidate, in, p, budget, &scratch,
                                                 &capped, &incomplete);
            }
            else {
              const AccessModernProofAllowance grant = {8192, 524288};
              const AccessModernProofResult proof = access_modern_proof_view(&proposal,
                  &grant, budget, scratch.certificates, total);
              capped |= (proof.reasons & AMNP_U_BUDGET) != 0;
              incomplete |= (proof.reasons & AMNP_U_MEMORY) != 0;
              if (!capped && !incomplete && proof.state == AMNP_CERTIFIED
                  && proof.certificates && trial.known > blocks) {
                if (!access_directed_charge(budget, 0, 0, trial.known + 1
                      + access_modern_context_pages((uint64_t)trial.known * sizeof(uint64_t)),
                                            proof.certificates)) {
                  capped = true;
                }
                else {
                  // Q discovery/proof is committed even if its context cannot
                  // subsequently be prepared. The next source remains untried.
                  p->scope_first_trials++;
                  p->flags |= ACCESS_MODERN_ACTIVE;
                  p->first_source = p->next_first_source;
                  p->q_blocks = trial.known;
                  p->q_bytes = (uint64_t)trial.known * 4096;
                  p->q_view = XXH3_128bits(scratch.data, p->q_bytes);
                  p->q_map_view = XXH3_128bits(scratch.physical,
                                               (size_t)trial.known * sizeof(uint64_t));
                  p->second_base = p->scope_second_trials;
                  p->q_certificate_count = proof.certificates;
                  memcpy(p->q_certificate_sha256, proof.certificates_sha256, SHA256_DIGEST_LENGTH);
                  for (uint32_t i = 0; i < proof.certificates; i++) {
                    const uint32_t leaf = scratch.certificates[i].leaf;
                    p->q_certificate_bits[leaf / 64] |= UINT64_C(1) << (leaf % 64);
                  }
                  AccessModernRunInput next = *in;
                  next.prefix = scratch.data;
                  next.physical = scratch.physical;
                  next.retained_pages = trial.known;
                  conditional = access_modern_context_prepare(&next, budget, &preparation);
                  if (!conditional || preparation != AMRC_READY) {
                    capped |= preparation == AMRC_BUDGET;
                    if (!capped) {
                      incomplete = true;
                    }
                  }
                }
              }
            }
          }
        }
      }
      if (!(p->flags & ACCESS_MODERN_ACTIVE) && !capped && !incomplete) {
        p->scope_first_trials++;
        access_modern_native_next(p);
      }
    }
    if (capped) {
      p->flags |= ACCESS_MODERN_CAPPED;
    }
    else if (incomplete) {
      p->flags |= ACCESS_MODERN_INCOMPLETE;
    }
    access_modern_native_account(p, budget, &accounted);
    if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)) {
      result = ACCESS_RECOVERY_INTERRUPTED;
      goto cleanup;
    }
    if (!(p->flags & ACCESS_MODERN_STARTED) || !XXH128_isEqual(p->view, view)
        || !XXH128_isEqual(p->prefix_view, prefix_view)) {
      goto cleanup;
    }
  }
done:
  // Poll may have invalidated the child scope after a coverage/view change.
  if ((p->flags & ACCESS_MODERN_STARTED) && XXH128_isEqual(p->view, view)
      && XXH128_isEqual(p->prefix_view, prefix_view)) {
    access_modern_native_account(p, budget, &accounted);
  }
cleanup:
  access_modern_context_clear(conditional);
  access_modern_context_clear(original);
  access_layout_clear(&layout);
  free(original_map);
  free(scratch.data);
  free(scratch.fresh);
  free(scratch.physical);
  free(scratch.fresh_physical);
  free(scratch.certificates);
  free(scratch.fresh_certificates);
  return result;
}
#endif


/* Jet3 catalog evidence for optional fragmented recovery.
 * Format semantics follow Jackcess629675eb, Apache-2.0, and existing Access
 * bounds/usage-map helpers; retain LICENSE.md and THIRD_PARTY_NOTICES.
 */
#ifndef ACCESS_JET3_CATALOG_DIAGNOSTIC_H
#define ACCESS_JET3_CATALOG_DIAGNOSTIC_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define JC_PAGE 2048u
#define JC_MAX_PAGES 4096u

typedef struct {
  const uint8_t *data, *allocated;
  uint32_t known, target;
} JCView;
typedef struct {
  uint64_t pages, steps;
  bool exhausted;
} JCBudget;
typedef struct {
  uint16_t number, offset, length;
} JCField;
typedef struct {
  uint16_t maximum, variables, extent;
  JCField id, type;
} JCSchema;
typedef enum {
  JC_UNKNOWN, JC_OWNED, JC_NOT_OWNED
} JCOwnership;
typedef enum {
  JC_MISSING_TABLE, JC_KNOWN_TABLE, JC_CONFLICT_TYPE, JC_CONFLICT_RANGE,
  JC_FREE_TARGET
} JCTargetState;
typedef struct {
  uint32_t page, row, target, required;
  JCTargetState state;
} JCTarget;
typedef struct {
  bool schema_known, complete;
  uint32_t source_pages, unsupported_pages, rows, unsupported_rows, nonlocal_rows;
  uint32_t missing, known, conflicts, free_targets, required;
} JCCatalogResult;
typedef bool (*JCTargetSink)(const JCTarget *, void *);

static inline uint16_t jc_u16(const uint8_t *p);
static inline uint32_t jc_u32(const uint8_t *p);
static inline bool jc_step(JCBudget *b);
static inline const uint8_t *jc_page(const JCView *v, uint32_t n, JCBudget *b, uint32_t *required);
static inline bool jc_row(const uint8_t *p, uint32_t row, JCBudget *b, size_t *start, size_t *end);
static inline bool jc_schema(const uint8_t *p, JCBudget *b, JCSchema *s);
static inline bool jc_fields(const uint8_t *p, uint32_t row, const JCSchema *s,
    JCBudget *b, uint32_t *id, uint16_t *type);
static inline JCOwnership jc_owned(const JCView *v, uint32_t target, JCBudget *b, uint32_t *required);
static inline JCCatalogResult jc_catalog_scan(const JCView *v, JCBudget *b,
    JCTargetSink sink, void *opaque);

static inline uint16_t jc_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t jc_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline bool jc_step(JCBudget *b) {
  if (!b->steps) {
    b->exhausted = true;
    return false;
  }
  b->steps--;
  return true;
}
static inline const uint8_t *jc_page(const JCView *v, uint32_t n, JCBudget *b, uint32_t *required) {
  if (!b->pages) {
    b->exhausted = true;
    return NULL;
  }
  b->pages--;
  if (n >= v->known || !v->allocated[n]) {
    return NULL;
  }
  if (n + 1 > *required) {
    *required = n + 1;
  }
  return v->data + (size_t)n * JC_PAGE;
}

// A usage-map row or ordinary row must have a bounded monotone directory.
static inline bool jc_row(const uint8_t *p, uint32_t row, JCBudget *b, size_t *start, size_t *end) {
  const uint32_t count = jc_u16(p + 8);
  if (p[0] != 1 || p[1] != 1 || jc_u16(p + 2) > JC_PAGE || count > 255 || row >= count) {
    return false;
  }
  const size_t first = 10 + 2 * (size_t)count;
  size_t previous = JC_PAGE;
  for (uint32_t i = 0; i < count; i++) {
    if (!jc_step(b)) {
      return false;
    }
    const uint16_t word = jc_u16(p + 10 + i * 2);
    const size_t at = word & 0x1fff;
    if (at < first || at > previous || (at == previous && (word & 0xe000) != 0xc000)) {
      return false;
    }
    if (i == row) {
      if (word & 0xe000) {
        return false;
      }
      *start = at; *end = previous;
    }
    previous = at;
  }
  return *start < *end;
}

static inline bool jc_schema(const uint8_t *p, JCBudget *b, JCSchema *s) {
  memset(s, 0, sizeof(*s));
  const uint32_t limit = jc_u32(p + 8), physical = jc_u32(p + 31);
  const uint32_t count = jc_u16(p + 25), maximum = jc_u16(p + 21), variables = jc_u16(p + 23);
  if (memcmp(p, "\x02\x01VC", 4) || jc_u32(p + 4) || limit < 43 || limit > JC_PAGE
      || !count || count > maximum || maximum > 255 || variables > maximum
      || physical > (limit - 43) / 8) {
    return false;
  }
  const size_t columns = 43 + physical * 8;
  if (count > (limit - columns) / 18) {
    return false;
  }
  size_t names = columns + count * 18;
  bool numbers[256] = {0}, slots[256] = {0}, got_id = false, got_type = false;
  uint32_t extent = 0;
  for (uint32_t i = 0; i < count; i++) {
    if (!jc_step(b)) {
      return false;
    }
    const uint8_t *c = p + columns + i * 18;
    const uint32_t number = jc_u16(c + 1), variable = jc_u16(c + 3);
    const uint32_t offset = jc_u16(c + 14), length = jc_u16(c + 16);
    if (number >= maximum || numbers[number]) {
      return false;
    }
    numbers[number] = true;
    if ((c[13] & 1) && c[0] != 1) {
      if (offset + length >= JC_PAGE) {
        return false;
      }
      if (offset + length > extent) {
        extent = offset + length;
      }
    }
    else if (!(c[13] & 1)) {
      if (variable >= variables || slots[variable]) {
        return false;
      }
      slots[variable] = true;
    }
    if (names >= limit) {
      return false;
    }
    const uint32_t size = p[names++];
    if (size > limit - names) {
      return false;
    }
    if (size == 2 && !memcmp(p + names, "Id", 2)) {
      if (got_id || c[0] != 4 || length != 4 || !(c[13] & 1)) {
        return false;
      }
      got_id = true; s->id = (JCField){number, offset, length};
    }
    if (size == 4 && !memcmp(p + names, "Type", 4)) {
      if (got_type || c[0] != 3 || length != 2 || !(c[13] & 1)) {
        return false;
      }
      got_type = true; s->type = (JCField){number, offset, length};
    }
    names += size;
  }
  s->maximum = maximum; s->variables = variables; s->extent = extent;
  return got_id && got_type;
}

// Jet3 row jumps are absent in this deliberately narrow <=256-byte domain.
static inline bool jc_fields(const uint8_t *p, uint32_t row, const JCSchema *s,
    JCBudget *b, uint32_t *id, uint16_t *type) {
  size_t start = 0, end = 0;
  if (jc_u32(p + 4) != 2 || !jc_row(p, row, b, &start, &end) || end - start > 256) {
    return false;
  }
  const uint32_t columns = p[start], null_bytes = (columns + 7) / 8;
  if (columns > s->maximum || null_bytes > end - start - 1) {
    return false;
  }
  const size_t null_start = end - null_bytes;
  size_t fixed_end = null_start;
  if (s->variables) {
    if (null_start <= start + 1) {
      return false;
    }
    const uint32_t n = p[null_start - 1];
    if (n > s->variables || null_start < n + 2) {
      return false;
    }
    const size_t top = null_start - 2, bottom = top - n;
    if (start + 1 + s->extent > bottom) {
      return false;
    }
    uint32_t previous = 0;
    for (uint32_t i = 0; i <= n; i++) {
      if (!jc_step(b)) {
        return false;
      }
      const uint32_t at = p[top - i];
      if (at < 1u + s->extent || at > bottom - start || at < previous) {
        return false;
      }
      previous = at;
    }
    fixed_end = start + p[top];
  }
  if (start + 1 + s->extent > fixed_end) {
    return false;
  }
  const JCField fields[2] = {s->id, s->type};
  uint32_t values[2];
  for (uint32_t i = 0; i < 2; i++) {
    if (!jc_step(b)) {
      return false;
    }
    const JCField *f = &fields[i];
    const size_t at = start + 1 + f->offset;
    if (f->number >= columns || !(p[null_start + f->number / 8] & (1u << (f->number % 8)))
        || at + f->length > fixed_end) {
      return false;
    }
    values[i] = i ? jc_u16(p + at) : jc_u32(p + at);
  }
  *id = values[0]; *type = (uint16_t)values[1];
  return true;
}

static inline JCOwnership jc_owned(const JCView *v, uint32_t target, JCBudget *b, uint32_t *required) {
  const uint8_t *table = jc_page(v, 2, b, required);
  if (!table || table[0] != 2 || table[1] != 1 || jc_u32(table + 8) < 39 || !jc_step(b)) {
    return JC_UNKNOWN;
  }
  const uint32_t page_number = (uint32_t)table[36] | ((uint32_t)table[37] << 8) | ((uint32_t)table[38] << 16);
  if (!page_number) {
    return JC_UNKNOWN;
  }
  const uint8_t *p = jc_page(v, page_number, b, required);
  size_t start = 0, end = 0;
  if (!p || !jc_row(p, table[35], b, &start, &end) || end - start < 5 || !jc_step(b)) {
    return JC_UNKNOWN;
  }
  const uint8_t *map = p + start;
  if (map[0] == 0) {
    const uint32_t first = jc_u32(map + 1);
    if (first > INT32_MAX) {
      return JC_UNKNOWN;
    }
    if (target < first || target - first >= (end - start - 5) * 8) {
      return JC_NOT_OWNED;
    }
    const uint32_t bit = target - first;
    return (map[5 + bit / 8] & (1u << (bit % 8))) ? JC_OWNED : JC_NOT_OWNED;
  }
  if (map[0] != 1) {
    return JC_UNKNOWN;
  }
  const uint32_t bits = (JC_PAGE - 4) * 8, pointer = 1 + 4 * (target / bits);
  if (pointer + 4 > end - start) {
    return JC_NOT_OWNED;
  }
  const uint32_t indirect = jc_u32(map + pointer);
  if (!indirect) {
    return JC_NOT_OWNED;
  }
  const uint8_t *bitmap = jc_page(v, indirect, b, required);
  if (!bitmap || bitmap[0] != 5 || bitmap[1] != 1) {
    return JC_UNKNOWN;
  }
  const uint32_t bit = target % bits;
  return (bitmap[4 + bit / 8] & (1u << (bit % 8))) ? JC_OWNED : JC_NOT_OWNED;
}

// Caller supplies the immutable allocation witness and shared work allowance.
static inline JCCatalogResult jc_catalog_scan(const JCView *v, JCBudget *b,
    JCTargetSink sink, void *opaque) {
  JCCatalogResult r = {0};
  if (!v || !b || !v->data || !v->allocated || v->known < 3 || v->known > v->target
      || v->target > JC_MAX_PAGES || b->exhausted) {
    return r;
  }
  const uint8_t *table = jc_page(v, 2, b, &r.required);
  JCSchema schema;
  if (!table || !jc_schema(table, b, &schema)) {
    return r;
  }
  r.schema_known = true;
  for (uint32_t n = 1; n < v->known; n++) {
    if (!jc_step(b)) {
      return r;
    }
    if (!v->allocated[n]) {
      continue;
    }
    const uint8_t *page = jc_page(v, n, b, &r.required);
    if (!page) {
      return r;
    }
    if (page[0] != 1 || page[1] != 1 || jc_u32(page + 4) != 2) {
      continue;
    }
    const JCOwnership ownership = jc_owned(v, n, b, &r.required);
    if (b->exhausted) {
      return r;
    }
    if (ownership != JC_OWNED) {
      r.unsupported_pages++;
      continue;
    }
    r.source_pages++;
    const uint32_t count = jc_u16(page + 8);
    if (count > 255) {
      r.unsupported_pages++;
      continue;
    }
    for (uint32_t row = 0; row < count; row++) {
      r.rows++;
      uint32_t id = 0; uint16_t type = 0;
      if (!jc_fields(page, row, &schema, b, &id, &type)) {
        r.unsupported_rows++;
        if (b->exhausted) {
          return r;
        }
        continue;
      }
      if (type != 1) {
        r.nonlocal_rows++;
        continue;
      }
      JCTarget target = {n, row, id, r.required, JC_MISSING_TABLE};
      if (id >= v->target) {
        target.state = JC_CONFLICT_RANGE; r.conflicts++;
      }
      else if (!v->allocated[id]) {
        target.state = JC_FREE_TARGET; r.free_targets++;
      }
      else if (id >= v->known) {
        r.missing++;
      }
      else {
        const uint8_t *destination = jc_page(v, id, b, &r.required);
        if (!destination) {
          return r;
        }
        if (destination[0] == 2 && destination[1] == 1) {
          target.state = JC_KNOWN_TABLE; r.known++;
        }
        else {
          target.state = JC_CONFLICT_TYPE; r.conflicts++;
        }
      }
      target.required = r.required;
      if (sink && !sink(&target, opaque)) {
        return r;
      }
    }
  }
  r.complete = true;
  return r;
}
#endif

/* Optional catalog search core. Physical reads/publication are caller-owned.
 * Catalog observations are positive search guides, not global rejection rules.
 * A complete proposal is only an independent PROMISING output. */
#ifndef ACCESS_JET3_CATALOG_CORE_H
#define ACCESS_JET3_CATALOG_CORE_H
typedef enum {
  ACCESS_CATALOG_OK, ACCESS_CATALOG_CONFLICT, ACCESS_CATALOG_UNAVAILABLE,
  ACCESS_CATALOG_UNKNOWN, ACCESS_CATALOG_LIMIT, ACCESS_CATALOG_READ_ERROR
} AccessCatalogStatus;
typedef AccessCatalogStatus (*AccessCatalogRead)(void *, uint64_t, uint8_t *);
typedef bool (*AccessCatalogPublish)(void *, const uint64_t *, uint32_t,
    const uint8_t *, AccessProfile);
typedef struct {
  const uint8_t *prefix;
  const uint64_t *original_map;
  const AccessLayout *layout;
  uint32_t prefix_blocks, total_pages;
  uint64_t image_blocks;
  AccessCatalogRead read;
  AccessCatalogPublish publish;
  void *opaque;
} AccessCatalogInput;
typedef struct {
  uint8_t *data, *fresh;
  uint64_t *map;
  uint32_t known;
} AccessCatalogScratch;

static inline bool access_catalog_charge(AccessCatalogProgress *p,
    AccessPendingProgress *budget, uint64_t pairs, uint64_t copies,
    uint64_t pages, uint64_t references);
static inline bool access_catalog_select(const JCTarget *target, void *opaque);
static inline AccessCatalogStatus access_catalog_anchor(const AccessCatalogInput *in,
    AccessCatalogProgress *p, AccessPendingProgress *budget, uint32_t *anchor);
static inline AccessCatalogStatus access_catalog_structure(const AccessCatalogInput *in,
    const uint8_t *data, uint32_t known, AccessCatalogProgress *p,
    AccessPendingProgress *budget);
static inline AccessCatalogStatus access_catalog_materialize(const AccessCatalogInput *in,
    AccessCatalogScratch *s, uint32_t retained, uint32_t count, uint64_t source,
    AccessCatalogProgress *p, AccessPendingProgress *budget);
static inline AccessCatalogStatus access_catalog_complete(const AccessCatalogInput *in,
    AccessCatalogScratch *s, AccessCatalogProgress *p, AccessPendingProgress *budget);
static inline void access_catalog_next(AccessCatalogProgress *p, bool next_source);
static inline AccessCatalogStatus access_catalog_restore(const AccessCatalogInput *in,
    AccessCatalogScratch *s, AccessCatalogProgress *p, AccessPendingProgress *budget);
static inline AccessCatalogStatus access_catalog_step(const AccessCatalogInput *in,
    AccessCatalogScratch *s, AccessCatalogProgress *p, AccessPendingProgress *budget);

static inline bool access_catalog_charge(AccessCatalogProgress *p,
    AccessPendingProgress *budget, uint64_t pairs, uint64_t copies,
    uint64_t pages, uint64_t references) {
  if (!access_directed_charge(budget, pairs, copies, pages, references)) {
    p->flags |= ACCESS_CATALOG_CAPPED;
    return false;
  }
  p->scope_pairs += pairs; p->scope_copies += copies;
  p->scope_pages += pages; p->scope_references += references;
  return true;
}

// The lowest supported missing pointer is a deterministic optional anchor.
// Missing/unsupported catalog evidence leaves all ordinary recovery untouched.
static inline bool access_catalog_select(const JCTarget *target, void *opaque) {
  uint32_t *anchor = opaque;
  if (target->state == JC_MISSING_TABLE && target->target < *anchor) {
    *anchor = target->target;
  }
  return true;
}

static inline AccessCatalogStatus access_catalog_anchor(const AccessCatalogInput *in,
    AccessCatalogProgress *p, AccessPendingProgress *budget, uint32_t *anchor) {
  const uint64_t pages = ACCESS_PENDING_PAGE_LIMIT - budget->pages;
  const uint64_t refs = ACCESS_PENDING_REFERENCE_LIMIT - budget->references;
  JCBudget b = {pages, refs, false};
  const JCView view = {in->prefix, in->layout->used_pages,
      2 * in->prefix_blocks, in->total_pages};
  *anchor = UINT32_MAX;
  const JCCatalogResult result = jc_catalog_scan(&view, &b, access_catalog_select, anchor);
  if (!access_catalog_charge(p, budget, 0, 0, pages - b.pages, refs - b.steps)
      || b.exhausted) {
    return ACCESS_CATALOG_LIMIT;
  }
  return result.complete && result.schema_known && *anchor < in->total_pages
      ? ACCESS_CATALOG_OK : ACCESS_CATALOG_UNKNOWN;
}

// Reuse existing structured-reference and numeric-key checks against ORIGINAL P.
// Unsupported encodings remain unknown; no CLOSED index certificate is claimed.
static inline AccessCatalogStatus access_catalog_structure(const AccessCatalogInput *in,
    const uint8_t *data, uint32_t known, AccessCatalogProgress *p,
    AccessPendingProgress *budget) {
  // Every structural copy first consumes a page visit. Limiting that grant
  // bounds copies before inspection; charge the actual copies afterward.
  const uint64_t copies = ACCESS_PENDING_COPY_LIMIT - budget->copies;
  const uint64_t pages = ACCESS_PENDING_PAGE_LIMIT - budget->pages;
  AccessPendingStructureBudget b = {
    aj3d_allowance(pages < copies ? pages : copies, ACCESS_PENDING_MAX_PAGE_VISITS),
    aj3d_allowance(ACCESS_PENDING_REFERENCE_LIMIT - budget->references,
                    ACCESS_PENDING_MAX_REFERENCE_VISITS)};
  const AccessPendingStructureView view = {data, (uint64_t)known * 2048,
      (uint64_t)in->prefix_blocks * 4096, in->layout, in->total_pages, true};
  const AccessPendingStructureResult structure = access_pending_structure_inspect(&view, &b);
  if (!access_catalog_charge(p, budget, 0, structure.page_copies, structure.page_visits,
                              structure.reference_visits)
      || (structure.reasons & (ACCESS_PENDING_PAGE_CAP | ACCESS_PENDING_REFERENCE_CAP))) {
    return ACCESS_CATALOG_LIMIT;
  }
  if (structure.local_bad || structure.bad_references) {
    return ACCESS_CATALOG_CONFLICT;
  }
  if (!structure.complete_known_scan || (structure.reasons & ~ACCESS_PENDING_UNKNOWN_BYTES)) {
    return ACCESS_CATALOG_UNKNOWN;
  }
  AKBudget kb = {aj3d_allowance(ACCESS_PENDING_PAGE_LIMIT - budget->pages, AK_MAX_PAGE_TESTS),
      aj3d_allowance(ACCESS_PENDING_REFERENCE_LIMIT - budget->references, AK_MAX_REFERENCE_TESTS)};
  const AKBudget before = kb;
  const AKView kv = {data, (size_t)known * 2048, 2048, 0, 0, false,
      2 * in->prefix_blocks, in->layout->used_pages, in->total_pages, in->total_pages, true};
  AJ3DTap *saved_tap = aj3d_active_tap;
  AJ3RLeaf *saved_leaf = aj3r_active;
  aj3d_active_tap = NULL; aj3r_active = NULL;
  const AKResult keys = ak_scan_known_leaves(&kv, &kb, NULL, NULL);
  aj3d_active_tap = saved_tap; aj3r_active = saved_leaf;
  if (!access_catalog_charge(p, budget, 0, 0, before.page_tests_left - kb.page_tests_left,
                              before.reference_tests_left - kb.reference_tests_left)
      || (keys.unknown_reasons & AK_U_BUDGET)) {
    return ACCESS_CATALOG_LIMIT;
  }
  if (keys.unknown_reasons & (AK_U_VIEW | AK_U_ALLOCATION)) {
    return ACCESS_CATALOG_UNKNOWN;
  }
  return keys.conflicts ? ACCESS_CATALOG_CONFLICT : ACCESS_CATALOG_OK;
}

// Append whole physical blocks. The final unused half of an odd-page database
// is backing storage, not a page to validate or part of the published length.
static inline AccessCatalogStatus access_catalog_materialize(const AccessCatalogInput *in,
    AccessCatalogScratch *s, uint32_t retained, uint32_t count, uint64_t source,
    AccessCatalogProgress *p, AccessPendingProgress *budget) {
  if (source >= in->image_blocks || count <= retained
      || count - retained > in->image_blocks - source) {
    return ACCESS_CATALOG_UNAVAILABLE;
  }
  if (!access_catalog_charge(p, budget, 0, 0, 0, retained)) {
    return ACCESS_CATALOG_LIMIT;
  }
  for (uint32_t i = 0; i < retained; i++) {
    if (s->map[i] >= source && s->map[i] - source < count - retained) {
      return ACCESS_CATALOG_UNAVAILABLE;
    }
  }
  for (uint32_t i = retained; i < count; i++) {
    if (!access_catalog_charge(p, budget, 0, 2, 2, 1)) {
      return ACCESS_CATALOG_LIMIT;
    }
    s->map[i] = source + i - retained;
    const AccessCatalogStatus status = in->read(in->opaque, s->map[i], s->data + (size_t)i * 4096);
    if (status != ACCESS_CATALOG_OK) {
      return status;
    }
    for (uint32_t half = 0; half < 2 && 2 * i + half < in->total_pages; half++) {
      if (in->layout->used_pages[2 * i + half]
          && !access_page_valid(s->data + (size_t)i * 4096 + half * 2048, in->layout)) {
        return ACCESS_CATALOG_CONFLICT;
      }
    }
  }
  s->known = count * 2 < in->total_pages ? count * 2 : in->total_pages;
  return ACCESS_CATALOG_OK;
}

// Full parser, a separate live physical reread and byte equality precede output.
// No validity/coverage promotion is made; ordinary candidate state is unchanged.
static inline AccessCatalogStatus access_catalog_complete(const AccessCatalogInput *in,
    AccessCatalogScratch *s, AccessCatalogProgress *p, AccessPendingProgress *budget) {
  const uint32_t pages = in->total_pages, blocks = (pages + 1) / 2;
  const uint64_t bytes = (uint64_t)pages * 2048;
  const uint64_t parse_pages = (2048 / 4 + 8) * (uint64_t)pages + 16;
  const uint64_t parse_refs = (2048 / 4 + 4) * (uint64_t)pages + 16;
  AccessLayout parsed = {0};
  AccessCatalogStatus status = ACCESS_CATALOG_CONFLICT;
  if (!access_catalog_charge(p, budget, 0, parse_pages, parse_pages, parse_refs)) {
    return ACCESS_CATALOG_LIMIT;
  }
  if (!access_parse(s->data, bytes, &parsed) || parsed.page_size != 2048
      || parsed.version || parsed.ace || parsed.encoding_key || parsed.encoded
      || parsed.unsupported_encoding || parsed.available_pages != pages
      || parsed.required_pages != pages || parsed.inferred_size != bytes
      || !parsed.used_pages || memcmp(parsed.used_pages, in->layout->used_pages, pages)) {
    goto done;
  }
  for (uint32_t i = 0; i < blocks; i++) {
    if (!access_catalog_charge(p, budget, 0, 2, 2, 0)) {
      status = ACCESS_CATALOG_LIMIT;
      goto done;
    }
    status = in->read(in->opaque, s->map[i], s->fresh + (size_t)i * 4096);
    if (status != ACCESS_CATALOG_OK) {
      goto done;
    }
  }
  if (!access_catalog_charge(p, budget, 0, 0, 2 * (uint64_t)pages, blocks)) {
    status = ACCESS_CATALOG_LIMIT;
    goto done;
  }
  if (memcmp(s->data, s->fresh, (size_t)bytes)
      || memcmp(s->fresh, in->prefix, (size_t)in->prefix_blocks * 4096)) {
    status = ACCESS_CATALOG_READ_ERROR;
    goto done;
  }
  // The parser already checked exactly these bytes. Repeating it after equality
  // would establish nothing new; the native writer performs its own live check.
  if (!access_catalog_charge(p, budget, 0, 8 * (uint64_t)blocks,
                              8 * (uint64_t)blocks, blocks)) {
    status = ACCESS_CATALOG_LIMIT;
    goto done;
  }
  if (!in->publish(in->opaque, s->map, pages, s->fresh, parsed.profile)) {
    status = ACCESS_CATALOG_READ_ERROR;
    goto done;
  }
  p->publications++;
  status = ACCESS_CATALOG_OK;
done:
  access_layout_clear(&parsed);
  return status;
}

static inline void access_catalog_next(AccessCatalogProgress *p, bool next_source) {
  p->flags &= ~ACCESS_CATALOG_ACTIVE;
  p->next_second = p->second_base = 0;
  p->q_view = p->q_map_view = (XXH128_hash_t){0};
  if (next_source || p->cut_blocks == (p->target_pages + 1) / 2) {
    p->first_source++;
    p->cut_blocks = p->minimum_cut;
  }
  else {
    p->cut_blocks++;
  }
  if (p->first_source == p->image_blocks) {
    p->flags |= ACCESS_CATALOG_FINISHED;
  }
}

// Restore only saved bytes/map. Discovery/proof and finished second trials are
// not replayed. Immutable P and the stored Q digests bind this reconstruction.
static inline AccessCatalogStatus access_catalog_restore(const AccessCatalogInput *in,
    AccessCatalogScratch *s, AccessCatalogProgress *p, AccessPendingProgress *budget) {
  const uint32_t count = (p->flags & ACCESS_CATALOG_ACTIVE)
      ? (uint32_t)p->cut_blocks : in->prefix_blocks;
  if (!access_catalog_charge(p, budget, 0, 2 * (uint64_t)count,
                              4 * (uint64_t)count, 2 * (uint64_t)count)) {
    return ACCESS_CATALOG_LIMIT;
  }
  for (uint32_t i = 0; i < count; i++) {
    s->map[i] = i < in->prefix_blocks ? in->original_map[i]
        : p->first_source + i - in->prefix_blocks;
    const AccessCatalogStatus status = in->read(in->opaque, s->map[i], s->data + (size_t)i * 4096);
    if (status != ACCESS_CATALOG_OK) {
      return status;
    }
  }
  if (memcmp(s->data, in->prefix, (size_t)in->prefix_blocks * 4096)) {
    return ACCESS_CATALOG_READ_ERROR;
  }
  if ((p->flags & ACCESS_CATALOG_ACTIVE)
      && (!XXH128_isEqual(p->q_view, XXH3_128bits(s->data, (size_t)count * 4096))
          || !XXH128_isEqual(p->q_map_view, XXH3_128bits(s->map, (size_t)count * sizeof(uint64_t))))) {
    return ACCESS_CATALOG_READ_ERROR;
  }
  s->known = 2 * count;
  return ACCESS_CATALOG_OK;
}

// One atomic proposal, followed by cursor commit. The native adapter may poll
// only after this call, including after publication, so completed work survives.
static inline AccessCatalogStatus access_catalog_step(const AccessCatalogInput *in,
    AccessCatalogScratch *s, AccessCatalogProgress *p, AccessPendingProgress *budget) {
  const uint64_t terminal = ACCESS_CATALOG_FINISHED | ACCESS_CATALOG_CAPPED | ACCESS_CATALOG_INCOMPLETE;
  if (p->flags & terminal) {
    return ACCESS_CATALOG_UNKNOWN;
  }
  const uint32_t blocks = (in->total_pages + 1) / 2;
  const bool inner = (p->flags & ACCESS_CATALOG_ACTIVE) != 0;
  if (inner && p->next_second == in->image_blocks) {
    access_catalog_next(p, false);
    return ACCESS_CATALOG_OK;
  }
  if (!access_catalog_charge(p, budget, 1, 0, 0, 0)) {
    return ACCESS_CATALOG_LIMIT;
  }
  AccessCatalogStatus status;
  bool skip_source = false;
  if (!inner) {
    // Reject non-table anchor locations before paying for a whole prefix view.
    const uint64_t offset = p->anchor / 2 - in->prefix_blocks;
    if (offset >= in->image_blocks - p->first_source) {
      status = ACCESS_CATALOG_UNAVAILABLE;
      skip_source = true;
      goto complete;
    }
    if (!access_catalog_charge(p, budget, 0, 2, 2, 0)) {
      return ACCESS_CATALOG_LIMIT;
    }
    uint8_t anchor_block[4096];
    status = in->read(in->opaque, p->first_source + offset, anchor_block);
    if (status != ACCESS_CATALOG_OK) {
      skip_source = true;
      goto complete;
    }
    const uint8_t *table = anchor_block + (p->anchor & 1) * 2048;
    if (memcmp(table, "\x02\x01VC", 4)) {
      status = ACCESS_CATALOG_CONFLICT;
      skip_source = true;
      goto complete;
    }
  }
  status = access_catalog_materialize(in, s,
      inner ? (uint32_t)p->cut_blocks : in->prefix_blocks,
      inner ? blocks : (uint32_t)p->cut_blocks,
      inner ? p->next_second : p->first_source, p, budget);
  if (!inner && (status == ACCESS_CATALOG_CONFLICT || status == ACCESS_CATALOG_UNAVAILABLE)) {
    skip_source = true;
  }
  if (status == ACCESS_CATALOG_OK) {
    status = access_catalog_structure(in, s->data, s->known, p, budget);
    if (status == ACCESS_CATALOG_OK && s->known == in->total_pages) {
      status = access_catalog_complete(in, s, p, budget);
    }
    else if (status == ACCESS_CATALOG_OK && !inner) {
      if (!access_catalog_charge(p, budget, 0, 0, 2 * p->cut_blocks + 1, p->cut_blocks)) {
        return ACCESS_CATALOG_LIMIT;
      }
      p->q_view = XXH3_128bits(s->data, (size_t)p->cut_blocks * 4096);
      p->q_map_view = XXH3_128bits(s->map, (size_t)p->cut_blocks * sizeof(uint64_t));
      p->second_base = p->second_trials;
      p->flags |= ACCESS_CATALOG_ACTIVE;
    }
  }
complete:
  if (status == ACCESS_CATALOG_LIMIT) {
    p->flags |= ACCESS_CATALOG_CAPPED;
  }
  else if (status == ACCESS_CATALOG_READ_ERROR || status == ACCESS_CATALOG_UNKNOWN) {
    p->flags |= ACCESS_CATALOG_INCOMPLETE;
  }
  else if (inner) {
    p->second_trials++;
    p->next_second++;
  }
  else {
    p->first_trials++;
    if (!(p->flags & ACCESS_CATALOG_ACTIVE)) {
      access_catalog_next(p, skip_source);
    }
  }
  return status;
}
#endif

/* Optional catalog recovery: whole4K backing, logical2K pages, no backend edit. */
#ifndef ACCESS_JET3_CATALOG_NATIVE_H
#define ACCESS_JET3_CATALOG_NATIVE_H
typedef struct {
  CarveInfo *candidate;
  AccessCatalogProgress *progress;
} AccessCatalogNative;

static inline AccessCatalogStatus access_catalog_native_read(void *opaque,
    uint64_t physical, uint8_t *bytes);
static inline bool access_catalog_native_publish(void *opaque, const uint64_t *map,
    uint32_t pages, const uint8_t *bytes, AccessProfile profile);
static inline AccessRecoveryResult access_catalog_native_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations);

static inline AccessCatalogStatus access_catalog_native_read(void *opaque,
    uint64_t physical, uint8_t *bytes) {
  AccessCatalogNative *native = opaque;
  uint64_t apparent = 0;
  const uint8_t *data = NULL;
  bool unreadable = false;
  if (!access_jet3_paired_locate(native->candidate, physical, &apparent, &data, &unreadable)) {
    return unreadable ? ACCESS_CATALOG_READ_ERROR : ACCESS_CATALOG_UNAVAILABLE;
  }
  memcpy(bytes, data, 4096);
  return ACCESS_CATALOG_OK;
}

// Reuse the qualified output-only lifecycle, including the backing mate at odd
// EOF. The writer can deduplicate a submission; success is not a durability claim.
static inline bool access_catalog_native_publish(void *opaque, const uint64_t *map,
    uint32_t pages, const uint8_t *bytes, AccessProfile profile) {
  AccessCatalogNative *native = opaque;
  const AccessCatalogProgress *p = native->progress;
  const uint32_t blocks = (pages + 1) / 2;
  uint64_t physical[4096];
  for (uint32_t i = 0; i < blocks; i++) {
    physical[2 * i] = 2 * map[i];
    physical[2 * i + 1] = 2 * map[i] + 1;
  }
  const AccessJet3PairedProgress scope = {.view=p->view, .prefix_view=p->prefix_view,
      .prefix_blocks=p->prefix_blocks, .target_pages=p->target_pages};
  return access_jet3_paired_write_map(native->candidate, &scope, physical, pages, bytes, &profile);
}

static inline AccessRecoveryResult access_catalog_native_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations) {
  if (!candidate || !*candidate || !(*candidate)->b || !state || !iterations
      || !scalpel_state.write_promising || scalpel_state.blocksize != 4096
      || blocks < 2 || blocks >= total || target % 2048 || target / 2048 > 4096
      || total != (target + 4095) / 4096 || target <= blocks * 4096
      || target > scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE
      || blockvector_get_num_blocks((*candidate)->b) != blocks
      || blockvector_get_data_length((*candidate)->b) != blocks * 4096
      || (state->pending.flags & ACCESS_PENDING_AMBIGUOUS)) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const AccessPendingProgress *context = &state->pending;
  if ((context->flags & ACCESS_PENDING_STARTED)
      && (context->prefix_blocks != blocks || context->total_blocks != total
          || context->target_length != target
          || !(context->flags & (ACCESS_PENDING_FINISHED | ACCESS_PENDING_CAPPED | ACCESS_PENDING_INELIGIBLE)))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint8_t *live = (const uint8_t *)blockvector_get_data_pointer((*candidate)->b);
  AccessLayout header = {0}, layout = {0};
  if (!live || !access_header_parse(live, blocks * 4096, &header)
      || header.version || header.ace || header.page_size != 2048
      || header.encoded || header.encoding_key || header.unsupported_encoding) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  const uint64_t image = filemirror_filesize(scalpel_state.filemirror) / 4096;
  if (image < total || image > INT64_MAX / 4096) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  AccessCatalogProgress *p = &state->catalog;
  AccessPendingProgress *budget = &state->catalog_budget;
  const XXH128_hash_t view = validator_search_view(*candidate);
  const XXH128_hash_t prefix_view = access_prefix_view(*candidate);
  if ((p->flags & ACCESS_CATALOG_STARTED)
      && (!XXH128_isEqual(p->view, view) || !XXH128_isEqual(p->prefix_view, prefix_view)
          || p->image_blocks != image || p->prefix_blocks != blocks
          || p->target_pages != target / 2048)) {
    access_catalog_reset(p);
  }
  const bool starting = !(p->flags & ACCESS_CATALOG_STARTED);
  if (!starting && (!access_catalog_state_valid(p, budget, 4096)
      || (p->flags & (ACCESS_CATALOG_FINISHED | ACCESS_CATALOG_CAPPED | ACCESS_CATALOG_INCOMPLETE)))) {
    return ACCESS_RECOVERY_NO_MATCH;
  }
  if (starting) {
    p->policy = ACCESS_CATALOG_POLICY; p->view = view; p->prefix_view = prefix_view;
    p->image_blocks = image; p->prefix_blocks = blocks; p->target_pages = target / 2048;
    p->flags = ACCESS_CATALOG_STARTED;
  }
  AccessRecoveryResult result = ACCESS_RECOVERY_NO_MATCH;
  AccessCatalogScratch s = {0};
  uint8_t *prefix = NULL;
  uint64_t *original_map = NULL;
  AccessCatalogNative native = {*candidate, p};
  // Allocation parsing and scratch preparation are charged even on restore.
  if (!access_catalog_charge(p, budget, 0, 4 * total + 2 * blocks + 4,
                              4 * total + 4 * blocks + 4, blocks * blocks + 32768)) {
    goto done;
  }
  if (!access_pending_usage(live, blocks * 4096, target, &layout)
      || layout.page_size != 2048 || layout.version || layout.ace) {
    p->flags |= ACCESS_CATALOG_INCOMPLETE;
    goto done;
  }
  prefix = malloc((size_t)blocks * 4096);
  original_map = malloc((size_t)blocks * sizeof(uint64_t));
  s.data = malloc((size_t)total * 4096); s.fresh = malloc((size_t)total * 4096);
  s.map = malloc((size_t)total * sizeof(uint64_t));
  check_memory_allocation(prefix, __LINE__, __FILE__, "Access catalog prefix");
  check_memory_allocation(original_map, __LINE__, __FILE__, "Access catalog original map");
  check_memory_allocation(s.data, __LINE__, __FILE__, "Access catalog trial");
  check_memory_allocation(s.fresh, __LINE__, __FILE__, "Access catalog reread");
  check_memory_allocation(s.map, __LINE__, __FILE__, "Access catalog map");
  for (uint32_t i = 0; i < blocks; i++) {
    const int64_t actual = blockvector_get_actual_blocknumber((*candidate)->b, i);
    if (actual < 0 || access_catalog_native_read(&native, (uint64_t)actual,
        prefix + (size_t)i * 4096) != ACCESS_CATALOG_OK) {
      p->flags |= ACCESS_CATALOG_INCOMPLETE;
      goto done;
    }
    original_map[i] = (uint64_t)actual;
    for (uint32_t j = 0; j < i; j++) {
      if (original_map[j] == original_map[i]) {
        p->flags |= ACCESS_CATALOG_INCOMPLETE;
        goto done;
      }
    }
  }
  if (memcmp(prefix, live, (size_t)blocks * 4096)) {
    p->flags |= ACCESS_CATALOG_INCOMPLETE;
    goto done;
  }
  const AccessCatalogInput input = {prefix, original_map, &layout, (uint32_t)blocks,
      (uint32_t)(target / 2048), image, access_catalog_native_read,
      access_catalog_native_publish, &native};
  if (starting) {
    uint32_t anchor;
    const AccessCatalogStatus status = access_catalog_anchor(&input, p, budget, &anchor);
    if (status != ACCESS_CATALOG_OK) {
      p->flags |= status == ACCESS_CATALOG_LIMIT ? ACCESS_CATALOG_CAPPED : ACCESS_CATALOG_INCOMPLETE;
      goto done;
    }
    p->anchor = anchor; p->minimum_cut = p->cut_blocks = anchor / 2 + 1;
  }
  const AccessCatalogStatus restored = access_catalog_restore(&input, &s, p, budget);
  if (restored != ACCESS_CATALOG_OK) {
    p->flags |= restored == ACCESS_CATALOG_LIMIT ? ACCESS_CATALOG_CAPPED : ACCESS_CATALOG_INCOMPLETE;
    goto done;
  }
  while (!(p->flags & (ACCESS_CATALOG_FINISHED | ACCESS_CATALOG_CAPPED | ACCESS_CATALOG_INCOMPLETE))) {
    (void)access_catalog_step(&input, &s, p, budget);
    if (access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state)) {
      result = ACCESS_RECOVERY_INTERRUPTED;
      goto done;
    }
    if (!(p->flags & ACCESS_CATALOG_STARTED) || !XXH128_isEqual(p->view, view)
        || !XXH128_isEqual(p->prefix_view, prefix_view)) {
      goto done;
    }
  }
done:
  access_layout_clear(&layout);
  free(prefix); free(original_map); free(s.data); free(s.fresh); free(s.map);
  return result;
}
#endif


static inline AccessRecoveryResult access_jet3_split_finish(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessRecoveryResult paired, AccessLookaheadChoice *choice);

static inline AccessRecoveryResult access_jet3_split_finish(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessRecoveryResult paired, AccessLookaheadChoice *choice) {
  if (!candidate || !*candidate || !state || !choice
      || paired == ACCESS_RECOVERY_INTERRUPTED) {
    return paired == ACCESS_RECOVERY_INTERRUPTED
        ? paired : ACCESS_RECOVERY_NO_MATCH;
  }
  // Keep the old proposal and its budget intact. The split stage owns a
  // separate lifetime and only publishes independent candidate copies.
  if (paired == ACCESS_RECOVERY_MATCH && total > blocks && choice->run > 0
      && choice->run <= total - blocks
      && access_jet3_paired_choice_available(*candidate, choice)) {
    (void)access_jet3_paired_publish_prefix(*candidate, state, choice);
    (void)access_jet3_paired_write_adjacent_tail(*candidate, state, choice);
    if (state->jet3_paired.best_pages == state->jet3_paired.target_pages
        || state->jet3_paired.tail_outcome == ACCESS_JET3_TAIL_PUBLICATION_ATTEMPTED) {
      return ACCESS_RECOVERY_NO_MATCH;
    }
  }
  paired = access_jet3_paired_search_scope(work, candidate, uuidp, uuidc, state, &state->split_budget,
      &state->jet3_split, true, blocks, total, target, iterations, choice);
  if (paired == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
    return paired;
  }
  if (paired == ACCESS_RECOVERY_MATCH) {
    (void)access_jet3_paired_publish_prefix_scope(*candidate, state, &state->split_budget,
        &state->jet3_split, choice);
    (void)access_jet3_paired_write_adjacent_tail_scope(*candidate, state, &state->split_budget,
        &state->jet3_split, choice);
  }
  // Both proposals are independent outputs, not replacements for the parent.
  return ACCESS_RECOVERY_NO_MATCH;
}

static inline AccessRecoveryResult access_optional_modern_search(ThreadWork *work,
    CarveInfo **candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    AccessCarveState *state, uint64_t blocks, uint64_t total, uint64_t target,
    uint64_t *iterations, AccessLookaheadChoice *choice) {
  if (candidate && access_jet3_paired_candidate(*candidate)) {
    return access_jet3_paired_search(work, candidate, uuidp, uuidc, state,
        blocks, total, target, iterations, choice);
  }
  if (scalpel_state.blocksize == ACCESS_JET3_PAGE_SIZE) {
    return access_jet3_search(work, candidate, uuidp, uuidc, state,
        blocks, total, target, iterations, choice);
  }
  uint64_t source = 0;
  uint64_t run = 0;
  const AccessRecoveryResult result = access_directed_search(work, candidate,
      uuidp, uuidc, state, blocks, total, target, iterations, &source, &run);
  if (result == ACCESS_RECOVERY_MATCH) {
    *choice = (AccessLookaheadChoice){source, run, 0, run};
  }
  if (result != ACCESS_RECOVERY_NO_MATCH || !*candidate) {
    return result;
  }
  const AccessRecoveryResult lookahead = access_lookahead_search(
      work, candidate, uuidp, uuidc, state, iterations, choice);
  if (lookahead != ACCESS_RECOVERY_NO_MATCH || !*candidate) {
    return lookahead;
  }
  return access_reverse_search(work, candidate, uuidp, uuidc, state,
                               iterations, choice);
}
static inline bool access_modern_partial_allowed(CarveInfo *candidate,
    AccessCarveState *state, uint8_t *trial, const int64_t *mapping,
    uint64_t known, uint64_t total, uint64_t target, bool *conflicting);

// Missing suffix bytes are unknown, not permission to ignore contradictions
// among pages that an ordinary partial proposal already supplies. This is a
// veto for the bounded modern inline-map domain, not a new acceptance proof.
static inline bool access_modern_partial_allowed(CarveInfo *candidate,
    AccessCarveState *state, uint8_t *trial, const int64_t *mapping,
    uint64_t known, uint64_t total, uint64_t target, bool *conflicting) {
  if (!conflicting) {
    return false;
  }
  *conflicting = false;
  if (!candidate || !candidate->b || !state || !trial || !mapping) {
    return false;
  }
  const uint64_t blocks = blockvector_get_num_blocks(candidate->b);
  if (scalpel_state.blocksize != AJK_PAGE_SIZE || blocks < 2
      || known <= blocks || known > total || total > AJK_MAX_PAGES
      || target != total * AJK_PAGE_SIZE || target > SIZE_MAX
      || target > scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE) {
    return true;
  }
  const uint8_t *prefix = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  AccessLayout header = {0};
  if (!prefix || !access_header_parse(prefix, blocks * AJK_PAGE_SIZE, &header)
      || header.page_size != AJK_PAGE_SIZE || header.encoding_key
      || header.encoded || header.unsupported_encoding) {
    return true;
  }
  AccessLayout layout = {0};
  if (!access_modern_pending_usage(prefix, blocks * AJK_PAGE_SIZE, target, &layout)) {
    access_layout_clear(&layout);
    return true;
  }
  // The fixed two-page metadata check establishes eligibility before a budget
  // failure can veto a proposal. Unsupported layouts retain their old policy.
  AccessPendingProgress *lifetime = &state->pending;
  bool allowed = false;
  if (!access_pending_state_valid(lifetime, scalpel_state.blocksize)
      || !access_directed_charge(lifetime, 0, 2, 3 * blocks, 0)
      || !access_directed_charge(lifetime, 0, known, known, 0)) {
    goto done;
  }
  const uint64_t image = filemirror_apparent_blocks(scalpel_state.filemirror);
  for (uint64_t slot = 0; slot < known; slot++) {
    const int64_t apparent = mapping[slot];
    if (apparent < 0 || (uint64_t)apparent >= image) {
      goto done;
    }
    const int64_t actual = filemirror_actual_blocknumber(scalpel_state.filemirror, apparent);
    if (actual < 0 || filemirror_actual_block_covered(scalpel_state.filemirror, actual)
        || (slot < 2 && actual != blockvector_get_actual_blocknumber(candidate->b, slot))) {
      goto done;
    }
    uint64_t available = 0;
    const void *data = filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                                           actual, &available);
    if (!data || available < AJK_PAGE_SIZE) {
      goto done;
    }
    memcpy(trial + (size_t)slot * AJK_PAGE_SIZE, data, AJK_PAGE_SIZE);
  }
  const uint64_t remaining = (ACCESS_PENDING_PAGE_LIMIT - lifetime->pages) / 2;
  const uint32_t pages = remaining < ACCESS_MODERN_PENDING_MAX_PAGE_VISITS
      ? (uint32_t)remaining : ACCESS_MODERN_PENDING_MAX_PAGE_VISITS;
  const uint32_t references = access_pending_allowance(ACCESS_PENDING_REFERENCE_LIMIT,
      lifetime->references, ACCESS_MODERN_PENDING_MAX_REFERENCE_VISITS);
  AccessModernPendingStructureBudget budget = {pages, references};
  const AccessModernPendingStructureView view = {
    .data = trial, .known_bytes = known * AJK_PAGE_SIZE,
    .prefix_bytes = blocks * AJK_PAGE_SIZE, .layout = &layout,
    .map_capacity = layout.available_pages, .map_complete = true
  };
  const AccessModernPendingStructureResult result =
      access_modern_pending_structure_inspect(&view, &budget);
  const bool charged = access_directed_charge(lifetime, 0, 0,
      (uint64_t)result.page_visits + result.page_copies, result.reference_visits);
  *conflicting = charged && result.complete_known_scan
      && (result.reasons & ~ACCESS_MODERN_PENDING_UNKNOWN_BYTES) == 0
      && (result.local_bad != 0 || result.bad_references != 0
          || result.state == ACCESS_MODERN_PENDING_CONFLICTING);
  allowed = charged && result.complete_known_scan && result.local_bad == 0
      && result.bad_references == 0
      && result.state != ACCESS_MODERN_PENDING_CONFLICTING
      && (result.reasons & ~ACCESS_MODERN_PENDING_UNKNOWN_BYTES) == 0;
done:
  access_layout_clear(&layout);
  return allowed;
}

static inline void access_reassembly_continue(ThreadWork *work,
                                     CarveInfo **candidate,
                                     uuid_string_t uuidp,
                                     uuid_string_t uuidc, AccessCarveState *state) {
  if (!work || !candidate || !*candidate || !(*candidate)->b
      || scalpel_state.blocksize == 0) {
    if (candidate && *candidate) {
      destroy_candidate(candidate);
    }
    return;
  }

  normalize_blockvector((*candidate)->b);
  inflate_blockvector((*candidate)->b);

  // Contiguous validation has already established this prefix. A conservative
  // internal relationship failure may precede the first fragmented page, so
  // reassembly must never discard that known-good frontier.
  AccessSearchProgress *saved = &state->progress;

  if (blockvector_get_data_length((*candidate)->b) != 0
      && (*candidate)->best_validates_to
             < blockvector_get_data_length((*candidate)->b) - 1) {
    (*candidate)->best_validates_to =
        blockvector_get_data_length((*candidate)->b) - 1;
  }

  while (*candidate) {
    access_search_scope(*candidate, state);
    BlockVector *blockvector = (*candidate)->b;
    uint64_t blocks = blockvector_get_num_blocks(blockvector);

    if (blocks < 2
        || blockvector_get_actual_blocknumber(blockvector, 0) < 0) {
      destroy_candidate(candidate);
      return;
    }
    for (uint64_t slot = 1; slot < blocks; slot++) {
      if (blockvector_get_actual_blocknumber(blockvector, slot) < 0) {
        resize_blockvector(blockvector, slot);
        blockvector_set_data_length(
            blockvector, slot * (uint64_t)scalpel_state.blocksize);
        inflate_blockvector(blockvector);
        blocks = slot;
        break;
      }
    }

    AccessLayout current_layout;
    bool current_valid = access_parse(
        (const uint8_t *)blockvector_get_data_pointer(blockvector),
        blockvector_get_data_length(blockvector), &current_layout);
    if (current_layout.inferred_size > saved->retained_target_length) {
      saved->retained_target_length = current_layout.inferred_size;
    }
    const uint64_t target_length = saved->retained_target_length;
    uint64_t current_progress = current_valid
        ? target_length : current_layout.failure_offset;
    uint64_t current_repair_offset = current_layout.repair_offset;
    const AccessProfile current_profile = current_layout.profile;
    const uint32_t current_page_size = current_layout.page_size;
    uint64_t internal_repair_blocks = 0;
    uint64_t internal_run_width = 0;
    bool internal_repair_from_confidence = false;
    if (saved->iteration_active) {
      current_valid = false;
      current_progress = saved->current_progress;
      current_repair_offset = saved->current_repair_offset;
      internal_repair_blocks = saved->internal_repair_blocks;
      internal_run_width = saved->internal_run_width;
      internal_repair_from_confidence = saved->internal_repair_from_confidence;
    }

    if (scalpel_state.mode_verbose && current_valid) {
      lock_fprintf(
          stdout,
          "Access complete mapping review: represented blocks=%" PRIu64
          ", inferred bytes=%" PRIu64 ", retained target bytes=%" PRIu64
          ".\n",
          blocks, current_layout.inferred_size, saved->retained_target_length);
    }

    if (current_valid && !scalpel_state.no_defrag) {
      const uint64_t target_blocks = CEILDIV(
          target_length, scalpel_state.blocksize);
      const uint32_t review_passes =
          scalpel_state.blocksize < current_page_size ? 1 : 2;

      for (uint32_t pass = 0;
           pass < review_passes && internal_run_width == 0; pass++) {
        for (uint64_t slot = 1;
             slot + 1 < target_blocks; slot++) {
          const int64_t previous_apparent =
              blockvector_get_apparent_blocknumber(blockvector, slot - 1);
          const int64_t first_apparent =
              blockvector_get_apparent_blocknumber(blockvector, slot);

          if (previous_apparent < 0 || first_apparent < 0
              || first_apparent != previous_apparent + 1) {
            continue;
          }
          const int64_t first_actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, first_apparent);
          const BlockValidationDecision first_confidence = first_actual < 0
              ? BLOCK_CONFIDENCE_INVALID
              : filemirror_get_blocktype(
                    scalpel_state.filemirror, first_actual,
                    (*candidate)->needleidx);
          const bool first_matches = pass == 0
              ? first_actual >= 0
                    && filemirror_actual_block_is_zero(
                           scalpel_state.filemirror, first_actual)
              : first_confidence < ACCESS_BLOCK_CONFIDENCE;

          if (!first_matches) {
            continue;
          }

          uint64_t end = slot;

          while (end < target_blocks) {
            const int64_t apparent =
                blockvector_get_apparent_blocknumber(blockvector, end);
            const uint64_t relative = end - slot;

            if (relative > (uint64_t)(INT64_MAX - first_apparent)) {
              break;
            }
            const int64_t expected = first_apparent + (int64_t)relative;
            const int64_t actual = filemirror_actual_blocknumber(
                scalpel_state.filemirror, apparent);
            const BlockValidationDecision confidence = actual < 0
                ? BLOCK_CONFIDENCE_INVALID
                : filemirror_get_blocktype(
                      scalpel_state.filemirror, actual,
                      (*candidate)->needleidx);
            const bool matches = pass == 0
                ? actual >= 0
                      && filemirror_actual_block_is_zero(
                             scalpel_state.filemirror, actual)
                : confidence < ACCESS_BLOCK_CONFIDENCE;

            if (apparent < 0 || apparent != expected || !matches) {
              break;
            }
            end++;
          }
          if (end >= target_blocks || end == slot) {
            continue;
          }
          const int64_t following_apparent =
              blockvector_get_apparent_blocknumber(blockvector, end);
          const int64_t following_actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, following_apparent);
          const BlockValidationDecision following_confidence =
              following_actual < 0 ? BLOCK_CONFIDENCE_INVALID
              : filemirror_get_blocktype(
                    scalpel_state.filemirror, following_actual,
                    (*candidate)->needleidx);

          if (following_apparent
                  == first_apparent + (int64_t)(end - slot)
              && following_confidence >= ACCESS_BLOCK_CONFIDENCE
              && access_reassembly_span_covers_complete_pages(
                     slot, end - slot, current_page_size)) {
            internal_repair_blocks = slot;
            internal_run_width = end - slot;
            internal_repair_from_confidence = pass != 0;
            if (scalpel_state.mode_verbose) {
              lock_fprintf(
                  stdout,
                  "Access complete mapping review selected logical block "
                  "%" PRIu64 ", width %" PRIu64 ", evidence=%s.\n",
                  slot, internal_run_width,
                  internal_repair_from_confidence
                      ? "block confidence" : "physical zero run");
            }
            break;
          }
        }
      }
    }

    if (scalpel_state.mode_verbose && !current_valid) {
      lock_fprintf(
          stdout,
          "Access reconstruction frontier: failure byte %" PRIu64
          ", repair byte %" PRIu64 ", retained blocks %" PRIu64 ".\n",
          current_progress, current_repair_offset, blocks);
    }

    if (current_valid && internal_run_width != 0) {
      const uint64_t target_blocks = CEILDIV(
          target_length, scalpel_state.blocksize);
      int64_t *current_mapping = (int64_t *)malloc(
          target_blocks * sizeof(*current_mapping));

      check_memory_allocation(current_mapping, __LINE__, __FILE__,
                              "Access current mapping");
      access_reassembly_fill_prefix_mapping(
          *candidate, current_mapping, target_blocks);
      unsigned char mapping_digest[SHA256_DIGEST_LENGTH];

      SHA256((const unsigned char *)current_mapping,
             target_blocks * sizeof(*current_mapping), mapping_digest);
      /* Zero-run repairs must also avoid reviewing the same complete mapping. */
      const bool already_reviewed = saved->have_last_reviewed_mapping
          && target_length == saved->last_reviewed_target_length
          && internal_repair_blocks == saved->last_reviewed_repair_blocks
          && internal_run_width == saved->last_reviewed_run_width
          && memcmp(mapping_digest, saved->last_reviewed_mapping,
                    sizeof(mapping_digest)) == 0;

      if (!already_reviewed) {
        memcpy(saved->last_reviewed_mapping, mapping_digest,
               sizeof(saved->last_reviewed_mapping));
        saved->last_reviewed_target_length = target_length;
        saved->last_reviewed_repair_blocks = internal_repair_blocks;
        saved->last_reviewed_run_width = internal_run_width;
        saved->have_last_reviewed_mapping = true;
      }
      if (!already_reviewed) {
        (void)access_reassembly_write_mapping_hypothesis(
            *candidate, current_mapping, target_blocks,
            target_length, current_profile);
      }
      free(current_mapping);

      if (already_reviewed) {
        internal_run_width = 0;
      } else {
        resize_blockvector(blockvector, internal_repair_blocks);
        blockvector_set_data_length(
            blockvector,
            internal_repair_blocks * (uint64_t)scalpel_state.blocksize);
        normalize_blockvector(blockvector);
        inflate_blockvector(blockvector);
        saved->retained_blocks = internal_repair_blocks;
        (*candidate)->best_validates_to =
            internal_repair_blocks * (uint64_t)scalpel_state.blocksize - 1;
        blocks = internal_repair_blocks;
        current_valid = false;
        current_progress =
            internal_repair_blocks * (uint64_t)scalpel_state.blocksize;
        current_repair_offset = current_progress;
      }
    }

    if (current_valid) {
      uint64_t extent = target_length;
      AccessProfile resolved_profile = current_profile;

      access_layout_clear(&current_layout);
      if (!scalpel_state.no_defrag) {
        const AccessRecoveryResult tail_result =
            access_reassembly_extend_contiguous_tail(
                work, candidate, uuidp, uuidc, &resolved_profile, state);

        if (tail_result == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
          return;
        }
        blockvector = (*candidate)->b;
        extent = blockvector_get_data_length(blockvector);
      }
      else {
        blockvector_set_data_length(blockvector, extent);
        resize_blockvector(blockvector,
                           CEILDIV(extent, scalpel_state.blocksize));
      }
      access_assign_candidate_profile(*candidate, resolved_profile);
      if (scalpel_state.no_defrag
          && access_candidate_is_contiguous(*candidate)) {
        (*candidate)->flavor = VALIDATED;
        write_candidate(candidate, false);
      }
      else if (scalpel_state.write_promising) {
        (*candidate)->flavor = PROMISING;
        write_candidate(candidate, false);
      }
      else {
        destroy_candidate(candidate);
      }
      return;
    }
    access_layout_clear(&current_layout);

    uint64_t keep_blocks = CEILDIV(current_progress,
                                   scalpel_state.blocksize);

    if (keep_blocks < 2) {
      keep_blocks = 2;
    }
    if (keep_blocks < saved->retained_blocks) {
      keep_blocks = saved->retained_blocks;
    }
    if (keep_blocks < blocks) {
      resize_blockvector(blockvector, keep_blocks);
      blockvector_set_data_length(
          blockvector, keep_blocks * (uint64_t)scalpel_state.blocksize);
      inflate_blockvector(blockvector);
      blocks = keep_blocks;
    }
    if (reassembly_check_max_size(work->id, *candidate, uuidp, uuidc)) {
      break;
    }

    access_search_scope(*candidate, state);
    saved->iteration_active = true;
    saved->current_progress = current_progress;
    saved->current_repair_offset = current_repair_offset;
    saved->internal_repair_blocks = internal_repair_blocks;
    saved->internal_run_width = internal_run_width;
    saved->internal_repair_from_confidence = internal_repair_from_confidence;

    const uint64_t committed_length =
        blocks * (uint64_t)scalpel_state.blocksize;
    const uint64_t target_blocks = target_length == 0
        ? 0 : CEILDIV(target_length, scalpel_state.blocksize);

    if (target_length > committed_length && target_blocks > blocks
        && target_blocks <= filemirror_apparent_blocks(
                                scalpel_state.filemirror)
        && target_length <= SIZE_MAX) {
      uint8_t *trial_data = (uint8_t *)calloc((size_t)target_length, 1);
      int64_t *trial_mapping = (int64_t *)malloc(
          target_blocks * sizeof(*trial_mapping));
      int64_t *partial_mapping = (int64_t *)malloc(
          target_blocks * sizeof(*partial_mapping));
      int64_t *solution_mapping = (int64_t *)malloc(
          target_blocks * sizeof(*solution_mapping));

      check_memory_allocation(trial_data, __LINE__, __FILE__,
                              "Access reassembly trial data");
      check_memory_allocation(trial_mapping, __LINE__, __FILE__,
                              "Access reassembly trial mapping");
      check_memory_allocation(partial_mapping, __LINE__, __FILE__,
                              "Access reassembly partial mapping");
      check_memory_allocation(solution_mapping, __LINE__, __FILE__,
                              "Access reassembly solution mapping");

      memcpy(trial_data, blockvector_get_data_pointer(blockvector),
             (size_t)committed_length);
      AccessLayout support_layout;
      const bool have_support_layout = access_reassembly_build_usage_layout(
          trial_data, target_length, &support_layout);
      access_reassembly_fill_prefix_mapping(
          *candidate, trial_mapping, blocks);
      access_reassembly_fill_prefix_mapping(
          *candidate, partial_mapping, blocks);
      access_reassembly_fill_prefix_mapping(
          *candidate, solution_mapping, blocks);

      uint64_t partial_progress = current_progress;
      uint64_t partial_repair_offset = current_progress;
      uint64_t partial_mapping_blocks = blocks;
      AccessProfile recovered_profile = current_profile;
      uint64_t iterations = 0;
      uint32_t hypotheses_written = 0;
      bool mapping_committed = false;
      bool strong_hypothesis = false;
      uint64_t trusted_partial_blocks = blocks;

      // A page can expose a broken relationship before the physical gap that
      // caused it. Walk through the intervening Access-supported pages and
      // let the complete gap solver start at the first unsupported run. This
      // is an accelerator only; the exhaustive search at the parser frontier
      // still runs below when the supported boundary is inconclusive.
      uint64_t supported_prefix_blocks = blocks;
      int64_t supported_apparent = trial_mapping[blocks - 1];
      uint64_t supported_gap_width = 0;
      bool supported_gap_found = false;

      // A complete mapping review can locate an embedded physical hole before
      // the candidate is shortened to its repair point. Preserve that result
      // so the gap and displaced-run solvers evaluate the reviewed width
      // directly instead of trying to rediscover it from the shorter prefix.
      if (internal_run_width != 0
          && !internal_repair_from_confidence
          && internal_repair_blocks == blocks) {
        supported_gap_width = internal_run_width;
        supported_gap_found = true;
      }

      // An all-zero run embedded between Access-supported blocks is stronger
      // gap evidence than a low classifier score alone. Prefer that physical
      // boundary, while retaining the confidence-only fallback below for
      // nonzero gaps.
      for (uint64_t slot = 1;
           slot < blocks && !supported_gap_found; slot++) {
        const int64_t previous_apparent = trial_mapping[slot - 1];
        const int64_t first_apparent = trial_mapping[slot];

        if (previous_apparent < 0 || first_apparent < 0
            || first_apparent != previous_apparent + 1) {
          continue;
        }
        const int64_t first_actual = filemirror_actual_blocknumber(
            scalpel_state.filemirror, first_apparent);

        if (first_actual < 0
            || !filemirror_actual_block_is_zero(
                   scalpel_state.filemirror, first_actual)) {
          continue;
        }

        uint64_t end = slot;

        while (end < blocks) {
          const int64_t apparent = trial_mapping[end];
          const uint64_t relative = end - slot;

          if (relative > (uint64_t)(INT64_MAX - first_apparent)) {
            break;
          }
          const int64_t expected = first_apparent + (int64_t)relative;
          const int64_t actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, apparent);

          if (apparent < 0 || apparent != expected || actual < 0
              || !filemirror_actual_block_is_zero(
                     scalpel_state.filemirror, actual)) {
            break;
          }
          end++;
        }
        if (end == blocks && have_support_layout) {
          uint64_t endpoint_width = 0;
          const AccessRecoveryResult endpoint =
              access_reassembly_endpoint_boundary(
                  work, candidate, uuidp, uuidc, slot, blocks,
                  target_length, trial_data, trial_mapping, &support_layout,
                  &endpoint_width, &iterations, state);

          if (endpoint == ACCESS_RECOVERY_INTERRUPTED) {
            access_layout_clear(&support_layout);
            free(solution_mapping);
            free(partial_mapping);
            free(trial_mapping);
            free(trial_data);
            return;
          }
          if (endpoint == ACCESS_RECOVERY_MATCH) {
            supported_prefix_blocks = slot;
            supported_apparent = previous_apparent;
            supported_gap_width = endpoint_width;
            supported_gap_found = true;
          }
        }
        if (end < blocks && end > slot) {
          const int64_t following_apparent = trial_mapping[end];
          const int64_t following_actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, following_apparent);
          const BlockValidationDecision following_confidence =
              following_actual < 0 ? BLOCK_CONFIDENCE_INVALID
              : filemirror_get_blocktype(
                    scalpel_state.filemirror, following_actual,
                    (*candidate)->needleidx);
          const uint64_t following_relative = end - slot;

          if (following_relative
                  <= (uint64_t)(INT64_MAX - first_apparent)
              && following_apparent
                  == first_apparent + (int64_t)following_relative
              && following_confidence >= ACCESS_BLOCK_CONFIDENCE
              && have_support_layout
              && access_reassembly_span_contains_allocated_page(
                     slot, end - slot, &support_layout)) {
            supported_prefix_blocks = slot;
            supported_apparent = previous_apparent;
            supported_gap_width = end - slot;
            supported_gap_found = true;
          }
        }
      }

      // Relationship failures can precede a later physical hole by many
      // pages. Search the expected contiguous extent for an actual zero run
      // before relying on classifier confidence, materializing every
      // intervening block so reconstruction can begin at the true boundary.
      if (!supported_gap_found && supported_apparent >= 0
          && supported_apparent < INT64_MAX) {
        uint64_t scan_slot = supported_prefix_blocks;
        int64_t scan_apparent = supported_apparent + 1;
        const uint64_t apparent_blocks =
            filemirror_apparent_blocks(scalpel_state.filemirror);

        while (scan_slot + 1 < target_blocks && scan_apparent >= 0
               && (uint64_t)scan_apparent < apparent_blocks) {
          const int64_t scan_actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, scan_apparent);

          if (scan_actual < 0
              || filemirror_actual_block_covered(
                     scalpel_state.filemirror, scan_actual)
              || apparent_block_in_blockvector(
                     blockvector, scan_apparent)) {
            break;
          }
          if (!filemirror_actual_block_is_zero(
                  scalpel_state.filemirror, scan_actual)) {
            if (!access_reassembly_copy_run(
                    trial_data, target_length, scan_slot,
                    scan_apparent, 1)) {
              break;
            }
            // Repair an earlier invalid allocated page before searching for
            // a later zero-filled hole. A low raw score alone is insufficient:
            // valid encoded pages still pass the logical-page parser.
            if (have_support_layout
                && access_reassembly_span_contains_allocated_page(
                       scan_slot, 1, &support_layout)
                && filemirror_get_blocktype(
                       scalpel_state.filemirror, scan_actual,
                       (*candidate)->needleidx) < ACCESS_BLOCK_CONFIDENCE) {
              uint8_t page[ACCESS_JET4_PAGE_SIZE];

              if (!access_reassembly_pages_valid(
                      trial_data, target_length, &support_layout,
                      scan_slot * (uint64_t)scalpel_state.blocksize,
                      scalpel_state.blocksize, page, page, false)) {
                break;
              }
            }
            trial_mapping[scan_slot] = scan_apparent;
            scan_slot++;
            scan_apparent++;
          }
          else {
            const uint64_t zero_slot = scan_slot;
            const int64_t zero_apparent = scan_apparent;

            while (scan_slot < target_blocks && scan_apparent >= 0
                   && (uint64_t)scan_apparent < apparent_blocks) {
              const int64_t zero_actual = filemirror_actual_blocknumber(
                  scalpel_state.filemirror, scan_apparent);

              if (zero_actual < 0
                  || !filemirror_actual_block_is_zero(
                         scalpel_state.filemirror, zero_actual)) {
                break;
              }
              scan_slot++;
              scan_apparent++;
            }

            if (scan_slot == target_blocks && have_support_layout) {
              for (uint64_t offset = 0; offset < scan_slot - zero_slot; offset++) {
                trial_mapping[zero_slot + offset] = zero_apparent + (int64_t)offset;
              }
              const uint64_t terminal_boundary =
                  access_reassembly_terminal_boundary(
                      trial_data, target_length, trial_mapping, zero_slot);

              if (terminal_boundary != 0) {
                supported_prefix_blocks = terminal_boundary;
                supported_apparent = trial_mapping[terminal_boundary - 1];
                supported_gap_width = scan_slot - terminal_boundary;
                supported_gap_found = true;
              }
            }
            if (scan_slot < target_blocks && scan_apparent >= 0
                && (uint64_t)scan_apparent < apparent_blocks) {
              const int64_t following_actual =
                  filemirror_actual_blocknumber(
                      scalpel_state.filemirror, scan_apparent);

              if (following_actual >= 0
                  && !filemirror_actual_block_is_zero(
                         scalpel_state.filemirror, following_actual)
                  && have_support_layout
                  && access_reassembly_span_contains_allocated_page(
                         zero_slot, scan_slot - zero_slot,
                         &support_layout)) {
                supported_prefix_blocks = zero_slot;
                supported_apparent = zero_apparent - 1;
                supported_gap_width = scan_slot - zero_slot;
                supported_gap_found = supported_gap_width != 0;
              }
            }
            if (supported_gap_found) {
              break;
            }
            for (uint64_t offset = 0;
                 offset < scan_slot - zero_slot; offset++) {
              trial_mapping[zero_slot + offset] =
                  zero_apparent + (int64_t)offset;
            }
          }

          if (access_preparation_poll(
                  work, candidate, uuidp, uuidc, &iterations, state)) {
            access_layout_clear(&support_layout);
            free(solution_mapping);
            free(partial_mapping);
            free(trial_mapping);
            free(trial_data);
            return;
          }
        }
      }

      // First consider a low-confidence run already embedded in the retained
      // contiguous hypothesis. Repairing it replaces the old suffix, so those
      // suffix blocks remain available at their corrected logical positions.
      for (uint64_t slot = 1;
           slot + 1 < blocks && !supported_gap_found; slot++) {
        const int64_t previous_apparent = trial_mapping[slot - 1];
        const int64_t first_apparent = trial_mapping[slot];

        if (previous_apparent < 0 || first_apparent < 0
            || first_apparent != previous_apparent + 1) {
          continue;
        }
        const int64_t first_actual = filemirror_actual_blocknumber(
            scalpel_state.filemirror, first_apparent);
        const BlockValidationDecision first_confidence = first_actual < 0
            ? BLOCK_CONFIDENCE_INVALID
            : filemirror_get_blocktype(
                  scalpel_state.filemirror, first_actual,
                  (*candidate)->needleidx);

        if (first_confidence >= ACCESS_BLOCK_CONFIDENCE) {
          continue;
        }

        uint64_t end = slot;

        while (end < blocks) {
          const int64_t apparent = trial_mapping[end];
          const uint64_t relative = end - slot;

          if (relative > (uint64_t)(INT64_MAX - first_apparent)) {
            break;
          }
          const int64_t expected = first_apparent + (int64_t)relative;

          if (apparent < 0 || apparent != expected) {
            break;
          }
          const int64_t actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, apparent);
          const BlockValidationDecision confidence = actual < 0
              ? BLOCK_CONFIDENCE_INVALID
              : filemirror_get_blocktype(
                    scalpel_state.filemirror, actual,
                    (*candidate)->needleidx);

          if (confidence >= ACCESS_BLOCK_CONFIDENCE) {
            break;
          }
          end++;
        }
        if (end < blocks && end > slot) {
          const int64_t following_apparent = trial_mapping[end];
          const int64_t following_actual = filemirror_actual_blocknumber(
              scalpel_state.filemirror, following_apparent);
          const BlockValidationDecision following_confidence =
              following_actual < 0 ? BLOCK_CONFIDENCE_INVALID
              : filemirror_get_blocktype(
                    scalpel_state.filemirror, following_actual,
                    (*candidate)->needleidx);

          const uint64_t following_relative = end - slot;

          if (following_relative
                  <= (uint64_t)(INT64_MAX - first_apparent)
              && following_apparent
                  == first_apparent + (int64_t)following_relative
              && following_confidence >= ACCESS_BLOCK_CONFIDENCE
              && have_support_layout
              && access_reassembly_span_contains_allocated_page(
                     slot, end - slot, &support_layout)) {
            supported_prefix_blocks = slot;
            supported_apparent = previous_apparent;
            supported_gap_width = end - slot;
            supported_gap_found = true;
          }
        }
      }

      while (!supported_gap_found
             && supported_prefix_blocks < target_blocks
             && supported_apparent >= 0
             && supported_apparent < INT64_MAX) {
        const int64_t next_apparent = supported_apparent + 1;
        const int64_t next_actual = filemirror_actual_blocknumber(
            scalpel_state.filemirror, next_apparent);

        if (next_actual < 0
            || filemirror_actual_block_covered(
                   scalpel_state.filemirror, next_actual)
            || apparent_block_in_blockvector(
                   blockvector, next_apparent)) {
          break;
        }
        const BlockValidationDecision confidence =
            filemirror_get_blocktype(
                scalpel_state.filemirror, next_actual,
                (*candidate)->needleidx);

        if (confidence < ACCESS_BLOCK_CONFIDENCE) {
          int64_t gap_apparent = next_apparent;
          const uint64_t gap_slot = supported_prefix_blocks;
          const uint64_t apparent_blocks =
              filemirror_apparent_blocks(scalpel_state.filemirror);
          bool bounded_gap = false;

          while (gap_apparent >= 0
                 && (uint64_t)gap_apparent < apparent_blocks) {
            const int64_t gap_actual = filemirror_actual_blocknumber(
                scalpel_state.filemirror, gap_apparent);

            if (gap_actual < 0
                || filemirror_actual_block_covered(
                       scalpel_state.filemirror, gap_actual)
                || apparent_block_in_blockvector(
                       blockvector, gap_apparent)) {
              break;
            }
            const BlockValidationDecision gap_confidence =
                filemirror_get_blocktype(
                    scalpel_state.filemirror, gap_actual,
                    (*candidate)->needleidx);

            if (gap_confidence >= ACCESS_BLOCK_CONFIDENCE) {
              bounded_gap = supported_gap_width != 0;
              break;
            }
            supported_gap_width++;
            gap_apparent++;

            if (access_preparation_poll(
                    work, candidate, uuidp, uuidc, &iterations, state)) {
              access_layout_clear(&support_layout);
              free(solution_mapping);
              free(partial_mapping);
              free(trial_mapping);
              free(trial_data);
              return;
            }
          }
          if (bounded_gap
              && have_support_layout
              && access_reassembly_span_contains_allocated_page(
                     gap_slot, supported_gap_width, &support_layout)) {
            supported_gap_found = true;
            break;
          }
          if (!bounded_gap
              || !access_reassembly_copy_run(
                     trial_data, target_length, gap_slot,
                     next_apparent, supported_gap_width)) {
            break;
          }
          for (uint64_t offset = 0;
               offset < supported_gap_width; offset++) {
            trial_mapping[gap_slot + offset] =
                next_apparent + (int64_t)offset;
          }
          supported_prefix_blocks += supported_gap_width;
          supported_apparent += (int64_t)supported_gap_width;
          supported_gap_width = 0;
          continue;
        }
        if (!access_reassembly_copy_run(
                trial_data, target_length, supported_prefix_blocks,
                next_apparent, 1)) {
          break;
        }
        trial_mapping[supported_prefix_blocks] = next_apparent;
        supported_prefix_blocks++;
        supported_apparent = next_apparent;

        if (access_preparation_poll(
                work, candidate, uuidp, uuidc, &iterations, state)) {
          access_layout_clear(&support_layout);
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          return;
        }
      }

      access_layout_clear(&support_layout);
      AccessRecoveryResult recovery = ACCESS_RECOVERY_NO_MATCH;

      if (supported_gap_found) {
        if (scalpel_state.mode_verbose) {
          lock_fprintf(
              stdout,
              "Access supported gap boundary: logical block %" PRIu64
              ", apparent block %" PRId64 ", width %" PRIu64 ".\n",
              supported_prefix_blocks, supported_apparent + 1,
              supported_gap_width);
        }

        recovery = access_reassembly_try_gap(
            work, candidate, uuidp, uuidc, supported_prefix_blocks,
            target_blocks, target_length, current_progress,
            supported_gap_width, trial_data, trial_mapping,
            partial_mapping, solution_mapping,
            &partial_progress, &partial_repair_offset,
            &partial_mapping_blocks, &recovered_profile,
            &iterations, &hypotheses_written,
            &mapping_committed, state);
        if (recovery == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          return;
        }
        if (mapping_committed) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          continue;
        }

        uint64_t displaced_progress = current_progress;
        uint64_t displaced_repair_offset = current_repair_offset;
        uint64_t displaced_mapping_blocks = blocks;
        AccessProfile displaced_profile = current_profile;
        bool displaced_strong = false;
        bool displaced_has_file_local_support = false;
        bool displaced_committed = false;

        access_reassembly_fill_prefix_mapping(
            *candidate, trial_mapping, blocks);
        access_reassembly_fill_prefix_mapping(
            *candidate, solution_mapping, blocks);
        memcpy(trial_data, blockvector_get_data_pointer(blockvector),
               (size_t)committed_length);

        const AccessRecoveryResult displaced_recovery =
            access_reassembly_try_displaced_run(
                work, candidate, uuidp, uuidc, supported_prefix_blocks,
                target_blocks, target_length, supported_gap_width,
                trial_data, trial_mapping, solution_mapping,
                &displaced_progress, &displaced_repair_offset,
                &displaced_mapping_blocks, &displaced_profile,
                &iterations, &hypotheses_written, &displaced_strong,
                &displaced_has_file_local_support,
                &displaced_committed, state);

        if (displaced_recovery == ACCESS_RECOVERY_INTERRUPTED
            || !*candidate) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          return;
        }
        if (displaced_committed) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          continue;
        }
        if (displaced_strong) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          destroy_candidate(candidate);
          return;
        }
        if (displaced_mapping_blocks > blocks) {
          // A zero-filled physical hole can represent either a removed gap or
          // the original position of a displaced run. Prefer the displaced
          // repair only when its structurally screened mapping reaches more
          // supported logical blocks than the ordered alternative and repairs
          // a live page with file-local structure and isolated boundaries.
          // A weak repair beyond the live frontier must not suppress the
          // search at that frontier. Progress in its assumed contiguous
          // prefix does not establish that the later repair belongs here.
          const bool displaced_better = (partial_mapping_blocks <= blocks
                  && ((supported_prefix_blocks <= blocks
                          && displaced_progress > current_progress)
                      || displaced_has_file_local_support))
              || (displaced_has_file_local_support
                  && displaced_mapping_blocks > partial_mapping_blocks);

          if (scalpel_state.mode_verbose) {
            lock_fprintf(
                stdout,
                "Access physical reconstruction alternatives at logical "
                "block %" PRIu64 ": ordered blocks=%" PRIu64
                ", progress=%" PRIu64 ", repair=%" PRIu64
                "; displaced blocks=%" PRIu64 ", progress=%" PRIu64
                ", repair=%" PRIu64 "; selected=%s.\n",
                supported_prefix_blocks, partial_mapping_blocks,
                partial_progress, partial_repair_offset,
                displaced_mapping_blocks, displaced_progress,
                displaced_repair_offset,
                displaced_better ? "displaced" : "ordered");
          }
          if (displaced_better) {
            memcpy(partial_mapping, solution_mapping,
                   target_blocks * sizeof(*partial_mapping));
            partial_progress = displaced_progress;
            partial_repair_offset = displaced_repair_offset;
            partial_mapping_blocks = displaced_mapping_blocks;
            recovered_profile = displaced_profile;
            recovery = displaced_recovery;
          }
        }
      }

      if (!supported_gap_found || partial_mapping_blocks <= blocks) {
        access_reassembly_fill_prefix_mapping(
            *candidate, trial_mapping, blocks);
        memcpy(trial_data, blockvector_get_data_pointer(blockvector),
               (size_t)committed_length);
        recovery = access_reassembly_try_gap(
            work, candidate, uuidp, uuidc, blocks, target_blocks,
            target_length, current_progress, UINT64_MAX, trial_data,
            trial_mapping, partial_mapping, solution_mapping,
            &partial_progress, &partial_repair_offset,
            &partial_mapping_blocks, &recovered_profile,
            &iterations, &hypotheses_written, &mapping_committed, state);

        if (recovery == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          return;
        }
        if (mapping_committed) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          continue;
        }
      }

      if (partial_mapping_blocks <= blocks) {
        access_reassembly_fill_prefix_mapping(
            *candidate, trial_mapping, blocks);
        memcpy(trial_data, blockvector_get_data_pointer(blockvector),
               (size_t)committed_length);
        bool displaced_strong = false;
        bool displaced_has_file_local_support = false;
        bool displaced_committed = false;

        recovery = access_reassembly_try_displaced_run(
            work, candidate, uuidp, uuidc, blocks, target_blocks,
            target_length, UINT64_MAX, trial_data, trial_mapping,
            partial_mapping, &partial_progress, &partial_repair_offset,
            &partial_mapping_blocks, &recovered_profile,
            &iterations, &hypotheses_written,
            &displaced_strong, &displaced_has_file_local_support,
            &displaced_committed, state);
        strong_hypothesis = displaced_strong;
        if (recovery == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          return;
        }
        if (displaced_committed) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          continue;
        }
        if (strong_hypothesis) {
          free(solution_mapping);
          free(partial_mapping);
          free(trial_mapping);
          free(trial_data);
          destroy_candidate(candidate);
          return;
        }
      }

      uint64_t partial_change_start = blocks;
      bool jet3_selected = false;
      bool paired_selected = false;

      for (uint64_t slot = 0;
           slot < blocks && slot < target_blocks; slot++) {
        if (partial_mapping[slot]
            != blockvector_get_apparent_blocknumber(blockvector, slot)) {
          partial_change_start = slot;
          break;
        }
      }

      bool has_physical_gap = false;

      if (partial_mapping_blocks > blocks) {
        for (uint64_t slot = 1;
             slot < partial_mapping_blocks; slot++) {
          const int64_t previous = partial_mapping[slot - 1];
          const int64_t apparent = partial_mapping[slot];

          if (previous >= 0 && apparent >= 0
              && (previous == INT64_MAX || apparent != previous + 1)) {
            has_physical_gap = true;
            break;
          }
        }
      }

      if (has_physical_gap) {
        trusted_partial_blocks = partial_mapping_blocks;
      }

      // Complete cross-key support may outrank a structural-only partial.
      // Keep the old choice whenever the optional search has no single match.
      if (recovery != ACCESS_RECOVERY_INTERRUPTED && *candidate
          && !strong_hypothesis && !mapping_committed
          && hypotheses_written == 0) {
        uint64_t source = 0;
        uint64_t run = 0;
        recovery = access_pending_search(work, candidate, uuidp, uuidc, state,
            trial_data, blocks, target_blocks, target_length, &iterations,
            &source, &run);
        AccessLookaheadChoice choice = {source, run, 0, run};
        // Modern evidence gets the same live prefix before a structural partial
        // advances it. A failed optional search leaves that old proposal intact.
        if (recovery == ACCESS_RECOVERY_NO_MATCH && *candidate) {
          uint64_t directed_iterations = 0;
          recovery = access_optional_modern_search(
              work, candidate, uuidp, uuidc, state, blocks, target_blocks,
              target_length, &directed_iterations, &choice);
          run = choice.run;
          paired_selected = recovery == ACCESS_RECOVERY_MATCH
              && access_jet3_paired_candidate(*candidate);
          jet3_selected = scalpel_state.blocksize == ACCESS_JET3_PAGE_SIZE
              && recovery == ACCESS_RECOVERY_MATCH;
          if (recovery == ACCESS_RECOVERY_MATCH
              && (!*candidate || target_blocks <= blocks || run == 0
                  || run > target_blocks - blocks
                  || !access_modern_choice_available(*candidate, &choice))) {
            recovery = ACCESS_RECOVERY_NO_MATCH;
            jet3_selected = false;
            paired_selected = false;
          }
        }
        if (paired_selected) {
          (void)access_jet3_paired_publish_prefix(*candidate, state, &choice);
          (void)access_jet3_paired_write_adjacent_tail(*candidate, state, &choice);
          recovery = ACCESS_RECOVERY_NO_MATCH;
          paired_selected = false;
        }
        if (jet3_selected) {
          // Preserve this proof separately; it must not replace the old
          // ordinary partial or stop that partial's continuation.
          (void)access_jet3_publish_prefix(*candidate, state, &choice);
          (void)access_jet3_write_adjacent_tail(*candidate, state, &choice);
          recovery = ACCESS_RECOVERY_NO_MATCH;
          jet3_selected = false;
        }
        if (recovery == ACCESS_RECOVERY_MATCH) {
          (void)access_reverse_write_adjacent_tail(*candidate, state, &choice);
          access_reassembly_fill_prefix_mapping(*candidate, partial_mapping, blocks);
          for (uint64_t offset = 0; offset < run; offset++) {
            partial_mapping[blocks + offset] = (int64_t)access_lookahead_slot(&choice, offset);
          }
          partial_change_start = blocks;
          partial_mapping_blocks = blocks + run;
          trusted_partial_blocks = partial_mapping_blocks;
        }
      }

      // Preserve supported complete modern alternatives independently of the
      // ordinary proposal before that proposal can advance the current prefix.
      if (recovery != ACCESS_RECOVERY_INTERRUPTED && *candidate
          && !strong_hypothesis && !mapping_committed) {
        uint64_t modern_iterations = 0;
        const AccessRecoveryResult modern = access_modern_native_search(work,
            candidate, uuidp, uuidc, state, blocks, target_blocks, target_length,
            &modern_iterations);
        if (modern == ACCESS_RECOVERY_INTERRUPTED) {
          recovery = modern;
        }
      }

      // Search while the supported prefix is still available; do not replace
      // an existing ordinary proposal or spend its remaining search allowance.
      if (recovery == ACCESS_RECOVERY_NO_MATCH && *candidate
          && !strong_hypothesis && !mapping_committed
          && access_jet3_paired_candidate(*candidate)) {
        uint64_t split_iterations = 0;
        AccessLookaheadChoice split_choice = {0};
        const AccessRecoveryResult split = access_jet3_split_finish(work,
            candidate, uuidp, uuidc, state, blocks, target_blocks, target_length,
            &split_iterations, ACCESS_RECOVERY_NO_MATCH, &split_choice);
        if (split == ACCESS_RECOVERY_INTERRUPTED) {
          recovery = split;
        }
      }

      if (recovery != ACCESS_RECOVERY_INTERRUPTED && *candidate
          && !strong_hypothesis && !mapping_committed) {
        uint64_t catalog_iterations = 0;
        if (access_catalog_native_search(work, candidate, uuidp, uuidc, state,
              blocks, target_blocks, target_length, &catalog_iterations)
            == ACCESS_RECOVERY_INTERRUPTED) {
          recovery = ACCESS_RECOVERY_INTERRUPTED;
        }
      }

      if (recovery == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
        free(solution_mapping);
        free(partial_mapping);
        free(trial_mapping);
        free(trial_data);
        return;
      }

      bool partial_conflicting = false;
      // Entering the saved single-block fallback already rejected this scope's
      // partial proposal. Do not replay or charge that decision after restore.
      if (hypotheses_written != 0 && saved->fallback_started) {
        trusted_partial_blocks = blocks;
      }
      // A complete alternative must not be followed by a contradictory partial.
      // Preserve legacy fallback policy when this scope has no complete result.
      if (!strong_hypothesis && hypotheses_written != 0
          && trusted_partial_blocks > blocks
          && !access_modern_partial_allowed(*candidate, state, trial_data,
              partial_mapping, trusted_partial_blocks, target_blocks, target_length,
              &partial_conflicting)) {
        trusted_partial_blocks = blocks;
      }

      // Retain the Access-supported mapping through the next physical
      // discontinuity so later damage can be repaired in a subsequent pass.
      if (!strong_hypothesis && trusted_partial_blocks > blocks
          && *candidate) {
        resize_blockvector(blockvector, trusted_partial_blocks);
        for (uint64_t slot = partial_change_start;
             slot < trusted_partial_blocks; slot++) {
          blockvector_set_apparent_blocknumber(
              blockvector, slot, partial_mapping[slot]);
        }
        blockvector_set_data_length(
            blockvector,
            trusted_partial_blocks * (uint64_t)scalpel_state.blocksize);
        normalize_blockvector(blockvector);
        inflate_blockvector(blockvector);
        saved->retained_blocks = trusted_partial_blocks;
        (*candidate)->best_validates_to =
            trusted_partial_blocks * (uint64_t)scalpel_state.blocksize - 1;

        free(solution_mapping);
        free(partial_mapping);
        free(trial_mapping);
        free(trial_data);
        if (state->reverse.flags == (ACCESS_REVERSE_STARTED
                | ACCESS_REVERSE_FINISHED | ACCESS_REVERSE_BEST)
            || jet3_selected) {
          break;
        }
        continue;
      }
      if (strong_hypothesis) {
        free(solution_mapping);
        free(partial_mapping);
        free(trial_mapping);
        free(trial_data);
        destroy_candidate(candidate);
        return;
      }

      free(solution_mapping);
      free(partial_mapping);
      free(trial_mapping);
      free(trial_data);
      // Complete alternatives are already preserved. A conflicting partial
      // must not start a weaker fallback that repeatedly republishes them.
      if (partial_conflicting && hypotheses_written != 0) {
        break;
      }
    }

    const uint64_t trial_slot = blocks;
    const int64_t previous_apparent =
        blockvector_get_apparent_blocknumber(blockvector, trial_slot - 1);
    const int64_t image_blocks = filemirror_apparent_blocks(
        scalpel_state.filemirror);
    if (!saved->fallback_started) {
      saved->fallback_started = true;
      saved->next_apparent = 0;
      saved->best_apparent = -1;
      saved->best_progress = current_progress;
      saved->best_confidence = BLOCK_CONFIDENCE_INVALID;
      saved->best_distance = INT64_MAX;
      saved->best_reserved = INT64_MAX;
      saved->best_valid = false;
    }
    uint64_t examined = 0;

    resize_blockvector(blockvector, trial_slot + 1);
    blockvector_set_apparent_blocknumber(blockvector, trial_slot, -1);

    for (int64_t apparent = (int64_t)saved->next_apparent; apparent < image_blocks; apparent++) {
      if (++examined % UINT64_C(256) == 0) {
        resize_blockvector(blockvector, trial_slot);
        blockvector_set_data_length(blockvector, committed_length);
        if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
          return;
        }
        if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
          saved->next_apparent = (uint64_t)apparent;
          access_search_save(*candidate, state);
          if (reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
            return;
          }
        }
        resize_blockvector(blockvector, trial_slot + 1);
        blockvector_set_apparent_blocknumber(blockvector, trial_slot, -1);
      }
      const int64_t actual = filemirror_actual_blocknumber(
          scalpel_state.filemirror, apparent);

      if (actual < 0
          || filemirror_actual_block_covered(scalpel_state.filemirror,
                                             actual)
          || apparent_block_in_blockvector(blockvector, apparent)) {
        continue;
      }

      const BlockValidationDecision confidence = filemirror_get_blocktype(
          scalpel_state.filemirror, actual, (*candidate)->needleidx);

      if (confidence == BLOCK_CONFIDENCE_INVALID) {
        continue;
      }

      blockvector_set_apparent_blocknumber(blockvector, trial_slot, apparent);
      const uint64_t old_length = inflate_blockvector_single_block(
          blockvector, trial_slot);
      AccessLayout trial_layout;
      const bool trial_valid = access_parse(
          (const uint8_t *)blockvector_get_data_pointer(blockvector),
          blockvector_get_data_length(blockvector), &trial_layout);
      const uint64_t trial_progress = trial_valid
          ? trial_layout.inferred_size : trial_layout.failure_offset;

      access_layout_clear(&trial_layout);
      deflate_blockvector_single_block(blockvector, trial_slot, old_length);

      const int64_t distance = apparent >= previous_apparent
          ? apparent - previous_apparent : INT64_MAX;
      const int64_t reserved = scalpel_state.reservations
          ? filemirror_actual_block_reserved(scalpel_state.filemirror,
                                             actual) : 0;

      const bool advances = trial_valid || trial_progress > current_progress;

      if (advances
          && ((trial_valid && !saved->best_valid)
              || (trial_valid == saved->best_valid
                  && (distance < saved->best_distance
                      || (distance == saved->best_distance
                          && confidence > saved->best_confidence)
                      || (distance == saved->best_distance
                          && confidence == saved->best_confidence
                          && reserved < saved->best_reserved)
                      || (distance == saved->best_distance
                          && confidence == saved->best_confidence
                          && reserved == saved->best_reserved
                          && trial_progress > saved->best_progress))))) {
        saved->best_apparent = apparent;
        saved->best_progress = trial_progress;
        saved->best_confidence = confidence;
        saved->best_distance = distance;
        saved->best_reserved = reserved;
        saved->best_valid = trial_valid;
      }

      if (advances && distance == 1) {
        break;
      }

      saved->next_apparent = (uint64_t)apparent + 1;
    }

    if (saved->best_apparent < 0
        || (!saved->best_valid && saved->best_progress <= current_progress)) {
      resize_blockvector(blockvector, trial_slot);
      blockvector_set_data_length(blockvector, committed_length);
      // Do not replace a useful ordinary fallback. Only an exhausted prefix
      // reaches the optional modern index-directed search.
      saved->next_apparent = (uint64_t)image_blocks;
      uint64_t directed_iterations = 0;
      AccessLookaheadChoice choice = {0};
      const AccessRecoveryResult directed = access_optional_modern_search(
          work, candidate, uuidp, uuidc, state, blocks, target_blocks,
          target_length, &directed_iterations, &choice);
      const uint64_t run = choice.run;
      if (directed == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
        return;
      }
      const AccessRecoveryResult modern = access_modern_native_search(work,
          candidate, uuidp, uuidc, state, blocks, target_blocks, target_length,
          &directed_iterations);
      if (modern == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
        return;
      }
      if (access_jet3_paired_candidate(*candidate)) {
        const AccessRecoveryResult split = access_jet3_split_finish(work,
            candidate, uuidp, uuidc, state, blocks, target_blocks,
            target_length, &directed_iterations, directed, &choice);
        if (split == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
          return;
        }
        const AccessRecoveryResult catalog = access_catalog_native_search(work,
            candidate, uuidp, uuidc, state, blocks, target_blocks, target_length,
            &directed_iterations);
        if (catalog == ACCESS_RECOVERY_INTERRUPTED || !*candidate) {
          return;
        }
        break;
      }
      if (directed == ACCESS_RECOVERY_MATCH
          && target_blocks > blocks && run > 0 && run <= target_blocks - blocks
          && access_modern_choice_available(*candidate, &choice)) {
        if (scalpel_state.blocksize == ACCESS_JET3_PAGE_SIZE) {
          // Ordinary fallback is exhausted. Preserve the independent
          // proof, then finalize the unchanged original candidate.
          (void)access_jet3_publish_prefix(*candidate, state, &choice);
          (void)access_jet3_write_adjacent_tail(*candidate, state, &choice);
          break;
        }
        (void)access_reverse_write_adjacent_tail(*candidate, state, &choice);
        resize_blockvector(blockvector, blocks + run);
        for (uint64_t offset = 0; offset < run; offset++) {
          blockvector_set_apparent_blocknumber(
              blockvector, blocks + offset, (int64_t)access_lookahead_slot(&choice, offset));
        }
        blockvector_set_data_length(blockvector,
            (blocks + run) * (uint64_t)scalpel_state.blocksize);
        normalize_blockvector(blockvector);
        inflate_blockvector(blockvector);
        saved->retained_blocks = blocks + run;
        (*candidate)->best_validates_to =
            (blocks + run) * (uint64_t)scalpel_state.blocksize - 1;
        if (state->reverse.flags == (ACCESS_REVERSE_STARTED
                | ACCESS_REVERSE_FINISHED | ACCESS_REVERSE_BEST)
            || scalpel_state.blocksize == ACCESS_JET3_PAGE_SIZE) {
          break;
        }
        continue;
      }
      break;
    }

    blockvector_set_apparent_blocknumber(blockvector, trial_slot,
                                         saved->best_apparent);
    inflate_blockvector_single_block(blockvector, trial_slot);
    blockvector_set_data_length(
        blockvector, (trial_slot + 1)
                         * (uint64_t)scalpel_state.blocksize);
    saved->retained_blocks = trial_slot + 1;
    if (saved->best_progress != 0) {
      (*candidate)->best_validates_to = saved->best_progress - 1;
    }
  }

  if (*candidate) {
    if (scalpel_state.write_promising) {
      (*candidate)->flavor = PROMISING;
      write_candidate(candidate, false);
    }
    else {
      destroy_candidate(candidate);
    }
  }
}



// Reset speculative search state, retaining established extent and review history.
static inline void access_search_reset(AccessCarveState *state) {
  access_pending_reset(&state->pending);
  access_directed_reset(&state->directed);
  access_lookahead_reset(&state->lookahead);
  access_reverse_reset(&state->reverse);
  access_jet3_reset(&state->jet3);
  access_jet3_paired_reset(&state->jet3_paired);
  access_jet3_paired_reset(&state->jet3_split);
  access_modern_reset(&state->modern);
  access_catalog_reset(&state->catalog);
  for (size_t i = 0; i < 4; i++) {
    AccessSolverState *record = state->solvers[i];
    if (record) {
      access_layout_clear(&record->layout);
      free(record->partial_mapping);
      free(record->solution_mapping);
      free(record);
      state->solvers[i] = NULL;
    }
  }
  state->progress.iteration_active = false;
  state->progress.preparation_cursor = 0;
  state->progress.fallback_started = false;
  state->progress.tail_started = false;
}

static inline XXH128_hash_t access_prefix_view(CarveInfo *candidate) {
  XXH3_state_t hash;
  XXH3_128bits_reset(&hash);
  const uint64_t geometry[] = {
    blockvector_get_num_blocks(candidate->b), blockvector_get_data_length(candidate->b),
    scalpel_state.blocksize, candidate->needleidx
  };
  XXH3_128bits_update(&hash, geometry, sizeof(geometry));
  for (uint64_t i = 0; i < geometry[0]; i++) {
    const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, i);
    XXH3_128bits_update(&hash, &actual, sizeof(actual));
  }
  XXH3_128bits_update(&hash, blockvector_get_data_pointer(candidate->b), (size_t)geometry[1]);
  return XXH3_128bits_digest(&hash);
}

static inline void access_search_scope(CarveInfo *candidate, AccessCarveState *state) {
  const XXH128_hash_t prefix = access_prefix_view(candidate);
  if (!XXH128_isEqual(prefix, state->progress.prefix_view)) {
    access_search_reset(state);
    state->progress.prefix_view = prefix;
  }
}

static inline void access_search_save(CarveInfo *candidate, AccessCarveState *state) {
  state->progress.prefix_view = access_prefix_view(candidate);
  const XXH128_hash_t view = validator_search_view(candidate);
  if ((state->pending.flags & ACCESS_PENDING_STARTED)
      && !XXH128_isEqual(state->progress.view, view)) {
    access_pending_reset(&state->pending);
  }
  if ((state->directed.flags & ACCESS_DIRECTED_STARTED)
      && !XXH128_isEqual(state->directed.view, view)) {
    access_directed_reset(&state->directed);
    access_lookahead_reset(&state->lookahead);
    access_reverse_reset(&state->reverse);
  }
  if ((state->jet3.flags & ACCESS_JET3_STARTED)
      && (!XXH128_isEqual(state->jet3.view, view)
          || !XXH128_isEqual(state->jet3.prefix_view, state->progress.prefix_view))) {
    access_jet3_reset(&state->jet3);
  }
  if ((state->jet3_paired.flags & ACCESS_JET3_PAIRED_STARTED)
      && (!XXH128_isEqual(state->jet3_paired.view, view)
          || !XXH128_isEqual(state->jet3_paired.prefix_view, state->progress.prefix_view))) {
    access_jet3_paired_reset(&state->jet3_paired);
  }
  if ((state->jet3_split.flags & ACCESS_JET3_PAIRED_STARTED)
      && (!XXH128_isEqual(state->jet3_split.view, view)
          || !XXH128_isEqual(state->jet3_split.prefix_view, state->progress.prefix_view))) {
    access_jet3_paired_reset(&state->jet3_split);
  }
  if ((state->modern.flags & ACCESS_MODERN_STARTED)
      && (!XXH128_isEqual(state->modern.view, view)
          || !XXH128_isEqual(state->modern.prefix_view, state->progress.prefix_view))) {
    access_modern_reset(&state->modern);
  }
  if ((state->catalog.flags & ACCESS_CATALOG_STARTED)
      && (!XXH128_isEqual(state->catalog.view, view)
          || !XXH128_isEqual(state->catalog.prefix_view, state->progress.prefix_view))) {
    access_catalog_reset(&state->catalog);
  }
  state->progress.view = view;
  carve_put_state(candidate->carvehashkey, state);
}

// Preparatory scans reconstruct inexpensive scratch data on entry. Do not
// checkpoint again at an already completed preparation step; expensive solver
// trials resume directly from their separately retained cursors and rankings.
static inline bool access_preparation_poll(ThreadWork *work, CarveInfo **candidate,
    uuid_string_t uuidp, uuid_string_t uuidc, uint64_t *iterations, AccessCarveState *state) {
  if (*iterations < state->progress.preparation_cursor) {
    (*iterations)++;
    return *iterations % ACCESS_REASSEMBLY_POLL_INTERVAL == 0
        && reassembly_check_kill_queue(work, candidate, uuidp, uuidc);
  }
  state->progress.preparation_cursor = *iterations + 1;
  return access_reassembly_poll(work, candidate, uuidp, uuidc, iterations, state);
}

// A record owns its best mappings. Temporary trial bytes are reconstructed from
// the unchanged image; no pointers into the file mirror are checkpointed.
static inline AccessSolverState *access_solver_state(
    AccessCarveState *state, unsigned index, CarveInfo *candidate,
    uint64_t prefix_blocks, uint64_t total_blocks, uint64_t target_length,
    uint64_t preferred, uint64_t partial_progress, uint64_t partial_repair_offset,
    uint64_t partial_mapping_blocks, AccessProfile profile, uint32_t hypotheses_written,
    const int64_t *partial_mapping) {
  AccessSolverState *record = state->solvers[index];
  if (record && (record->progress.prefix_blocks != prefix_blocks
      || record->progress.total_blocks != total_blocks
      || record->progress.target_length != target_length
      || record->progress.preferred != preferred)) {
    access_layout_clear(&record->layout);
    free(record->partial_mapping);
    free(record->solution_mapping);
    free(record);
    state->solvers[index] = NULL;
    record = NULL;
  }
  if (!record) {
    record = calloc(1, sizeof(*record));
    check_memory_allocation(record, __LINE__, __FILE__, "Access solver progress");
    state->solvers[index] = record;
    AccessSolverProgress *p = &record->progress;
    p->prefix_blocks = prefix_blocks;
    p->total_blocks = total_blocks;
    p->target_length = target_length;
    p->preferred = preferred;
    p->partial_progress = partial_progress;
    p->partial_repair_offset = partial_repair_offset;
    p->partial_mapping_blocks = partial_mapping_blocks;
    p->profile = profile;
    p->hypotheses_written = hypotheses_written;
    p->gap.partial_skip = UINT64_MAX;
    p->gap.complete_skip = UINT64_MAX;
    p->displaced.best_reservations = INT64_MAX;
    p->displaced.best_run_length = UINT64_MAX;
    p->displaced.best_partial_run_length = UINT64_MAX;
    p->displaced.best_partial_source = UINT64_MAX;
    p->displaced.best_partial_rank.reservations = INT64_MAX;
    for (size_t i = 0; i < ACCESS_REASSEMBLY_STRUCTURE_LEVELS; i++) {
      p->displaced.hypothesis_reservations[i] = INT64_MAX;
      p->displaced.hypothesis_run_length[i] = UINT64_MAX;
    }
    record->partial_mapping = malloc(total_blocks * sizeof(*record->partial_mapping));
    record->solution_mapping = malloc(total_blocks * sizeof(*record->solution_mapping));
    check_memory_allocation(record->partial_mapping, __LINE__, __FILE__, "Access retained partial");
    check_memory_allocation(record->solution_mapping, __LINE__, __FILE__, "Access retained solution");
    for (uint64_t i = 0; i < total_blocks; i++) {
      record->partial_mapping[i] = i < partial_mapping_blocks ? partial_mapping[i] : -1;
      record->solution_mapping[i] = i < blockvector_get_num_blocks(candidate->b)
          ? blockvector_get_apparent_blocknumber(candidate->b, i) : -1;
    }
  }
  return record;
}

static inline void access_free_carve_state(void **state) {
  if (state && *state) {
    access_search_reset(*state);
    free(*state);
    *state = NULL;
  }
}

static inline void *access_clone_carve_state(const void *state) {
  if (!state) {
    return NULL;
  }
  const AccessCarveState *saved = state;
  AccessCarveState *copy = calloc(1, sizeof(*copy));
  check_memory_allocation(copy, __LINE__, __FILE__, "Access state clone");
  copy->progress = saved->progress;
  copy->pending = saved->pending;
  copy->directed = saved->directed;
  copy->lookahead = saved->lookahead;
  copy->reverse = saved->reverse;
  copy->jet3 = saved->jet3;
  copy->jet3_paired = saved->jet3_paired;
  copy->jet3_split = saved->jet3_split;
  copy->split_budget = saved->split_budget;
  copy->modern_budget = saved->modern_budget;
  copy->modern = saved->modern;
  copy->catalog_budget = saved->catalog_budget;
  copy->catalog = saved->catalog;
  for (size_t i = 0; i < 4; i++) {
    const AccessSolverState *source = saved->solvers[i];
    if (!source) {
      continue;
    }
    AccessSolverState *record = malloc(sizeof(*record));
    check_memory_allocation(record, __LINE__, __FILE__, "Access solver clone");
    *record = *source;
    copy->solvers[i] = record;
    const size_t bytes = source->progress.total_blocks * sizeof(int64_t);
    record->partial_mapping = malloc(bytes);
    record->solution_mapping = malloc(bytes);
    check_memory_allocation(record->partial_mapping, __LINE__, __FILE__, "Access partial clone");
    check_memory_allocation(record->solution_mapping, __LINE__, __FILE__, "Access solution clone");
    memcpy(record->partial_mapping, source->partial_mapping, bytes);
    memcpy(record->solution_mapping, source->solution_mapping, bytes);
    if (source->layout.used_pages) {
      record->layout.used_pages = malloc(source->layout.available_pages);
      check_memory_allocation(record->layout.used_pages, __LINE__, __FILE__, "Access usage clone");
      memcpy(record->layout.used_pages, source->layout.used_pages, source->layout.available_pages);
    }
  }
  return copy;
}

static inline size_t access_sizeof_carve_state(const void *state) {
  const AccessCarveState *saved = state;
  size_t size = saved ? sizeof(*saved) : 0;
  for (size_t i = 0; saved && i < 4; i++) {
    const AccessSolverState *record = saved->solvers[i];
    if (record) {
      size += sizeof(*record) + 2 * record->progress.total_blocks * sizeof(int64_t);
      if (record->layout.used_pages) {
        size += record->layout.available_pages;
      }
    }
  }
  return size;
}

static inline void access_print_carve_state(const void *state) {
  const AccessCarveState *saved = state;
  if (saved) {
    printf("Access search: retained=%" PRIu64 " target=%" PRIu64 " next=%" PRIu64 "\n",
           saved->progress.retained_blocks, saved->progress.retained_target_length,
           saved->progress.next_apparent);
    for (size_t i = 0; i < 4; i++) {
      const AccessSolverState *record = saved->solvers[i];
      if (record) {
        printf("  solver=%zu done=%u gap=%" PRIu64 " run=%" PRIu64 " source=%" PRIu64 "\n",
               i, (unsigned)record->progress.finished, record->progress.gap.next_skip,
               record->progress.displaced.next_run, record->progress.displaced.next_source);
      }
    }
  }
}

static inline bool access_serialize_carve_state(void **state, FILE *fp, StateSerialization mode) {
  if (!state || !fp || (mode != SERIALIZE && mode != DESERIALIZE)
      || (mode == SERIALIZE && !*state)) {
    return false;
  }
  AccessCarveState *saved = mode == SERIALIZE ? *state : calloc(1, sizeof(*saved));
  check_memory_allocation(saved, __LINE__, __FILE__, "Access checkpoint state");
  bool have_pending = mode == SERIALIZE;
  bool have_directed = mode == SERIALIZE;
  bool have_lookahead = mode == SERIALIZE;
  bool have_reverse = mode == SERIALIZE;
  bool have_jet3 = mode == SERIALIZE;
  bool have_jet3_tail = mode == SERIALIZE;
  bool have_catalog = mode == SERIALIZE
      && (!access_catalog_cold(&saved->catalog)
          || !access_jet3_split_budget_cold(&saved->catalog_budget));
  bool have_modern = mode == SERIALIZE
      && (have_catalog || !access_modern_cold(&saved->modern)
          || !access_jet3_split_budget_cold(&saved->modern_budget));
  bool have_jet3_split = mode == SERIALIZE
      && (have_modern || !access_jet3_paired_cold(&saved->jet3_split)
          || !access_jet3_split_budget_cold(&saved->split_budget));
  bool have_jet3_paired = mode == SERIALIZE
      && (have_jet3_split || !access_jet3_paired_cold(&saved->jet3_paired));
  if (mode == SERIALIZE) {
    if (!access_reverse_state_valid(&saved->reverse, &saved->directed,
          &saved->lookahead, &saved->pending, scalpel_state.blocksize)
        || !access_jet3_tail_state_valid(&saved->jet3, &saved->pending, scalpel_state.blocksize)
        || !access_jet3_split_state_valid(&saved->jet3_split, &saved->jet3_paired,
             &saved->pending, &saved->split_budget, scalpel_state.blocksize)
        || !access_modern_state_valid(&saved->modern, &saved->modern_budget,
             scalpel_state.blocksize)
        || !access_catalog_state_valid(&saved->catalog, &saved->catalog_budget,
             scalpel_state.blocksize)) {
      return false;
    }
    AccessSearchProgress wire = saved->progress;
    wire.magic = have_catalog ? ACCESS_CATALOG_MAGIC : have_modern ? ACCESS_MODERN_MAGIC
        : (have_jet3_split ? ACCESS_JET3_SPLIT_MAGIC
           : (have_jet3_paired ? ACCESS_JET3_PAIRED_MAGIC : ACCESS_JET3_TAIL_MAGIC));
    if (fwrite(&wire, sizeof(wire), 1, fp) != 1) {
      return false;
    }
  }
  else if (fread(&saved->progress, sizeof(saved->progress), 1, fp) != 1
      || (saved->progress.magic != ACCESS_SEARCH_MAGIC
          && saved->progress.magic != ACCESS_PENDING_MAGIC
          && saved->progress.magic != ACCESS_DIRECTED_MAGIC
          && saved->progress.magic != ACCESS_LOOKAHEAD_MAGIC
          && saved->progress.magic != ACCESS_REVERSE_MAGIC
          && saved->progress.magic != ACCESS_JET3_MAGIC
          && saved->progress.magic != ACCESS_JET3_TAIL_MAGIC
          && saved->progress.magic != ACCESS_JET3_PAIRED_MAGIC
          && saved->progress.magic != ACCESS_JET3_SPLIT_MAGIC
          && saved->progress.magic != ACCESS_MODERN_MAGIC
          && saved->progress.magic != ACCESS_CATALOG_MAGIC)
      || saved->progress.retained_target_length > ACCESS_MAXIMUM_DATABASE_SIZE
      || saved->progress.next_apparent > INT64_MAX) {
    access_free_carve_state((void **)&saved);
    return false;
  }
  if (mode == DESERIALIZE) {
    have_catalog = saved->progress.magic == ACCESS_CATALOG_MAGIC;
    have_modern = have_catalog || saved->progress.magic == ACCESS_MODERN_MAGIC;
    have_jet3_split = have_modern || saved->progress.magic == ACCESS_JET3_SPLIT_MAGIC;
    have_jet3_paired = have_jet3_split || saved->progress.magic == ACCESS_JET3_PAIRED_MAGIC;
    have_jet3_tail = have_jet3_paired || saved->progress.magic == ACCESS_JET3_TAIL_MAGIC;
    have_jet3 = have_jet3_tail || saved->progress.magic == ACCESS_JET3_MAGIC;
    have_reverse = have_jet3 || saved->progress.magic == ACCESS_REVERSE_MAGIC;
    have_lookahead = have_reverse || saved->progress.magic == ACCESS_LOOKAHEAD_MAGIC;
    have_directed = have_lookahead || saved->progress.magic == ACCESS_DIRECTED_MAGIC;
    have_pending = have_directed || saved->progress.magic == ACCESS_PENDING_MAGIC;
    saved->progress.magic = ACCESS_SEARCH_MAGIC;
  }
  for (size_t i = 0; i < 4; i++) {
    uint8_t present = saved->solvers[i] != NULL;
    if (mode == SERIALIZE) {
      if (fwrite(&present, sizeof(present), 1, fp) != 1) {
        return false;
      }
    }
    else if (fread(&present, sizeof(present), 1, fp) != 1 || present > 1) {
      goto invalid;
    }
    if (!present) {
      continue;
    }
    if (mode == DESERIALIZE) {
      saved->solvers[i] = calloc(1, sizeof(*saved->solvers[i]));
      check_memory_allocation(saved->solvers[i], __LINE__, __FILE__, "Access restored solver");
    }
    AccessSolverState *record = saved->solvers[i];
    AccessSolverProgress *p = &record->progress;
    uint8_t have_usage = record->layout.used_pages != NULL;
    if (mode == SERIALIZE) {
      if (fwrite(p, sizeof(*p), 1, fp) != 1
          || fwrite(&record->layout, offsetof(AccessLayout, used_pages), 1, fp) != 1
          || fwrite(&have_usage, sizeof(have_usage), 1, fp) != 1) {
        return false;
      }
    }
    else {
      if (fread(p, sizeof(*p), 1, fp) != 1
          || p->target_length == 0 || p->target_length > ACCESS_MAXIMUM_DATABASE_SIZE
          || p->total_blocks == 0 || p->total_blocks > p->target_length
          || p->total_blocks > SIZE_MAX / sizeof(int64_t)
          || p->prefix_blocks == 0 || p->prefix_blocks >= p->total_blocks
          || p->partial_mapping_blocks > p->total_blocks
          || p->displaced.next_run > p->total_blocks
          || p->displaced.next_source > INT64_MAX || p->gap.next_skip > INT64_MAX
          || p->displaced.best_source_count > ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT
          || p->displaced.best_partial_blocks > p->total_blocks
          || (p->displaced.have_best
              && (p->displaced.best_run_length == 0
                  || p->displaced.best_run_length > p->total_blocks - p->prefix_blocks))
          || (p->displaced.have_partial
              && (p->displaced.best_partial_run_length == 0
                  || p->displaced.best_partial_run_length > p->total_blocks - p->prefix_blocks))
          || (unsigned)p->profile > ACCESS_PROFILE_MPD
          || (unsigned)p->result > ACCESS_RECOVERY_INTERRUPTED
          || fread(&record->layout, offsetof(AccessLayout, used_pages), 1, fp) != 1
          || record->layout.available_pages > ACCESS_MAXIMUM_DATABASE_SIZE / ACCESS_JET3_PAGE_SIZE
          || fread(&have_usage, sizeof(have_usage), 1, fp) != 1 || have_usage > 1) {
        goto invalid;
      }
      for (size_t level = 0; level < ACCESS_REASSEMBLY_STRUCTURE_LEVELS; level++) {
        if (p->displaced.hypothesis_count[level] > ACCESS_REASSEMBLY_HYPOTHESIS_LIMIT) {
          goto invalid;
        }
        for (size_t item = 0; item < p->displaced.hypothesis_count[level]; item++) {
          if (p->displaced.hypothesis_run_lengths[level][item] == 0
              || p->displaced.hypothesis_run_lengths[level][item] > p->total_blocks - p->prefix_blocks
              || p->displaced.hypothesis_sources[level][item] > INT64_MAX
              || (unsigned)p->displaced.hypothesis_profiles[level][item] > ACCESS_PROFILE_MPD) {
            goto invalid;
          }
        }
      }
      const uint64_t bytes = p->total_blocks * (2 * sizeof(int64_t))
          + (have_usage ? record->layout.available_pages : 0);
      const off_t position = ftello(fp);
      if (position >= 0 && fseeko(fp, 0, SEEK_END) == 0) {
        const off_t end = ftello(fp);
        if (fseeko(fp, position, SEEK_SET) != 0 || end < position
            || (uint64_t)(end - position) < bytes) {
          goto invalid;
        }
      }
      record->partial_mapping = malloc(p->total_blocks * sizeof(int64_t));
      record->solution_mapping = malloc(p->total_blocks * sizeof(int64_t));
      check_memory_allocation(record->partial_mapping, __LINE__, __FILE__, "Access restored partial");
      check_memory_allocation(record->solution_mapping, __LINE__, __FILE__, "Access restored solution");
      if (have_usage) {
        record->layout.used_pages = malloc(record->layout.available_pages);
        check_memory_allocation(record->layout.used_pages, __LINE__, __FILE__, "Access restored usage");
      }
    }
    if (mode == SERIALIZE) {
      if (fwrite(record->partial_mapping, sizeof(int64_t), p->total_blocks, fp) != p->total_blocks
          || fwrite(record->solution_mapping, sizeof(int64_t), p->total_blocks, fp) != p->total_blocks
          || (have_usage && fwrite(record->layout.used_pages, 1, record->layout.available_pages, fp)
                            != record->layout.available_pages)) {
        return false;
      }
    }
    else if (fread(record->partial_mapping, sizeof(int64_t), p->total_blocks, fp) != p->total_blocks
        || fread(record->solution_mapping, sizeof(int64_t), p->total_blocks, fp) != p->total_blocks
        || (have_usage && fread(record->layout.used_pages, 1, record->layout.available_pages, fp)
                          != record->layout.available_pages)) {
      goto invalid;
    }
    if (mode == DESERIALIZE) {
      for (uint64_t slot = 0; slot < p->total_blocks; slot++) {
        if (record->partial_mapping[slot] < -1 || record->solution_mapping[slot] < -1) {
          goto invalid;
        }
      }
    }
  }
  if (have_pending && !access_pending_state_io(&saved->pending, fp, mode)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_directed && !access_directed_state_io(&saved->directed,
      &saved->pending, fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_lookahead && !access_lookahead_state_io(&saved->lookahead,
      &saved->directed, &saved->pending, fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_reverse && !access_reverse_state_io(&saved->reverse,
      &saved->directed, &saved->lookahead, &saved->pending,
      fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_jet3 && !access_jet3_state_io(&saved->jet3, &saved->pending,
      fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_jet3_tail && !access_jet3_tail_state_io(&saved->jet3, &saved->pending,
      fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_jet3_paired && !access_jet3_paired_state_io(&saved->jet3_paired,
      &saved->pending, fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_jet3_split && !access_jet3_split_budget_io(&saved->split_budget,
      fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_jet3_split && !access_jet3_paired_state_io(&saved->jet3_split,
      &saved->split_budget, fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_modern && !access_jet3_split_budget_io(&saved->modern_budget,
      fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_modern && !access_modern_state_io(&saved->modern,
      &saved->modern_budget, fp, mode, scalpel_state.blocksize)) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (have_catalog && (!access_jet3_split_budget_io(&saved->catalog_budget,
      fp, mode, scalpel_state.blocksize)
      || !access_catalog_state_io(&saved->catalog, &saved->catalog_budget,
          fp, mode, scalpel_state.blocksize))) {
    if (mode == SERIALIZE) {
      return false;
    }
    goto invalid;
  }
  if (mode == DESERIALIZE) {
    if (!access_jet3_split_state_valid(&saved->jet3_split, &saved->jet3_paired,
          &saved->pending, &saved->split_budget, scalpel_state.blocksize)
        || !access_modern_state_valid(&saved->modern, &saved->modern_budget,
             scalpel_state.blocksize)
        || !access_catalog_state_valid(&saved->catalog, &saved->catalog_budget,
             scalpel_state.blocksize)) {
      goto invalid;
    }
    *state = saved;
  }
  return true;
invalid:
  access_free_carve_state((void **)&saved);
  return false;
}

#endif
