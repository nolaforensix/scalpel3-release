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

#ifndef SCALPEL_JPG_PREHEADER_H
#define SCALPEL_JPG_PREHEADER_H

// Included by jpg.h after its required types/helpers, not a standalone header.
// Pointer-free preheader work. Apparent coordinates are usable ONLY under the
// original complete view binding, never remapped or recertified during save.
enum {
  JPG_PREHEADER_VERSION = 1,
  JPG_PREHEADER_TWO = 1, JPG_PREHEADER_TAIL,
  JPG_PREHEADER_MOVED = 1, JPG_PREHEADER_RUN_PROBE, JPG_PREHEADER_RUN_DECODE,
  JPG_PREHEADER_FOOTER, JPG_PREHEADER_TAIL_PROBE, JPG_PREHEADER_TAIL_DECODE,
  JPG_PREHEADER_READY, JPG_PREHEADER_DONE
};
typedef enum {
  JPG_PREHEADER_COMPLETE, JPG_PREHEADER_PAUSED, JPG_PREHEADER_RESOURCE,
  JPG_PREHEADER_STALE, JPG_PREHEADER_INVALID
} JpgPreheaderResult;
typedef struct {
  uint32_t wrong_detected, corruption_row, method;
  uint64_t estimated_byte;
  double confidence;
  JpgMcuValidationResult mcu;
  unsigned long last_good;
  uint32_t blocksize;
  int32_t dc, max_dc;
  int partial;
} JpgPreheaderTls;
static const char *const jpg_preheader_methods[] = {NULL, "none", "huffman_invalid",
  "dc_discontinuity", "ac_magnitude", "rst_sequence", "huffman_trailing_data",
  "huffman_unexpected_marker", "embedded_rst_sequence", "embedded_huffman_invalid"};
static inline bool jpg_preheader_tls_capture(JpgPreheaderTls *out);
static inline void jpg_preheader_tls_restore(const JpgPreheaderTls *s);
static inline bool jpg_preheader_tls_valid(const JpgPreheaderTls *s);
typedef struct {
  uint32_t active, version, mode, phase;
  JpgBridgeBinding binding;
  JpgBridgeInputs inputs;
  unsigned char owner[CARVE_HASH_KEY_SIZE];
  uint64_t apparent_blocks, footer_count, maximum_size;
  uint64_t maximum_start_trials, start_trials;
  int64_t selected_actual, selected_apparent, first_apparent, search_floor;
  int64_t moved_start, footer_apparent, first_start, tail_start;
  uint64_t run_len, footer_cursor, tail_blocks;
  uint64_t completed, result_validates_to;
  JPGCarveState seed, tail_seed, result_seed;
  JpgPreheaderTls tls;
  XXH128_hash_t integrity;
} JpgPreheaderProgress;
static inline void jpg_preheader_seal(JpgPreheaderProgress *p);
static inline bool jpg_preheader_seed_valid(const JPGCarveState *seed,
    const JpgBridgeInputs *inputs, const JpgBridgeBinding *binding);
static inline bool jpg_preheader_valid(const JpgPreheaderProgress *p);
static inline JpgPreheaderResult jpg_preheader_resume(CarveInfo *candidate,
    const JPGCarveState *seed, uint32_t fixed_prefix_blocks, uint32_t mode,
    int64_t selected_moved_start, uint64_t maximum_start_trials,
    JpgPreheaderProgress *p, bool *validates, uint64_t *validates_to);
static inline void jpg_preheader_forward_complete(CarveInfo *candidate,
    const JpgPreheaderProgress *p, JPGForwardScanProgress *forward);
static _Thread_local JpgPreheaderResult jpg_preheader_result;

static inline bool jpg_preheader_tls_capture(JpgPreheaderTls *s) {
  memset(s, 0, sizeof(*s));
  const char *method = jpg_wrongblock_result.method;
  if (method) {
    for (s->method = 1; s->method < sizeof(jpg_preheader_methods) / sizeof(*jpg_preheader_methods);
         s->method++) {
      if (!strcmp(method, jpg_preheader_methods[s->method])) { break; }
    }
    if (s->method == sizeof(jpg_preheader_methods) / sizeof(*jpg_preheader_methods)) { return false; }
  }
  s->wrong_detected = jpg_wrongblock_result.detected;
  s->corruption_row = jpg_wrongblock_result.corruption_row;
  s->estimated_byte = jpg_wrongblock_result.estimated_byte;
  s->confidence = jpg_wrongblock_result.confidence;
  s->mcu = jpg_mcu_result; s->last_good = jpg_last_good_pos;
  s->blocksize = jpg_current_blocksize; s->dc = jpg_dc_threshold;
  s->max_dc = jpg_max_observed_dc_diff; s->partial = jpg_allow_partial_decode;
  return true;
}

static inline void jpg_preheader_tls_restore(const JpgPreheaderTls *s) {
  jpg_wrongblock_result = (JpgWrongBlockResult){s->wrong_detected,
      s->corruption_row, s->estimated_byte, jpg_preheader_methods[s->method], s->confidence};
  jpg_mcu_result = s->mcu; jpg_last_good_pos = s->last_good;
  jpg_current_blocksize = s->blocksize; jpg_dc_threshold = s->dc;
  jpg_max_observed_dc_diff = s->max_dc; jpg_allow_partial_decode = s->partial;
}
static inline bool jpg_preheader_tls_valid(const JpgPreheaderTls *s) {
  return s->wrong_detected <= 1 && s->method < sizeof(jpg_preheader_methods) / sizeof(*jpg_preheader_methods)
      && jpg_bridge_bool_bytes(&s->mcu.valid) && jpg_bridge_bool_bytes(&s->mcu.restart_due)
      && isfinite(s->confidence) && isfinite(s->mcu.bytes_per_mcu)
      && isfinite(s->mcu.expected_bytes_per_mcu) && isfinite(s->mcu.mcu_deviation)
      && isfinite(s->mcu.max_mcu_deviation) && isfinite(s->mcu.max_dc_discontinuity);
}

static inline void jpg_preheader_seal(JpgPreheaderProgress *p) {
  p->integrity = XXH3_128bits(p, offsetof(JpgPreheaderProgress, integrity));
}

// A marker/hash checkpoint can describe the earlier, longer decode. Preheader
// entropy probes read the separately bounded Huffman frontier; direct validation
// already bounds the marker hash by its materialized length and handles trimming.
// Adjust ONLY a validation scratch copy, never the persisted/evaluator seed or
// binding. All Huffman, entropy, table and bool checks retain the real source bound.
static inline bool jpg_preheader_seed_valid(const JPGCarveState *seed,
    const JpgBridgeInputs *inputs, const JpgBridgeBinding *binding) {
  if (!seed || !inputs || !binding) {
    return false;
  }
  if (seed->checkpoint_pos <= binding->source_length) {
    return jpg_bridge_seed_valid(seed, inputs, binding);
  }
  if (seed->checkpoint_pos > seed->prev_length) {
    return false;
  }
  JPGCarveState checked;
  memcpy(&checked, seed, sizeof(checked));
  checked.checkpoint_pos = binding->source_length;
  return jpg_bridge_seed_valid(&checked, inputs, binding);
}

// Validate integrity and scalar bounds before reading any serialized bools.
static inline bool jpg_preheader_valid(const JpgPreheaderProgress *p) {
  if (!p || p->active > 1) { return false; }
  if (!p->active) {
    const JpgPreheaderProgress empty = {0};
    return !memcmp(p, &empty, sizeof(*p));
  }
  const JpgBridgeBinding *b = &p->binding;
  if (!XXH128_isEqual(p->integrity,
          XXH3_128bits(p, offsetof(JpgPreheaderProgress, integrity)))
      || p->version != JPG_PREHEADER_VERSION
      || p->mode < JPG_PREHEADER_TWO || p->mode > JPG_PREHEADER_TAIL
      || p->phase < JPG_PREHEADER_MOVED || p->phase > JPG_PREHEADER_DONE
      || !jpg_bridge_identity_valid(b) || !b->blocksize || !b->source_blocks
      || !b->source_length || b->source_length > SIZE_MAX
      || b->source_blocks > b->image_blocks || b->image_blocks > INT64_MAX
      || b->image_blocks != b->image_bytes / b->blocksize
                               + (b->image_bytes % b->blocksize != 0)
      || b->source_blocks < 1 + (b->source_length - 1) / b->blocksize
      || b->image_blocks > UINT64_MAX / b->blocksize - JPG_REASS_OOO_MAX_RUN
      || !p->apparent_blocks || p->apparent_blocks > b->image_blocks
      || p->first_apparent <= 0 || (uint64_t)p->first_apparent >= p->apparent_blocks
      || p->selected_actual < -1 || p->selected_actual >= (int64_t)b->image_blocks
      || p->selected_apparent < -1 || p->selected_apparent >= p->first_apparent
      || (p->selected_actual < 0) != (p->selected_apparent < 0)
      || p->search_floor < 0 || p->search_floor >= p->first_apparent
      || p->moved_start < -1 || p->moved_start >= p->first_apparent
      || p->run_len > JPG_REASS_OOO_MAX_RUN
      || p->footer_cursor > p->footer_count
      || p->footer_apparent < -1 || p->footer_apparent >= p->first_apparent
      || p->first_start < 0 || p->first_start >= (int64_t)p->apparent_blocks
      || p->tail_start < -1 || p->tail_start >= (int64_t)p->apparent_blocks
      || p->tail_blocks > p->apparent_blocks
      || (p->maximum_start_trials && p->start_trials > p->maximum_start_trials)
      || (p->mode == JPG_PREHEADER_TWO
          && p->maximum_start_trials != JPG_REASS_OOO_SUFFIX_PROBE)
      || !jpg_bridge_inputs_valid(&p->inputs, b)
      || !jpg_preheader_tls_valid(&p->tls)
      || !XXH128_isEqual(b->semantics, jpg_bridge_inputs_hash(&p->inputs))
      || !jpg_preheader_seed_valid(&p->seed, &p->inputs, b)) {
    return false;
  }
  if (p->phase >= JPG_PREHEADER_RUN_PROBE && p->phase <= JPG_PREHEADER_RUN_DECODE
      && (p->mode != JPG_PREHEADER_TWO || !p->run_len
          || p->moved_start < p->search_floor
          || p->run_len > (uint64_t)(p->first_apparent - p->moved_start))) {
    return false;
  }
  if (p->phase == JPG_PREHEADER_TAIL_PROBE || p->phase == JPG_PREHEADER_TAIL_DECODE) {
    if (!p->footer_cursor || p->tail_start < p->first_start
        || p->tail_start > p->footer_apparent) { return false; }
  }
  JpgBridgeBinding trial = *b;
  trial.source_blocks += p->mode == JPG_PREHEADER_TWO ? p->run_len : 0;
  if (p->mode == JPG_PREHEADER_TWO && p->run_len) {
    trial.source_length = trial.source_blocks * b->blocksize;
  }
  const JPGCarveState *states[] = {&p->tail_seed, &p->result_seed};
  for (size_t n = 0; n < 2; n++) {
    if (n == 1) {
      if (p->tail_blocks && (trial.source_blocks > b->image_blocks
          || p->tail_blocks > b->image_blocks - trial.source_blocks)) { return false; }
      trial.source_blocks += p->tail_blocks;
      trial.source_length = trial.source_blocks * b->blocksize;
    }
    JpgBridgeInputs i = p->inputs;
    // Check these representations before assigning to the typed input fields.
    if (!jpg_bridge_bool_bytes(&states[n]->valid)
        || !jpg_bridge_bool_bytes(&states[n]->is_progressive)) { return false; }
    i.have_prefix_state = states[n]->valid;
    i.progressive = states[n]->is_progressive;
    i.restart_interval = states[n]->restart_interval;
    i.entropy_start = states[n]->entropy_start;
    if (!jpg_preheader_seed_valid(states[n], &i, &trial)) { return false; }
  }
  return p->phase != JPG_PREHEADER_READY
      || (trial.source_blocks <= b->image_blocks && p->result_validates_to < trial.source_length
          && (p->mode == JPG_PREHEADER_TWO || p->tail_blocks)
          && (!p->tail_blocks || p->result_validates_to < p->maximum_size));
}

#endif
