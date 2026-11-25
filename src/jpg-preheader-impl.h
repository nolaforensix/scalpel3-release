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

#ifndef SCALPEL_JPG_PREHEADER_IMPL_H
#define SCALPEL_JPG_PREHEADER_IMPL_H

// Included by jpg.h after its required types/helpers, not a standalone header.
static inline bool jpg_preheader_tail_preview(CarveInfo *candidate,
    uint32_t fixed, uint64_t blocks, uint64_t length, int64_t start,
    JPGCarveState *state, uint64_t *to, uint64_t *tail_blocks);
static inline void jpg_preheader_next_run(JpgPreheaderProgress *p);
static inline void jpg_preheader_next_tail(JpgPreheaderProgress *p);
static inline bool jpg_preheader_bound(CarveInfo *c, const JpgPreheaderProgress *p);

// Same footer extent, cold decode and restart guard as contiguous-tail helper.
// The only omitted success work is publication of state/metadata/geometry.
static inline bool jpg_preheader_tail_preview(CarveInfo *candidate,
    uint32_t fixed, uint64_t blocks, uint64_t length, int64_t start,
    JPGCarveState *state, uint64_t *to, uint64_t *tail_blocks) {
  SearchSpec *spec = &scalpel_state.search_specs[candidate->needleidx];
  if (length >= spec->MAXIMUMSIZE) { return false; }
  const uint64_t available = spec->MAXIMUMSIZE - length;
  const uint64_t maximum = available / scalpel_state.blocksize
      + (available % scalpel_state.blocksize != 0);
  const uint64_t apparent_blocks = filemirror_apparent_blocks(scalpel_state.filemirror);
  if (apparent_blocks > INT64_MAX || start < 0 || (uint64_t)start >= apparent_blocks) {
    return false;
  }
  int64_t limit = (int64_t)apparent_blocks, header = -1, footer = -1, first = -1;
  if (maximum < (uint64_t)(limit - start)) { limit = start + (int64_t)maximum; }
  if (jpg_reassembly_next_header_apparent(candidate, start + 1, &header)
      && header < limit) { limit = header; }
  if (!jpg_reassembly_next_footer_extent(candidate, start, limit, &footer, &first)) {
    return false;
  }
  *tail_blocks = (uint64_t)(footer - start + 1);
  jpg_reassembly_ooo_restore_candidate(candidate, blocks, length);
  if (!jpg_reassembly_ooo_range_available(candidate, start, *tail_blocks, -1, 0)) {
    return false;
  }
  jpg_reassembly_ooo_append_range(candidate, start, *tail_blocks);
  memset(state, 0, sizeof(*state));
  const uint64_t resource = jpg_decoder_resource_epoch;
  const bool valid = jpg_reassembly_validate_direct(candidate, state, to, fixed);
  const bool restart = !state->is_progressive && state->restart_interval > 0
      && jpg_mcu_result.valid && jpg_mcu_result.mcu_count == jpg_mcu_result.expected_mcus
      && jpg_mcu_result.expected_mcus > state->restart_interval;
  jpg_reassembly_ooo_restore_candidate(candidate, blocks, length);
  return resource == jpg_decoder_resource_epoch && valid && *to < spec->MAXIMUMSIZE
      && (first == footer || restart);
}


static inline void jpg_preheader_next_run(JpgPreheaderProgress *p) {
  memset(&p->tail_seed, 0, sizeof(p->tail_seed));
  if (p->run_len > 1) { p->run_len--; p->phase = JPG_PREHEADER_RUN_PROBE; }
  else { p->moved_start--; p->run_len = 0; p->phase = JPG_PREHEADER_MOVED; }
}
static inline void jpg_preheader_next_tail(JpgPreheaderProgress *p) {
  p->start_trials++;
  p->tail_start--;
  if (p->tail_start < p->first_start) {
    p->footer_cursor--;
    p->phase = JPG_PREHEADER_FOOTER;
  }
  else { p->phase = JPG_PREHEADER_TAIL_PROBE; }
}

// Non-atomic boundary observation. Frozen input/maps/offsets and monotonic
// shadow coverage are the same assumptions as bridge capture. Never rebind.
static inline bool jpg_preheader_bound(CarveInfo *c, const JpgPreheaderProgress *p) {
  JpgBridgeBinding observed;
  if (!c || c->needleidx < 0 || (uint32_t)c->needleidx >= scalpel_state.num_specs) {
    return false;
  }
  const SearchSpec *spec = &scalpel_state.search_specs[c->needleidx];
  return !memcmp(p->owner, c->carvehashkey, sizeof(p->owner))
      && jpg_bridge_capture_binding(c, &p->inputs, &observed)
      && jpg_bridge_binding_equal(&p->binding, &observed)
      && p->apparent_blocks == filemirror_apparent_blocks(scalpel_state.filemirror)
      && p->footer_count == spec->offsets.numfooters && p->maximum_size == spec->MAXIMUMSIZE
      && p->first_apparent == blockvector_get_apparent_blocknumber(c->b, 0)
      && (p->selected_apparent < 0 || p->selected_actual
          == filemirror_actual_blocknumber(scalpel_state.filemirror, p->selected_apparent));
}

// First-success search, not a new ranking policy. Each published transition
// retains completed work. Epoch changes discard only the unfinished operation;
// a late, unobserved checkpoint flag is checked AFTER committing that operation.
static inline JpgPreheaderResult jpg_preheader_resume(CarveInfo *c,
    const JPGCarveState *seed, uint32_t fixed, uint32_t mode, int64_t selected,
    uint64_t maximum_trials, JpgPreheaderProgress *p, bool *validates, uint64_t *to) {
  if (!c || !c->b || !p || !validates || !to || !scalpel_state.blocksize
      || !blockvector_get_num_blocks(c->b) || c->needleidx < 0
      || (uint32_t)c->needleidx >= scalpel_state.num_specs
      || !jpg_preheader_valid(p)) { return JPG_PREHEADER_INVALID; }
  if (p->active) {
    if (p->mode != mode || p->inputs.fixed_prefix_blocks != fixed
        || p->selected_apparent != selected
        || p->maximum_start_trials != maximum_trials || !jpg_preheader_bound(c, p)) {
      return JPG_PREHEADER_STALE;
    }
  }
  else {
    if (!seed || !seed->valid || seed->is_progressive || !seed->huff_checkpoint.valid) {
      return JPG_PREHEADER_COMPLETE;
    }
    const int64_t first = blockvector_get_apparent_blocknumber(c->b, 0);
    if (first <= 0 || selected >= first) { return JPG_PREHEADER_COMPLETE; }
    JpgPreheaderProgress n = {0};
    n.active = 1; n.version = JPG_PREHEADER_VERSION; n.mode = mode;
    n.inputs.fixed_prefix_blocks = fixed; n.inputs.entropy_start = seed->entropy_start;
    n.inputs.have_prefix_state = seed->valid; n.inputs.progressive = seed->is_progressive;
    n.inputs.restart_interval = seed->restart_interval;
    n.inputs.natural_tail_actual = n.inputs.footer_actual = -1;
    if (!jpg_bridge_capture_binding(c, &n.inputs, &n.binding)) { return JPG_PREHEADER_INVALID; }
    memcpy(n.owner, c->carvehashkey, sizeof(n.owner));
    n.seed = *seed; n.first_apparent = first;
    if (!jpg_preheader_tls_capture(&n.tls)) { return JPG_PREHEADER_INVALID; }
    n.apparent_blocks = filemirror_apparent_blocks(scalpel_state.filemirror);
    n.footer_count = scalpel_state.search_specs[c->needleidx].offsets.numfooters;
    n.maximum_size = scalpel_state.search_specs[c->needleidx].MAXIMUMSIZE;
    n.maximum_start_trials = maximum_trials;
    n.selected_apparent = selected;
    n.selected_actual = selected >= 0
        ? filemirror_actual_blocknumber(scalpel_state.filemirror, selected) : -1;
    n.moved_start = selected >= 0 ? selected : first - 1;
    n.search_floor = selected >= 0 ? selected : first - JPG_REASS_OOO_PRIORITY_BACKSCAN_BLOCKS;
    if (n.search_floor < 0) { n.search_floor = 0; }
    n.phase = mode == JPG_PREHEADER_TWO ? JPG_PREHEADER_MOVED : JPG_PREHEADER_FOOTER;
    n.footer_apparent = n.tail_start = -1;
    n.footer_cursor = n.footer_count;
    if (mode == JPG_PREHEADER_TAIL) { n.tail_seed = *seed; }
    jpg_preheader_seal(&n);
    if (!jpg_preheader_valid(&n)) { return JPG_PREHEADER_INVALID; }
    *p = n;
  }
  const uint64_t blocks = p->binding.source_blocks, length = p->binding.source_length;
  const uint64_t bs = p->binding.blocksize;
  SearchSpec *spec = &scalpel_state.search_specs[c->needleidx];
  if (jpg_reassembly_debug_candidate(c)) {
    lock_fprintf(stderr, "[jpgdbg] preheader_resume mode=%u phase=%u moved=%" PRId64
        " run=%" PRIu64 " footer_cursor=%" PRIu64 " tail=%" PRId64
        " trials=%" PRIu64 " completed_transitions=%" PRIu64 "\n",
        p->mode, p->phase, p->moved_start, p->run_len, p->footer_cursor,
        p->tail_start, p->start_trials, p->completed);
  }
  while (p->phase != JPG_PREHEADER_DONE) {
    if (jpg_reassembly_checkpoint_requested()) { return JPG_PREHEADER_PAUSED; }
    if (p->phase == JPG_PREHEADER_READY) {
      if (!jpg_preheader_bound(c, p)) { return JPG_PREHEADER_STALE; }
      if (p->mode == JPG_PREHEADER_TWO) {
        if (!jpg_reassembly_ooo_range_available(c, p->moved_start, p->run_len, -1, 0)) {
          return JPG_PREHEADER_STALE;
        }
        jpg_reassembly_ooo_append_range(c, p->moved_start, p->run_len);
      }
      if (p->tail_blocks) {
        if (!jpg_reassembly_ooo_range_available(c, p->tail_start, p->tail_blocks, -1, 0)) {
          jpg_reassembly_ooo_restore_candidate(c, blocks, length);
          return JPG_PREHEADER_STALE;
        }
        jpg_reassembly_ooo_append_range(c, p->tail_start, p->tail_blocks);
      }
      *validates = true; *to = p->result_validates_to;
      blockvector_set_data_length(c->b, *to + 1);
      resize_blockvector(c->b, CEILDIV(*to + 1, bs));
      c->best_validates_to = *to;
      if (p->tail_blocks) {
        c->newblock = blockvector_get_actual_blocknumber(c->b,
            blockvector_get_num_blocks(c->b) - 1);
      }
      if (p->result_seed.valid || !p->tail_blocks) {
        jpg_put_decoder_state(c->carvehashkey, &p->result_seed);
      }
      jpg_preheader_tls_restore(&p->tls);
      return JPG_PREHEADER_COMPLETE;
    }
    JpgPreheaderProgress n = *p;
    const uint64_t resource = jpg_decoder_resource_epoch;
    const uint64_t checkpoint = jpg_checkpoint_observed_epoch;
    const JpgWrongBlockResult wrong = jpg_wrongblock_result;
    const JpgMcuValidationResult mcu = jpg_mcu_result;
    const unsigned long last_good = jpg_last_good_pos;
    const uint32_t current_bs = jpg_current_blocksize;
    const int32_t dc = jpg_dc_threshold, max_dc = jpg_max_observed_dc_diff;
    const int partial = jpg_allow_partial_decode;
    jpg_preheader_tls_restore(&p->tls);
    if (n.phase == JPG_PREHEADER_MOVED) {
      if (n.moved_start < n.search_floor) { n.phase = JPG_PREHEADER_DONE; }
      else if (!jpg_reassembly_bridge_candidate_plausible(n.moved_start, false)) { n.moved_start--; }
      else {
        n.run_len = (uint64_t)(n.first_apparent - n.moved_start);
        if (n.run_len > JPG_REASS_OOO_MAX_RUN) { n.run_len = JPG_REASS_OOO_MAX_RUN; }
        n.phase = JPG_PREHEADER_RUN_PROBE;
      }
    }
    else if (n.phase == JPG_PREHEADER_RUN_PROBE) {
      JpgReassemblyEntropyProbe probe = {0};
      if (jpg_reassembly_ooo_range_available(c, n.moved_start, n.run_len, -1, 0)
          && !jpg_reassembly_ooo_range_has_zero(n.moved_start, n.run_len)
          && jpg_reassembly_probe_baseline_entropy(c, &n.seed, blocks, length,
              n.moved_start, n.run_len, -1, 0, &probe)
          && probe.supported && probe.clean && probe.reaches_probe_end) {
        n.phase = JPG_PREHEADER_RUN_DECODE;
      }
      else { jpg_preheader_next_run(&n); }
    }
    else if (n.phase == JPG_PREHEADER_RUN_DECODE) {
      if (!jpg_reassembly_ooo_range_available(c, n.moved_start, n.run_len, -1, 0)) {
        jpg_wrongblock_result = wrong; jpg_mcu_result = mcu; jpg_last_good_pos = last_good;
        jpg_current_blocksize = current_bs; jpg_dc_threshold = dc;
        jpg_max_observed_dc_diff = max_dc; jpg_allow_partial_decode = partial;
        return JPG_PREHEADER_STALE;
      }
      jpg_reassembly_ooo_append_range(c, n.moved_start, n.run_len);
      JPGCarveState trial = n.seed;
      uint64_t vt = 0;
      if (jpg_reassembly_validate_direct(c, &trial, &vt, fixed)) {
        n.result_seed = trial; n.result_validates_to = vt; n.tail_blocks = 0;
        n.phase = JPG_PREHEADER_READY;
      }
      else if (trial.valid && trial.huff_checkpoint.valid) {
        n.tail_seed = trial; n.footer_cursor = n.footer_count; n.start_trials = 0;
        n.phase = JPG_PREHEADER_FOOTER;
      }
      else { jpg_preheader_next_run(&n); }
    }
    else {
      if (n.mode == JPG_PREHEADER_TWO) {
        if (!jpg_reassembly_ooo_range_available(c, n.moved_start, n.run_len, -1, 0)) {
          jpg_wrongblock_result = wrong; jpg_mcu_result = mcu; jpg_last_good_pos = last_good;
          jpg_current_blocksize = current_bs; jpg_dc_threshold = dc;
          jpg_max_observed_dc_diff = max_dc; jpg_allow_partial_decode = partial;
          return JPG_PREHEADER_STALE;
        }
        jpg_reassembly_ooo_append_range(c, n.moved_start, n.run_len);
      }
      const uint64_t trial_blocks = blockvector_get_num_blocks(c->b);
      const uint64_t trial_length = blockvector_get_data_length(c->b);
      if (n.phase == JPG_PREHEADER_FOOTER) {
        if (!n.footer_cursor || trial_length >= n.maximum_size
            || (n.maximum_start_trials && n.start_trials >= n.maximum_start_trials)) {
          if (n.mode == JPG_PREHEADER_TWO) { jpg_preheader_next_run(&n); }
          else { n.phase = JPG_PREHEADER_DONE; }
        }
        else {
          const int64_t actual = spec->offsets.footers[n.footer_cursor - 1] / bs;
          const int64_t footer = filemirror_apparent_blocknumber(scalpel_state.filemirror, actual);
          if (footer < 0 || footer >= n.first_apparent
              || jpg_reassembly_apparent_in_blockvector_strict(c->b, footer)) { n.footer_cursor--; }
          else {
            const uint64_t available = n.maximum_size - trial_length;
            const uint64_t maximum = available / bs + (available % bs != 0);
            n.footer_apparent = footer;
            n.first_start = maximum > (uint64_t)footer ? 0 : footer - (int64_t)maximum + 1;
            for (uint64_t h = 0; h < spec->offsets.numheaders; h++) {
              int64_t header = -1;
              if (jpg_reassembly_header_anchor_apparent(c, h, &header)
                  && header >= n.first_start && header < footer) { n.first_start = header + 1; }
            }
            n.tail_start = footer; n.phase = JPG_PREHEADER_TAIL_PROBE;
          }
        }
      }
      else if (n.phase == JPG_PREHEADER_TAIL_PROBE) {
        if (n.maximum_start_trials && n.start_trials >= n.maximum_start_trials) {
          n.phase = JPG_PREHEADER_FOOTER;
        }
        else {
          uint64_t probe_blocks = (uint64_t)(n.footer_apparent - n.tail_start + 1);
          if (probe_blocks > JPG_REASSEMBLY_PROBE_MAX_CHAIN) {
            probe_blocks = JPG_REASSEMBLY_PROBE_MAX_CHAIN;
          }
          JpgReassemblyEntropyProbe probe = {0};
          if (jpg_reassembly_ooo_range_available(c, n.tail_start, probe_blocks, -1, 0)
              && !jpg_reassembly_ooo_range_has_zero(n.tail_start, probe_blocks)
              && jpg_reassembly_probe_baseline_entropy(c, &n.tail_seed, trial_blocks,
                  trial_length, n.tail_start, probe_blocks, -1, 0, &probe)
              && probe.supported && probe.clean && probe.reaches_probe_end) {
            n.phase = JPG_PREHEADER_TAIL_DECODE;
          }
          else { jpg_preheader_next_tail(&n); }
        }
      }
      else if (n.phase == JPG_PREHEADER_TAIL_DECODE) {
        JPGCarveState trial = {0}; uint64_t vt = 0, tail_blocks = 0;
        if (jpg_preheader_tail_preview(c, fixed, trial_blocks, trial_length,
                n.tail_start, &trial, &vt, &tail_blocks) && !jpg_wrongblock_result.detected) {
          n.result_seed = trial; n.result_validates_to = vt; n.tail_blocks = tail_blocks;
          n.start_trials++; n.phase = JPG_PREHEADER_READY;
        }
        else { jpg_preheader_next_tail(&n); }
      }
    }
    const bool tls_valid = resource != jpg_decoder_resource_epoch
        || checkpoint != jpg_checkpoint_observed_epoch || jpg_preheader_tls_capture(&n.tls);
    jpg_reassembly_ooo_restore_candidate(c, blocks, length);
    jpg_wrongblock_result = wrong; jpg_mcu_result = mcu; jpg_last_good_pos = last_good;
    jpg_current_blocksize = current_bs; jpg_dc_threshold = dc;
    jpg_max_observed_dc_diff = max_dc; jpg_allow_partial_decode = partial;
    if (resource != jpg_decoder_resource_epoch) { return JPG_PREHEADER_RESOURCE; }
    if (checkpoint != jpg_checkpoint_observed_epoch) { return JPG_PREHEADER_PAUSED; }
    if (!tls_valid) { return JPG_PREHEADER_INVALID; }
    n.completed++;
    jpg_preheader_seal(&n);
    if (!jpg_preheader_valid(&n)) { return JPG_PREHEADER_INVALID; }
    *p = n;
  }
  if (!jpg_preheader_bound(c, p)) { return JPG_PREHEADER_STALE; }
  jpg_preheader_tls_restore(&p->tls);
  return JPG_PREHEADER_COMPLETE;
}

// The outer ranking was completed before preheader entry. Advance it exactly
// once after all nested rejections, including the backward-pass end sentinel.
static inline void jpg_preheader_forward_complete(CarveInfo *c,
    const JpgPreheaderProgress *p, JPGForwardScanProgress *forward) {
  int64_t floor = p->first_apparent - JPG_REASS_OOO_PRIORITY_BACKSCAN_BLOCKS;
  if (floor < 0) { floor = 0; }
  if (p->selected_apparent <= floor) { forward->pass_complete = true; }
  else {
    forward->next_actual = filemirror_actual_blocknumber(scalpel_state.filemirror,
                                                        p->selected_apparent - 1);
  }
  (void)c;
}

#endif
