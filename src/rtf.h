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

#if !defined(SCALPEL_RTF_H)
#define SCALPEL_RTF_H

#include "cfbf.h"
#include "scalpel.h"
#include "zip.h"
#include "validator_search.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define RTF_MINIMUM_SIZE 7u
#define RTF_MAXIMUM_GROUP_DEPTH UINT32_C(65536)
#define RTF_MAXIMUM_CONTROL_WORD 64u
#define RTF_REASSEMBLY_POLL_INTERVAL UINT64_C(256)
#define RTF_REASSEMBLY_LOCAL_BLOCKS INT64_C(64)
#define RTF_REASSEMBLY_SEAM_BYTES UINT64_C(256)
#define RTF_REASSEMBLY_BRIDGE_BYTES UINT64_C(512)
#define RTF_REASSEMBLY_BIGRAM_BUCKETS UINT64_C(1024)
#define RTF_REASSEMBLY_SUFFIX_FLOOR UINT64_C(256)
#define RTF_REASSEMBLY_HYPOTHESIS_LIMIT UINT64_C(256)
#define RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT UINT64_C(512)
#define RTF_REASSEMBLY_EMBEDDED_PREFIX_LIMIT UINT64_C(32)
#define RTF_REASSEMBLY_PARTIAL_HYPOTHESIS_LIMIT UINT64_C(16)
#define RTF_REASSEMBLY_COMPOSED_HYPOTHESIS_LIMIT UINT64_C(64)
#define RTF_REASSEMBLY_PRESERVED_HYPOTHESIS_LIMIT UINT64_C(64)
#define RTF_REASSEMBLY_EMBEDDED_PRESERVED_HYPOTHESIS_LIMIT UINT64_C(80)
#define RTF_REASSEMBLY_EMBEDDED_HEX_PRIORITY_LIMIT UINT64_C(16)
#define RTF_REASSEMBLY_INITIAL_SUFFIX_BLOCKS UINT64_C(16)
#define RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT UINT64_C(65536)
#define RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT UINT64_C(128)
#define RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT UINT64_C(1048576)
#define RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT UINT64_C(8)
#define RTF_REASSEMBLY_COMPLETED_CONTEXT_LIMIT UINT64_C(16)

typedef enum RtfReassemblyRanking {
  RTF_REASSEMBLY_RANK_LEXICAL = 0,
  RTF_REASSEMBLY_RANK_CONFIDENCE
} RtfReassemblyRanking;

typedef enum RtfEmbeddedValidation {
  RTF_EMBEDDED_INVALID = 0,
  RTF_EMBEDDED_INCOMPLETE,
  RTF_EMBEDDED_COMPLETE
} RtfEmbeddedValidation;

typedef enum RtfPictureKind {
  RTF_PICTURE_UNKNOWN = 0,
  RTF_PICTURE_PNG,
  RTF_PICTURE_JPEG,
  RTF_PICTURE_EMF,
  RTF_PICTURE_WMF
} RtfPictureKind;

typedef struct RtfReassemblyChoice {
  int64_t apparent;
  uint64_t bridge_cost;
  int64_t reserved;
  BlockValidationDecision confidence;
  bool terminal_only;
} RtfReassemblyChoice;

typedef struct RtfValidationSummary {
  bool active_deep_payload;
  uint64_t completed_deep_payloads;
  uint64_t completed_integrity_payloads;
  uint64_t failed_theme_start;
  uint64_t failed_theme_length;
} RtfValidationSummary;

#define RTF_SEARCH_MAGIC UINT32_C(0x52544631)
#define RTF_STATE_ENVELOPE_MAGIC UINT32_C(0x52544633)
#define RTF_REPAIR_ENVELOPE_MAGIC UINT32_C(0x52544634)
#define RTF_BYTE_ENVELOPE_MAGIC UINT32_C(0x52544635)
#define RTF_CHILD_ENVELOPE_MAGIC UINT32_C(0x52544636)
#define RTF_ZIP_REPAIR_VERSION UINT64_C(2)
#define RTF_ZIP_REPAIR_CONTEXT_LIMIT UINT64_C(4194304)
#define RTF_ZIP_REPAIR_PACKAGE_LIMIT UINT64_C(1048576)
#define RTF_ZIP_REPAIR_MEMBER_LIMIT UINT64_C(64)
#define RTF_ZIP_REPAIR_BLOCK_LIMIT UINT64_C(8192)
#define RTF_ZIP_REPAIR_SLOT_LIMIT UINT64_C(32)
#define RTF_ZIP_REPAIR_SCAN_LIMIT UINT64_C(1048576)
#define RTF_ZIP_REPAIR_TRIAL_LIMIT (6 * RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT)
#define RTF_ZIP_REPAIR_BYTE_LIMIT UINT64_C(268435456)
#define RTF_ZIP_REPAIR_OUTPUT_LIMIT UINT64_C(4)

#ifndef RTF_ZIP_REPAIR_OBSERVE
#define RTF_ZIP_REPAIR_OBSERVE(event, repair, cursor) ((void)0)
#endif
typedef enum {
  RTF_SEARCH_NONE, RTF_SEARCH_RANK, RTF_SEARCH_TRIAL, RTF_SEARCH_PARTIAL,
  RTF_SEARCH_BLOCK, RTF_SEARCH_COMPLETED
} RtfSearchPhase;

typedef struct {
  uint64_t counts[6];
  RtfReassemblyChoice ranks[6][RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT];
  uint64_t choice_index;
  uint64_t written;
  uint64_t composed;
  uint64_t clean_terminal;
  uint64_t longest_complete;
  int64_t best_partial;
  uint64_t partial_blocks;
  uint64_t partial_suffix_blocks;
  bool partial_integrity;
  RtfReassemblyChoice partial_choice;
} RtfInsertionProgress;

typedef struct {
  uint32_t magic;
  RtfSearchPhase phase;
  XXH128_hash_t view;
  uint64_t gap_slot;
  uint64_t next_apparent;
  bool following_relocated_run;
  RtfReassemblyChoice best;
  int64_t forward_distance;
  bool complete;
  bool local_forward;
} RtfSearchProgress;

// One bounded package context and one cumulative budget per candidate. Physical
// mapping survives backend trimming. V2 inner choice IDs and scan cursors are
// physical, so unrelated coverage/compaction does not invalidate completed work.
typedef struct {
  uint64_t length;
  uint64_t blocks;
  uint64_t blocksize;
  uint64_t theme_start;
  uint64_t theme_length;
  uint64_t first;
  uint64_t last;
  uint64_t next;
  uint64_t scanned;
  uint64_t trials;
  uint64_t bytes;
  uint64_t outputs;
  uint64_t done;
  XXH128_hash_t context;
  XXH128_hash_t view;
  RtfSearchProgress inner;
  RtfInsertionProgress *insertion;
  int64_t *actual;
} RtfZipRepair;

// RTF_COMPLETED_CUE_INDEX_BEGIN
#ifndef RTF_CUE_INDEX_H
#define RTF_CUE_INDEX_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
  RTF_COMPLETED_CUES_COLLECT,
  RTF_COMPLETED_CUES_HEAPIFY,
  RTF_COMPLETED_CUES_SORT,
  RTF_COMPLETED_CUES_DEDUP,
  RTF_COMPLETED_CUES_SCAN,
  RTF_COMPLETED_CUES_READY
} RtfCompletedCueStage;

typedef enum {
  RTF_COMPLETED_CUE_PREFIX = 1,
  RTF_COMPLETED_CUE_FULL = 2
} RtfCompletedCueKind;

typedef struct {
  uint8_t word[64];
  uint8_t length;
  uint8_t kind;
  uint64_t earliest;
} RtfCompletedCueKey;

typedef struct {
  uint64_t length;
  uint64_t blocksize;
  uint64_t capacity;
  uint64_t count;
  uint64_t collect_seam;
  uint64_t heap_cursor;
  uint64_t heap_end;
  uint64_t dedup_read;
  uint64_t dedup_write;
  uint64_t scan_offset;
  uint64_t word_start;
  uint64_t word_length;
  uint64_t steps;
  RtfCompletedCueStage stage;
  bool slash_parity;
  bool word_alpha;
  bool in_word;
  RtfCompletedCueKey *keys;
  uint64_t parity_bytes;
  uint8_t *seam_parity;
} RtfCompletedCues;

/* Immutable data and canonical internal seams are required. All non-pointer
 * fields and the key array are resumable state; no source pointer is retained.
 * One step unit is a seam, heap operation, dedup entry, or scan byte/token byte.
 * Heap and key lookup operations perform at most 64 binary levels.
 */
static inline RtfCompletedCues *rtf_completed_cues_init(
    uint64_t length, uint32_t blocksize);
static inline RtfCompletedCues *rtf_completed_cues_new(
    uint64_t length, uint32_t blocksize);
static inline bool rtf_completed_cues_step(
    RtfCompletedCues *cues, const uint8_t *data, uint64_t work_budget);
static inline bool rtf_completed_cues_query(
    const RtfCompletedCues *cues, const uint8_t *data,
    uint64_t boundary, uint64_t right_length);
static inline bool rtf_completed_cues_ready(const RtfCompletedCues *cues);
static inline RtfCompletedCues *rtf_completed_cues_clone(
    const RtfCompletedCues *cues);
static inline void rtf_completed_cues_free(RtfCompletedCues *cues);
static inline size_t rtf_completed_cues_size(const RtfCompletedCues *cues);
static inline bool rtf_completed_cues_write(
    const RtfCompletedCues *cues, FILE *stream);
static inline bool rtf_completed_cues_read(RtfCompletedCues **cues, FILE *stream);

#ifndef RTF_COMPLETED_CUES_COUNT
#define RTF_COMPLETED_CUES_COUNT(event, amount) ((void)0)
#endif

static inline bool rtf_completed_cues_word_byte(uint8_t value) {
  return isalpha((unsigned char)value) || isdigit((unsigned char)value)
      || value == '-';
}

static inline bool rtf_completed_cues_full_word(
    const uint8_t *word, uint64_t length) {
  uint64_t offset = 0;
  while (offset < length && isalpha((unsigned char)word[offset])) {
    offset++;
  }
  if (offset == 0) {
    return false;
  }
  if (offset < length && word[offset] == '-') {
    offset++;
    if (offset == length || !isdigit((unsigned char)word[offset])) {
      return false;
    }
  }
  while (offset < length && isdigit((unsigned char)word[offset])) {
    offset++;
  }
  return offset == length;
}

/* Collection may request an escaped seam too. That harmless superset avoids
 * walking a long escape run while collecting; query checks its exact parity.
 */
static inline bool rtf_completed_cues_derive(
    const uint8_t *data, uint64_t boundary, uint64_t right_length,
    RtfCompletedCueKey *prefix, RtfCompletedCueKey *full, uint64_t *slash) {
  if (!data || boundary == 0 || right_length == 0
      || !isalpha((unsigned char)data[boundary])) {
    return false;
  }
  uint64_t start = boundary;
  while (start != 0 && boundary - start < 64
         && isalpha((unsigned char)data[start - 1])) {
    RTF_COMPLETED_CUES_COUNT(derive_bytes, 1);
    start--;
  }
  if (start == 0 || start == boundary || data[start - 1] != '\\'
      || boundary - start >= 64) {
    return false;
  }
  *prefix = (RtfCompletedCueKey){0};
  *full = (RtfCompletedCueKey){0};
  *slash = start - 1;
  prefix->length = (uint8_t)(boundary - start);
  prefix->kind = RTF_COMPLETED_CUE_PREFIX;
  prefix->earliest = UINT64_MAX;
  memcpy(prefix->word, data + start, prefix->length);
  memcpy(full->word, prefix->word, prefix->length);
  uint64_t right = 0;
  while (right < right_length && prefix->length + right < 64
         && rtf_completed_cues_word_byte(data[boundary + right])) {
    RTF_COMPLETED_CUES_COUNT(derive_bytes, 1);
    full->word[prefix->length + right] = data[boundary + right];
    right++;
  }
  if (right == 0 || (right < right_length
      && rtf_completed_cues_word_byte(data[boundary + right]))) {
    return true;
  }
  const uint64_t length = prefix->length + right;
  if (!rtf_completed_cues_full_word(full->word, length)) {
    return true;
  }
  full->length = (uint8_t)length;
  full->kind = RTF_COMPLETED_CUE_FULL;
  full->earliest = UINT64_MAX;
  return true;
}

static inline int rtf_completed_cues_compare(
    const RtfCompletedCueKey *left, const RtfCompletedCueKey *right) {
  RTF_COMPLETED_CUES_COUNT(key_compares, 1);
  if (left->kind != right->kind) {
    return left->kind < right->kind ? -1 : 1;
  }
  const size_t length = left->length < right->length
      ? left->length : right->length;
  RTF_COMPLETED_CUES_COUNT(compare_bytes, length);
  const int compared = memcmp(left->word, right->word, length);
  if (compared != 0) {
    return compared;
  }
  return (left->length > right->length) - (left->length < right->length);
}

static inline void rtf_completed_cues_sift(
    RtfCompletedCues *cues, uint64_t root, uint64_t end) {
  while (root < end / 2) {
    RTF_COMPLETED_CUES_COUNT(heap_levels, 1);
    uint64_t child = root * 2 + 1;
    if (child + 1 < end && rtf_completed_cues_compare(
            &cues->keys[child], &cues->keys[child + 1]) < 0) {
      child++;
    }
    if (rtf_completed_cues_compare(&cues->keys[root],
                                   &cues->keys[child]) >= 0) {
      break;
    }
    const RtfCompletedCueKey temporary = cues->keys[root];
    cues->keys[root] = cues->keys[child];
    cues->keys[child] = temporary;
    root = child;
  }
}

static inline uint64_t rtf_completed_cues_find(
    const RtfCompletedCues *cues, const uint8_t *word,
    uint8_t length, uint8_t kind) {
  RtfCompletedCueKey key = {.length = length, .kind = kind};
  memcpy(key.word, word, length);
  uint64_t lower = 0;
  uint64_t upper = cues->count;
  while (lower < upper) {
    RTF_COMPLETED_CUES_COUNT(lookup_levels, 1);
    const uint64_t middle = lower + (upper - lower) / 2;
    const int compared = rtf_completed_cues_compare(&cues->keys[middle], &key);
    if (compared == 0) {
      return middle;
    }
    if (compared < 0) {
      lower = middle + 1;
    }
    else {
      upper = middle;
    }
  }
  return UINT64_MAX;
}

static inline void rtf_completed_cues_match(
    RtfCompletedCues *cues, const uint8_t *data, uint8_t kind) {
  const uint64_t found = rtf_completed_cues_find(
      cues, data + cues->word_start, (uint8_t)cues->word_length, kind);
  if (found != UINT64_MAX && cues->keys[found].earliest == UINT64_MAX) {
    cues->keys[found].earliest = cues->scan_offset;
    RTF_COMPLETED_CUES_COUNT(match_updates, 1);
  }
}

static inline RtfCompletedCues *rtf_completed_cues_new(
    uint64_t length, uint32_t blocksize) {
  if (blocksize == 0 || length > SIZE_MAX) {
    return NULL;
  }
  const uint64_t seams = length == 0 ? 0 : (length - 1) / blocksize;
  if (seams > (SIZE_MAX - sizeof(RtfCompletedCues))
                  / sizeof(RtfCompletedCueKey) / 2
      || seams / 8 + (seams % 8 != 0) > SIZE_MAX - sizeof(RtfCompletedCues)
          - (size_t)(seams * 2) * sizeof(RtfCompletedCueKey)) {
    return NULL;
  }
  RtfCompletedCues *cues = calloc(1, sizeof(*cues));
  check_memory_allocation(cues, __LINE__, __FILE__, "RTF completed cue state");
  if (!cues) {
    return NULL;
  }
  cues->length = length;
  cues->blocksize = blocksize;
  cues->capacity = seams * 2;
  cues->parity_bytes = seams / 8 + (seams % 8 != 0);
  cues->collect_seam = 1;
  cues->stage = cues->capacity == 0
      ? RTF_COMPLETED_CUES_READY : RTF_COMPLETED_CUES_COLLECT;
  if (cues->capacity != 0) {
    cues->keys = calloc((size_t)cues->capacity, sizeof(*cues->keys));
    check_memory_allocation(cues->keys, __LINE__, __FILE__, "RTF completed cue keys");
    if (!cues->keys) {
      free(cues);
      return NULL;
    }
    cues->seam_parity = calloc((size_t)cues->parity_bytes, 1);
    check_memory_allocation(cues->seam_parity, __LINE__, __FILE__, "RTF cue seam parity");
    if (!cues->seam_parity) {
      free(cues->keys);
      free(cues);
      return NULL;
    }
  }
  return cues;
}

static inline RtfCompletedCues *rtf_completed_cues_init(
    uint64_t length, uint32_t blocksize) {
  return rtf_completed_cues_new(length, blocksize);
}

static inline bool rtf_completed_cues_ready(const RtfCompletedCues *cues) {
  return cues && cues->stage == RTF_COMPLETED_CUES_READY;
}

static inline bool rtf_completed_cues_step(
    RtfCompletedCues *cues, const uint8_t *data, uint64_t work_budget) {
  if (!cues || (!data && cues->length != 0)) {
    return false;
  }
  while (work_budget != 0 && !rtf_completed_cues_ready(cues)) {
    work_budget--;
    cues->steps++;
    RTF_COMPLETED_CUES_COUNT(units, 1);
    switch (cues->stage) {
      case RTF_COMPLETED_CUES_COLLECT: {
        if (cues->collect_seam > cues->capacity / 2) {
          cues->heap_cursor = cues->count / 2;
          cues->heap_end = cues->count;
          cues->stage = cues->count == 0
              ? RTF_COMPLETED_CUES_READY : RTF_COMPLETED_CUES_HEAPIFY;
          break;
        }
        const uint64_t boundary = cues->collect_seam * cues->blocksize;
        uint64_t right_length = cues->length - boundary;
        if (right_length > cues->blocksize) {
          right_length = cues->blocksize;
        }
        RtfCompletedCueKey prefix;
        RtfCompletedCueKey full;
        uint64_t slash = 0;
        if (rtf_completed_cues_derive(data, boundary, right_length,
                                      &prefix, &full, &slash)) {
          cues->keys[cues->count++] = prefix;
          if (full.kind != 0) {
            cues->keys[cues->count++] = full;
          }
        }
        cues->collect_seam++;
        break;
      }
      case RTF_COMPLETED_CUES_HEAPIFY:
        if (cues->heap_cursor == 0) {
          cues->stage = RTF_COMPLETED_CUES_SORT;
        }
        else {
          cues->heap_cursor--;
          rtf_completed_cues_sift(cues, cues->heap_cursor, cues->count);
        }
        break;
      case RTF_COMPLETED_CUES_SORT:
        if (cues->heap_end <= 1) {
          cues->stage = RTF_COMPLETED_CUES_DEDUP;
        }
        else {
          cues->heap_end--;
          const RtfCompletedCueKey temporary = cues->keys[0];
          cues->keys[0] = cues->keys[cues->heap_end];
          cues->keys[cues->heap_end] = temporary;
          rtf_completed_cues_sift(cues, 0, cues->heap_end);
        }
        break;
      case RTF_COMPLETED_CUES_DEDUP:
        if (cues->dedup_read == cues->count) {
          cues->count = cues->dedup_write;
          cues->stage = RTF_COMPLETED_CUES_SCAN;
        }
        else {
          if (cues->dedup_write == 0 || rtf_completed_cues_compare(
                  &cues->keys[cues->dedup_write - 1],
                  &cues->keys[cues->dedup_read]) != 0) {
            cues->keys[cues->dedup_write++] = cues->keys[cues->dedup_read];
          }
          cues->dedup_read++;
        }
        break;
      case RTF_COMPLETED_CUES_SCAN:
        if (cues->scan_offset == cues->length) {
          cues->stage = RTF_COMPLETED_CUES_READY;
          break;
        }
        if (cues->scan_offset != 0 && cues->scan_offset % cues->blocksize == 0
            && cues->in_word && cues->word_alpha
            && cues->word_length != 0 && cues->word_length < 64) {
          const uint64_t seam = cues->scan_offset / cues->blocksize - 1;
          cues->seam_parity[seam / 8] |= (uint8_t)(1u << (seam % 8));
        }
        RTF_COMPLETED_CUES_COUNT(scan_bytes, 1);
        if (!cues->in_word) {
          const uint8_t value = data[cues->scan_offset++];
          cues->slash_parity = value == '\\' && !cues->slash_parity;
          if (value == '\\' && cues->slash_parity
              && cues->scan_offset < cues->length
              && isalpha((unsigned char)data[cues->scan_offset])) {
            cues->word_start = cues->scan_offset;
            cues->word_length = 0;
            cues->word_alpha = true;
            cues->in_word = true;
          }
        }
        else {
          const uint8_t value = data[cues->scan_offset++];
          cues->word_length++;
          cues->word_alpha = cues->word_alpha && isalpha((unsigned char)value);
          cues->slash_parity = false;
          const bool has_next = cues->scan_offset < cues->length;
          const bool next_word = has_next
              && rtf_completed_cues_word_byte(data[cues->scan_offset]);
          if (cues->word_alpha && cues->word_length < 64 && has_next
              && isalpha((unsigned char)data[cues->scan_offset])) {
            rtf_completed_cues_match(cues, data, RTF_COMPLETED_CUE_PREFIX);
          }
          else if (has_next && !next_word) {
            rtf_completed_cues_match(cues, data, RTF_COMPLETED_CUE_FULL);
          }
          if (!next_word || cues->word_length == 64) {
            cues->in_word = false;
          }
        }
        break;
      case RTF_COMPLETED_CUES_READY:
        break;
      default:
        return false;
    }
  }
  return rtf_completed_cues_ready(cues);
}

static inline bool rtf_completed_cues_query(
    const RtfCompletedCues *cues, const uint8_t *data,
    uint64_t boundary, uint64_t right_length) {
  if (!rtf_completed_cues_ready(cues) || !data || cues->count == 0
      || cues->blocksize == 0 || boundary == 0
      || boundary >= cues->length || boundary % cues->blocksize != 0) {
    return false;
  }
  uint64_t expected_right = cues->length - boundary;
  if (expected_right > cues->blocksize) {
    expected_right = cues->blocksize;
  }
  if (right_length != expected_right) {
    return false;
  }
  const uint64_t seam = boundary / cues->blocksize - 1;
  if (!(cues->seam_parity[seam / 8] & (uint8_t)(1u << (seam % 8)))) {
    return false;
  }
  RtfCompletedCueKey prefix;
  RtfCompletedCueKey full;
  uint64_t slash = 0;
  if (!rtf_completed_cues_derive(data, boundary, right_length,
                                &prefix, &full, &slash)) {
    return false;
  }
  if (full.kind != 0) {
    const uint64_t found = rtf_completed_cues_find(
        cues, full.word, full.length, full.kind);
    if (found != UINT64_MAX && cues->keys[found].earliest <= slash) {
      return false;
    }
  }
  const uint64_t found = rtf_completed_cues_find(
      cues, prefix.word, prefix.length, prefix.kind);
  return found != UINT64_MAX && cues->keys[found].earliest < slash;
}

static inline RtfCompletedCues *rtf_completed_cues_clone(
    const RtfCompletedCues *cues) {
  if (!cues) {
    return NULL;
  }
  RtfCompletedCues *copy = malloc(sizeof(*copy));
  check_memory_allocation(copy, __LINE__, __FILE__, "RTF cloned cue state");
  if (!copy) {
    return NULL;
  }
  *copy = *cues;
  copy->keys = NULL;
  copy->seam_parity = NULL;
  if (copy->capacity != 0) {
    copy->keys = malloc((size_t)copy->capacity * sizeof(*copy->keys));
    check_memory_allocation(copy->keys, __LINE__, __FILE__, "RTF cloned cue keys");
    if (!copy->keys) {
      free(copy);
      return NULL;
    }
    memcpy(copy->keys, cues->keys, (size_t)copy->capacity * sizeof(*copy->keys));
    copy->seam_parity = malloc((size_t)copy->parity_bytes);
    check_memory_allocation(copy->seam_parity, __LINE__, __FILE__, "RTF cloned seam parity");
    if (!copy->seam_parity) {
      free(copy->keys);
      free(copy);
      return NULL;
    }
    memcpy(copy->seam_parity, cues->seam_parity, (size_t)copy->parity_bytes);
  }
  return copy;
}

static inline void rtf_completed_cues_free(RtfCompletedCues *cues) {
  if (cues) {
    free(cues->keys);
    free(cues->seam_parity);
    free(cues);
  }
}

static inline size_t rtf_completed_cues_size(const RtfCompletedCues *cues) {
  return cues ? sizeof(*cues) + (size_t)cues->capacity * sizeof(*cues->keys)
      + (size_t)cues->parity_bytes : 0;
}

static inline bool rtf_completed_cues_scalars_valid(const RtfCompletedCues *cues) {
  if (!cues || cues->blocksize == 0 || cues->blocksize > UINT32_MAX
      || cues->length > SIZE_MAX || (unsigned)cues->stage > RTF_COMPLETED_CUES_READY) {
    return false;
  }
  const uint64_t seams = cues->length == 0 ? 0
      : (cues->length - 1) / cues->blocksize;
  if (seams > (SIZE_MAX - sizeof(*cues)) / sizeof(*cues->keys) / 2
      || cues->capacity != seams * 2 || cues->count > cues->capacity
      || cues->parity_bytes != seams / 8 + (seams % 8 != 0)
      || cues->parity_bytes > SIZE_MAX - sizeof(*cues)
                                 - (size_t)cues->capacity * sizeof(*cues->keys)
      || cues->collect_seam == 0 || cues->collect_seam > seams + 1
      || cues->heap_cursor > cues->capacity / 2
      || cues->heap_end > cues->capacity
      || cues->dedup_read > cues->capacity
      || cues->dedup_write > cues->dedup_read
      || cues->scan_offset > cues->length || cues->word_start > cues->scan_offset
      || cues->word_length > 64) {
    return false;
  }
  if (cues->stage == RTF_COMPLETED_CUES_COLLECT) {
    if (cues->count > 2 * (cues->collect_seam - 1)
        || cues->heap_cursor != 0 || cues->heap_end != 0) {
      return false;
    }
  }
  else if (cues->collect_seam != seams + 1) {
    return false;
  }
  if (cues->stage <= RTF_COMPLETED_CUES_DEDUP
      && (cues->heap_end > cues->count || cues->dedup_read > cues->count)) {
    return false;
  }
  if (cues->stage < RTF_COMPLETED_CUES_SCAN
      && (cues->scan_offset != 0 || cues->word_start != 0
          || cues->word_length != 0 || cues->in_word
          || cues->slash_parity || cues->word_alpha)) {
    return false;
  }
  if (cues->stage < RTF_COMPLETED_CUES_DEDUP
      && (cues->dedup_read != 0 || cues->dedup_write != 0)) {
    return false;
  }
  if (cues->stage >= RTF_COMPLETED_CUES_SCAN && cues->count != 0
      && cues->dedup_write != cues->count) {
    return false;
  }
  if ((cues->stage == RTF_COMPLETED_CUES_SCAN && cues->count == 0)
      || (cues->stage == RTF_COMPLETED_CUES_READY && cues->count != 0
          && cues->scan_offset != cues->length)) {
    return false;
  }
  if (cues->in_word && (cues->stage != RTF_COMPLETED_CUES_SCAN
      || cues->word_start == 0 || cues->word_length >= 64
      || cues->word_start > UINT64_MAX - cues->word_length
      || cues->word_start + cues->word_length != cues->scan_offset
      || cues->scan_offset >= cues->length)) {
    return false;
  }
  return true;
}

static inline bool rtf_completed_cues_keys_valid(const RtfCompletedCues *cues) {
  if (cues->capacity != 0 && (!cues->keys || !cues->seam_parity)) {
    return false;
  }
  for (uint64_t index = 0; index < cues->capacity; index++) {
    const RtfCompletedCueKey *key = &cues->keys[index];
    if (key->kind == 0) {
      if (index < cues->count || key->length != 0 || key->earliest != 0) {
        return false;
      }
    }
    else {
      if (key->length == 0 || key->length > 64
          || (key->kind != RTF_COMPLETED_CUE_PREFIX
              && key->kind != RTF_COMPLETED_CUE_FULL)
          || (key->earliest != UINT64_MAX
              && (key->earliest >= cues->length
                  || key->earliest < (uint64_t)key->length + 1
                  || key->earliest > cues->scan_offset))) {
        return false;
      }
      if (key->kind == RTF_COMPLETED_CUE_PREFIX) {
        if (key->length >= 64) {
          return false;
        }
        for (uint64_t offset = 0; offset < key->length; offset++) {
          if (!isalpha((unsigned char)key->word[offset])) {
            return false;
          }
        }
      }
      else if (!rtf_completed_cues_full_word(key->word, key->length)) {
        return false;
      }
      if (cues->stage < RTF_COMPLETED_CUES_SCAN && key->earliest != UINT64_MAX) {
        return false;
      }
    }
    for (uint64_t offset = key->length; offset < 64; offset++) {
      if (key->word[offset] != 0) {
        return false;
      }
    }
    if (cues->stage >= RTF_COMPLETED_CUES_SCAN && index != 0
        && index < cues->count
        && rtf_completed_cues_compare(&cues->keys[index - 1], key) >= 0) {
      return false;
    }
  }
  for (uint64_t byte = 0; byte < cues->parity_bytes; byte++) {
    uint8_t allowed = 0;
    for (unsigned bit = 0; bit < 8; bit++) {
      const uint64_t seam = byte * 8 + bit + 1;
      if (cues->stage >= RTF_COMPLETED_CUES_SCAN && seam <= cues->capacity / 2
          && seam * cues->blocksize < cues->scan_offset) {
        allowed |= (uint8_t)(1u << bit);
      }
    }
    if (cues->seam_parity[byte] & (uint8_t)~allowed) {
      return false;
    }
  }
  return true;
}

static inline bool rtf_completed_cues_put_u64(FILE *stream, uint64_t value) {
  uint8_t bytes[8];
  for (unsigned index = 0; index < 8; index++) {
    bytes[index] = (uint8_t)(value >> (index * 8));
  }
  return fwrite(bytes, sizeof(bytes), 1, stream) == 1;
}

static inline bool rtf_completed_cues_get_u64(FILE *stream, uint64_t *value) {
  uint8_t bytes[8];
  if (fread(bytes, sizeof(bytes), 1, stream) != 1) {
    return false;
  }
  *value = 0;
  for (unsigned index = 0; index < 8; index++) {
    *value |= (uint64_t)bytes[index] << (index * 8);
  }
  return true;
}

static inline bool rtf_completed_cues_write(
    const RtfCompletedCues *cues, FILE *stream) {
  if (!stream || !rtf_completed_cues_scalars_valid(cues)
      || !rtf_completed_cues_keys_valid(cues)) {
    return false;
  }
  const uint64_t fields[] = {
    cues->length, cues->blocksize, cues->capacity, cues->count,
    cues->collect_seam, cues->heap_cursor, cues->heap_end,
    cues->dedup_read, cues->dedup_write, cues->scan_offset,
    cues->word_start, cues->word_length, cues->steps, cues->stage,
    cues->slash_parity, cues->word_alpha, cues->in_word, cues->parity_bytes
  };
  if (fwrite("RTFCUE02", 8, 1, stream) != 1) {
    return false;
  }
  for (size_t index = 0; index < sizeof(fields) / sizeof(fields[0]); index++) {
    if (!rtf_completed_cues_put_u64(stream, fields[index])) {
      return false;
    }
  }
  for (uint64_t index = 0; index < cues->capacity; index++) {
    const RtfCompletedCueKey *key = &cues->keys[index];
    const uint8_t descriptor[8] = {key->length, key->kind, 0, 0, 0, 0, 0, 0};
    if (fwrite(key->word, 64, 1, stream) != 1
        || fwrite(descriptor, sizeof(descriptor), 1, stream) != 1
        || !rtf_completed_cues_put_u64(stream, key->earliest)) {
      return false;
    }
  }
  return cues->parity_bytes == 0
      || fwrite(cues->seam_parity, (size_t)cues->parity_bytes, 1, stream) == 1;
}

static inline bool rtf_completed_cues_read(RtfCompletedCues **cues, FILE *stream) {
  if (!cues || !stream) {
    return false;
  }
  uint8_t magic[8];
  uint64_t fields[18];
  if (fread(magic, sizeof(magic), 1, stream) != 1
      || memcmp(magic, "RTFCUE02", 8) != 0) {
    return false;
  }
  for (size_t index = 0; index < sizeof(fields) / sizeof(fields[0]); index++) {
    if (!rtf_completed_cues_get_u64(stream, &fields[index])) {
      return false;
    }
  }
  if (fields[13] > RTF_COMPLETED_CUES_READY
      || fields[14] > 1 || fields[15] > 1 || fields[16] > 1) {
    return false;
  }
  RtfCompletedCues decoded = {
    .length = fields[0], .blocksize = fields[1], .capacity = fields[2],
    .count = fields[3], .collect_seam = fields[4], .heap_cursor = fields[5],
    .heap_end = fields[6], .dedup_read = fields[7], .dedup_write = fields[8],
    .scan_offset = fields[9], .word_start = fields[10], .word_length = fields[11],
    .steps = fields[12], .stage = (RtfCompletedCueStage)fields[13],
    .slash_parity = fields[14] != 0, .word_alpha = fields[15] != 0,
    .in_word = fields[16] != 0, .parity_bytes = fields[17]
  };
  if (!rtf_completed_cues_scalars_valid(&decoded)
      || sizeof(RtfCompletedCueKey) > 80
      || decoded.capacity > (UINT64_MAX - decoded.parity_bytes) / 80) {
    return false;
  }
  /* Do not allocate from a corrupt capacity before checking the actual record
   * space. The parent may have more records after this one, so seek back.
   */
  const long position = ftell(stream);
  if (position < 0 || fseek(stream, 0, SEEK_END) != 0) {
    return false;
  }
  const long end = ftell(stream);
  if (fseek(stream, position, SEEK_SET) != 0 || end < position
      || decoded.capacity * 80 + decoded.parity_bytes > (uint64_t)(end - position)) {
    return false;
  }
  RtfCompletedCues *restored = malloc(sizeof(*restored));
  check_memory_allocation(restored, __LINE__, __FILE__, "RTF restored cue state");
  if (!restored) {
    return false;
  }
  *restored = decoded;
  if (restored->capacity != 0) {
    restored->keys = calloc((size_t)restored->capacity, sizeof(*restored->keys));
    check_memory_allocation(restored->keys, __LINE__, __FILE__, "RTF restored cue keys");
    if (!restored->keys) {
      free(restored);
      return false;
    }
    restored->seam_parity = calloc((size_t)restored->parity_bytes, 1);
    check_memory_allocation(restored->seam_parity, __LINE__, __FILE__, "RTF restored seam parity");
    if (!restored->seam_parity) {
      rtf_completed_cues_free(restored);
      return false;
    }
  }
  for (uint64_t index = 0; index < restored->capacity; index++) {
    RtfCompletedCueKey *key = &restored->keys[index];
    uint8_t descriptor[8];
    if (fread(key->word, 64, 1, stream) != 1
        || fread(descriptor, sizeof(descriptor), 1, stream) != 1
        || !rtf_completed_cues_get_u64(stream, &key->earliest)) {
      rtf_completed_cues_free(restored);
      return false;
    }
    key->length = descriptor[0];
    key->kind = descriptor[1];
    for (unsigned byte = 2; byte < 8; byte++) {
      if (descriptor[byte] != 0) {
        rtf_completed_cues_free(restored);
        return false;
      }
    }
  }
  if ((restored->parity_bytes != 0
          && fread(restored->seam_parity, (size_t)restored->parity_bytes, 1, stream) != 1)
      || !rtf_completed_cues_keys_valid(restored)) {
    rtf_completed_cues_free(restored);
    return false;
  }
  rtf_completed_cues_free(*cues);
  *cues = restored;
  return true;
}

#endif
// RTF_COMPLETED_CUE_INDEX_END

typedef struct {
  RtfSearchProgress progress;
  RtfInsertionProgress *insertion;
  RtfCompletedCues *completed;
  bool block_scan_exhausted;
  RtfZipRepair *repair;
  // UINT64_MAX means an older checkpoint did not preserve byte extents.
  uint64_t complete_bytes;
  // Latched only at fresh cue admission; pending wrappers need not replay.
  bool completed_child;
} RtfCarveState;

static inline int rtf_zip_repair_inspect(const uint8_t *encoded,
    uint64_t length, bool strict, uint64_t *lower, uint64_t *upper);
static inline uint64_t rtf_zip_repair_extent(const uint8_t *data, uint64_t length);
static inline void rtf_zip_repair_capture(CarveInfo *candidate);
static inline bool rtf_zip_repair_search(ThreadWork *work, CarveInfo **candidate,
    uuid_string_t uuidp, uuid_string_t uuidc);
static inline bool rtf_zip_repair_checkpoint(ThreadWork *work,
    CarveInfo *candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    RtfCarveState *inner, RtfCarveState *owner, BlockVector *original);
static inline bool rtf_zip_repair_valid(const RtfZipRepair *repair);
static inline RtfZipRepair *rtf_zip_repair_clone(const RtfZipRepair *repair);
static inline void rtf_zip_repair_free(RtfZipRepair *repair);
static inline bool rtf_zip_repair_write(const RtfZipRepair *repair, FILE *fp);
static inline bool rtf_zip_repair_read(RtfZipRepair **repair, FILE *fp);
static inline void rtf_search_store(CarveInfo *candidate, RtfCarveState *state);

static inline bool rtf_reassembly_completed_search(
    ThreadWork *work, CarveInfo **candidate, bool following_relocated_run,
    uuid_string_t uuidp, uuid_string_t uuidc);
static inline bool rtf_serialize_carve_state(void **state, FILE *fp, StateSerialization mode);
static inline void *rtf_clone_carve_state(const void *state);
static inline void rtf_free_carve_state(void **state);
static inline size_t rtf_sizeof_carve_state(const void *state);
static inline void rtf_print_carve_state(const void *state);
static inline RtfCarveState *rtf_search_load(CarveInfo *candidate);
static inline void rtf_search_save(CarveInfo *candidate, RtfCarveState *state);
static inline bool rtf_reassembly_insert_search(ThreadWork *work,
    CarveInfo **candidate, uint64_t gap_slot, bool *extended,
    uuid_string_t uuidp, uuid_string_t uuidc, RtfCarveState *state,
    RtfCarveState *repair_owner, BlockVector *original,
    bool completed_child);
static inline bool rtf_reassembly_write_inserted_at_stage(
    ThreadWork *work, CarveInfo **candidate, uint64_t gap_slot,
    bool *extended, bool following_relocated_run,
    uuid_string_t uuidp, uuid_string_t uuidc, bool block_scan_exhausted);

static inline bool rtf_ascii_hex(uint8_t value);
static inline bool rtf_control_name_equals(const uint8_t *name,
                                           uint64_t length,
                                           const char *expected);
static inline uint32_t rtf_read_le32(const uint8_t *data);
static inline uint16_t rtf_read_le16(const uint8_t *data);
static inline uint32_t rtf_read_be32(const uint8_t *data);
static inline bool rtf_decode_hex(const uint8_t *encoded,
                                  uint64_t encoded_length,
                                  uint8_t **decoded,
                                  uint64_t *decoded_length,
                                  uint64_t *failure_offset);
static inline uint64_t rtf_hex_encoded_offset(const uint8_t *encoded,
                                              uint64_t encoded_length,
                                              uint64_t decoded_offset);
static inline RtfEmbeddedValidation rtf_validate_emf(
    const uint8_t *data, uint64_t declared_length,
    uint64_t available_length, uint64_t *failure_offset);
static inline RtfEmbeddedValidation rtf_validate_png(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset);
static inline RtfEmbeddedValidation rtf_validate_jpeg(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset);
static inline RtfEmbeddedValidation rtf_validate_wmf(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset);
static inline RtfEmbeddedValidation rtf_validate_ole1(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset);
static inline RtfEmbeddedValidation rtf_validate_hex_picture(
    const uint8_t *encoded, uint64_t encoded_length,
    RtfPictureKind kind, uint64_t *failure_offset);
static inline RtfEmbeddedValidation rtf_validate_hex_object(
    const uint8_t *encoded, uint64_t encoded_length,
    uint64_t *failure_offset);
static inline RtfEmbeddedValidation rtf_validate_hex_zip(
    const uint8_t *encoded, uint64_t encoded_length,
    uint64_t *failure_offset);
static inline void rtf_file_validate_core(
    char *data, uint64_t length, bool *validates,
    uint64_t *validates_to, bool *promising,
    uint32_t needleidx, uint32_t blocksize,
    void *carvehashkey, RtfValidationSummary *summary);
static inline void rtf_file_validate(char *data, uint64_t length,
                                     bool *validates,
                                     uint64_t *validates_to,
                                     bool *promising,
                                     uint32_t needleidx,
                                     uint32_t blocksize,
                                     void *carvehashkey);
static inline void rtf_write_terminal_extent_alternative(
    CarveInfo **candidate, uint64_t complete_length);
static inline void rtf_candidate_validate(CarveInfo *candidate,
                                          bool *validates,
                                          uint64_t *validates_to,
                                          bool *promising);
static inline char *rtf_footer_discovery(char *base, uint64_t offset,
                                         uint64_t remaining,
                                         char **matchpos,
                                         uint32_t *matchlen,
                                         uint32_t blocksize);
static inline uint32_t rtf_block_validate(
    char *data, uint64_t length, BlockValidationDecision *decision,
    uint64_t *validates_to, uint32_t needleidx, uint32_t blocksize,
    void *blockhashkey);
static inline bool rtf_candidate_is_contiguous(const CarveInfo *candidate);
static inline uint32_t rtf_reassembly_byte_class(uint8_t value);
static inline bool rtf_reassembly_hex_window(const uint8_t *data,
                                              uint64_t length,
                                              bool trailing);
static inline bool rtf_reassembly_split_hex_escape(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length);
static inline bool rtf_reassembly_split_repeated_control_word(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length);
static inline bool rtf_reassembly_split_control_alternative(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length);
static inline uint64_t rtf_reassembly_boundary_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length);
static inline uint64_t rtf_reassembly_prefix_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length);
static inline uint64_t rtf_reassembly_seam_cost(
    BlockVector *blockvector, int64_t apparent);
static inline bool rtf_reassembly_choice_better(
    const RtfReassemblyChoice *candidate,
    const RtfReassemblyChoice *current,
    RtfReassemblyRanking ranking);
static inline void rtf_reassembly_retain_choice(
    RtfReassemblyChoice *choices, uint64_t *choice_count, uint64_t limit,
    const RtfReassemblyChoice *choice, RtfReassemblyRanking ranking);
static inline void rtf_reassembly_append_unique_choice(
    RtfReassemblyChoice *choices, uint64_t *choice_count,
    uint64_t capacity, const RtfReassemblyChoice *choice);
static inline uint64_t
rtf_reassembly_write_terminal_context(CarveInfo **candidate, BlockVector *parent,
    uint64_t gap_slot, const int64_t *suffix, uint64_t suffix_count,
    const RtfReassemblyChoice *choices, uint64_t choice_count,
    uint64_t capacity, uint64_t *bytes, bool actual_budget, uint64_t *offered,
    bool structure_proof);
struct ResidualStats;
static inline bool rtf_structure_member(const uint8_t *data,
    const ZipEntry *entry);
static inline bool rtf_structure_theme_check(const uint8_t *data,
    uint64_t length, uint64_t inserted_end, uint64_t prefix_end,
    uint64_t *work, bool verify);
static inline bool rtf_structure_theme_bounds(const uint8_t *data,
    uint64_t length, uint64_t inserted_end, uint64_t prefix_end, uint64_t *work);
static inline bool rtf_structure_theme_verify(const uint8_t *data, uint64_t length);
static inline uint64_t rtf_structure_font_gap(const uint8_t *data,
    uint64_t length, uint32_t blocksize, struct ResidualStats *stats,
    const uint8_t *insert, uint64_t insert_length);
static inline bool rtf_structure_font_witness(const uint8_t *data,
    uint64_t length, uint32_t blocksize, uint64_t gap,
    const uint8_t *insert, uint64_t insert_length);

static inline uint64_t
rtf_reassembly_write_terminal_continuations(CarveInfo **candidate,
    BlockVector *parent, uint64_t gap_slot, const int64_t *suffix,
    uint64_t suffix_count, const RtfReassemblyChoice *choices,
    uint64_t choice_count, uint64_t capacity);
static inline uint64_t
rtf_reassembly_write_adjacent_swap(CarveInfo **candidate, BlockVector *parent,
    uint64_t gap_slot, uint64_t capacity);
static inline bool
rtf_reassembly_completed_local_cue(const uint8_t *data, uint64_t materialized,
    uint64_t extent, uint32_t blocksize, uint64_t gap, uint64_t *work);
static inline uint64_t
rtf_reassembly_write_earlier_local(CarveInfo **candidate, BlockVector *parent,
    uint64_t gap_slot, uint64_t capacity);
static inline uint64_t
rtf_reassembly_write_completed_context_pass(CarveInfo **candidate,
    BlockVector *parent, uint64_t gap_slot, const int64_t *suffix,
    uint64_t suffix_count, const RtfReassemblyChoice *choices,
    uint64_t choice_count, uint64_t capacity, uint64_t *bytes,
    bool actual_budget, uint64_t *offered);
static inline uint64_t
rtf_reassembly_write_completed_context(CarveInfo **candidate, BlockVector *parent,
    uint64_t gap_slot, const int64_t *suffix, uint64_t suffix_count,
    const RtfReassemblyChoice *choices, uint64_t choice_count);
static inline bool
rtf_reassembly_byte_progress(uint64_t partial_blocks, uint64_t complete_bytes,
    uint64_t blocksize);
static inline bool
rtf_completed_tail_group_cue(const uint8_t *data, uint64_t length,
    uint64_t boundary, const uint8_t *physical, uint64_t physical_length);
static inline bool
rtf_byte_state_valid(const RtfCarveState *saved, bool insertion);
static inline uint64_t rtf_reassembly_bridge_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *middle, uint64_t middle_length,
    const uint8_t *right, uint64_t right_length);
static inline uint64_t rtf_reassembly_hex_bridge_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *middle, uint64_t middle_length,
    const uint8_t *right, uint64_t right_length);
static inline bool rtf_reassembly_suffix_consumes_block(
    const CarveInfo *candidate, uint64_t gap_slot,
    const int64_t *suffix, uint64_t suffix_count,
    int64_t apparent);
static inline bool rtf_reassembly_explore_partial(
    ThreadWork *work, CarveInfo **candidate,
    BlockVector *partial, uuid_string_t uuidp,
    uuid_string_t uuidc);
static inline bool rtf_reassembly_write_adjacent_hypothesis(
    CarveInfo **candidate, BlockVector *partial);
static inline bool rtf_reassembly_write_composed_hypothesis(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    int64_t inserted_apparent, const int64_t *suffix,
    uint64_t suffix_count, uint64_t skipped_suffix,
    uint8_t *trial_data, uint64_t trial_length);
static inline bool rtf_reassembly_write_inserted_hypotheses(
    ThreadWork *work, CarveInfo **candidate, uint64_t gap_slot,
    bool *extended, bool following_relocated_run,
    uuid_string_t uuidp, uuid_string_t uuidc);
static inline void rtf_reassembly(ThreadWork *work,
                                  CarveInfo **candidate,
                                  uuid_string_t uuidp,
                                  uuid_string_t uuidc);

// Test one ASCII hexadecimal digit.
//
static inline bool rtf_ascii_hex(uint8_t value) {

  return (value >= '0' && value <= '9')
         || (value >= 'a' && value <= 'f')
         || (value >= 'A' && value <= 'F');
}

// Compare a parsed ASCII control-word name without allocating a temporary
// string.
//
static inline bool rtf_control_name_equals(const uint8_t *name,
                                           uint64_t length,
                                           const char *expected) {

  return name && expected && strlen(expected) == length
         && memcmp(name, expected, (size_t)length) == 0;
}

// Read a little-endian 32-bit value without alignment assumptions.
//
static inline uint32_t rtf_read_le32(const uint8_t *data) {

  return (uint32_t)data[0]
         | ((uint32_t)data[1] << 8)
         | ((uint32_t)data[2] << 16)
         | ((uint32_t)data[3] << 24);
}

static inline uint16_t rtf_read_le16(const uint8_t *data) {

  return (uint16_t)((uint16_t)data[0] | ((uint16_t)data[1] << 8));
}

static inline uint32_t rtf_read_be32(const uint8_t *data) {

  return ((uint32_t)data[0] << 24)
         | ((uint32_t)data[1] << 16)
         | ((uint32_t)data[2] << 8)
         | (uint32_t)data[3];
}

// Decode the hexadecimal representation used by RTF picture and object
// destinations. Whitespace may separate encoded bytes, but no other text is
// permitted once the payload begins.
//
static inline bool rtf_decode_hex(const uint8_t *encoded,
                                  uint64_t encoded_length,
                                  uint8_t **decoded,
                                  uint64_t *decoded_length,
                                  uint64_t *failure_offset) {

  if (!encoded || !decoded || !decoded_length || !failure_offset) {
    return false;
  }
  *decoded = NULL;
  *decoded_length = 0;
  *failure_offset = 0;

  uint64_t digits = 0;

  for (uint64_t offset = 0; offset < encoded_length; offset++) {
    const uint8_t value = encoded[offset];

    if (rtf_ascii_hex(value)) {
      digits++;
    }
    else if (value != ' ' && value != '\t'
             && value != '\r' && value != '\n') {
      *failure_offset = offset;
      return false;
    }
  }
  if (digits == 0 || (digits & 1) != 0 || digits / 2 > SIZE_MAX) {
    *failure_offset = encoded_length == 0 ? 0 : encoded_length - 1;
    return false;
  }

  const uint64_t output_length = digits / 2;
  uint8_t *output = (uint8_t *)malloc((size_t)output_length);

  check_memory_allocation(output, __LINE__, __FILE__,
                          "decoded RTF hexadecimal payload");
  uint64_t output_offset = 0;
  uint8_t high = 0;
  bool have_high = false;

  for (uint64_t offset = 0; offset < encoded_length; offset++) {
    const uint8_t value = encoded[offset];

    if (!rtf_ascii_hex(value)) {
      continue;
    }
    uint8_t nibble;

    if (value >= '0' && value <= '9') {
      nibble = (uint8_t)(value - '0');
    }
    else if (value >= 'a' && value <= 'f') {
      nibble = (uint8_t)(value - 'a' + 10);
    }
    else {
      nibble = (uint8_t)(value - 'A' + 10);
    }

    if (!have_high) {
      high = nibble;
      have_high = true;
    }
    else {
      output[output_offset++] = (uint8_t)((high << 4) | nibble);
      have_high = false;
    }
  }
  *decoded = output;
  *decoded_length = output_length;
  return true;
}

// Map a decoded-byte failure back to the first source character for that byte.
//
static inline uint64_t rtf_hex_encoded_offset(const uint8_t *encoded,
                                              uint64_t encoded_length,
                                              uint64_t decoded_offset) {

  if (!encoded || encoded_length == 0) {
    return 0;
  }
  const uint64_t target_digit = decoded_offset > UINT64_MAX / 2
      ? UINT64_MAX : decoded_offset * 2;
  uint64_t digits = 0;

  for (uint64_t offset = 0; offset < encoded_length; offset++) {
    if (!rtf_ascii_hex(encoded[offset])) {
      continue;
    }
    if (digits == target_digit) {
      return offset;
    }
    digits++;
  }
  return encoded_length - 1;
}

// Validate a complete or partial Enhanced Metafile embedded by an RTF \bin
// control word. The first invalid record offset identifies the block that must
// be reconsidered during fragmented recovery.
//
static inline RtfEmbeddedValidation rtf_validate_emf(
    const uint8_t *data, uint64_t declared_length,
    uint64_t available_length, uint64_t *failure_offset) {

  if (failure_offset) {
    *failure_offset = 0;
  }
  if (!data || !failure_offset || declared_length < 88) {
    return RTF_EMBEDDED_INVALID;
  }
  const uint64_t usable_length = available_length < declared_length
      ? available_length : declared_length;

  if (usable_length < 8) {
    return RTF_EMBEDDED_INCOMPLETE;
  }
  const uint32_t first_type = rtf_read_le32(data);
  const uint32_t header_size = rtf_read_le32(data + 4);

  if (first_type != 1 || header_size < 88 || (header_size & 3) != 0
      || header_size > declared_length) {
    return RTF_EMBEDDED_INVALID;
  }
  if (usable_length < 56) {
    return RTF_EMBEDDED_INCOMPLETE;
  }
  const uint32_t signature = rtf_read_le32(data + 40);
  const uint32_t file_size = rtf_read_le32(data + 48);

  if (signature != UINT32_C(0x464d4520)
      || file_size != declared_length) {
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t offset = 0;
  uint32_t last_type = 0;

  while (offset < declared_length) {
    if (declared_length - offset < 8) {
      *failure_offset = offset;
      return RTF_EMBEDDED_INVALID;
    }
    if (offset > usable_length || usable_length - offset < 8) {
      return RTF_EMBEDDED_INCOMPLETE;
    }
    const uint32_t type = rtf_read_le32(data + offset);
    const uint32_t record_size = rtf_read_le32(data + offset + 4);

    if (record_size < 8 || (record_size & 3) != 0
        || record_size > declared_length - offset) {
      *failure_offset = offset;
      return RTF_EMBEDDED_INVALID;
    }
    if (record_size > usable_length - offset) {
      return RTF_EMBEDDED_INCOMPLETE;
    }
    last_type = type;
    offset += record_size;
  }
  if (available_length < declared_length) {
    return RTF_EMBEDDED_INCOMPLETE;
  }
  if (last_type != 14) {
    *failure_offset = offset == 0 ? 0 : offset - 1;
    return RTF_EMBEDDED_INVALID;
  }
  return RTF_EMBEDDED_COMPLETE;
}

// Validate PNG framing and every chunk CRC.
//
static inline RtfEmbeddedValidation rtf_validate_png(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset) {

  static const uint8_t signature[8] = {
      0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'
  };

  if (failure_offset) {
    *failure_offset = 0;
  }
  if (!data || !failure_offset || length < sizeof(signature)
      || memcmp(data, signature, sizeof(signature)) != 0) {
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t offset = sizeof(signature);
  bool saw_ihdr = false;

  while (offset < length) {
    const uint64_t chunk_offset = offset;

    if (length - offset < 12) {
      *failure_offset = offset;
      return RTF_EMBEDDED_INVALID;
    }
    const uint32_t chunk_length = rtf_read_be32(data + offset);

    if ((uint64_t)chunk_length > length - offset - 12) {
      *failure_offset = offset;
      return RTF_EMBEDDED_INVALID;
    }
    const uint8_t *type = data + offset + 4;
    const uint8_t *payload = data + offset + 8;
    const uint32_t stored_crc = rtf_read_be32(payload + chunk_length);
    uLong calculated_crc = crc32(0L, Z_NULL, 0);

    calculated_crc = crc32(calculated_crc, type, 4);
    calculated_crc = crc32(calculated_crc, payload, chunk_length);
    if ((uint32_t)calculated_crc != stored_crc) {
      *failure_offset = chunk_offset;
      return RTF_EMBEDDED_INVALID;
    }
    if (!saw_ihdr) {
      if (chunk_length != 13 || memcmp(type, "IHDR", 4) != 0
          || rtf_read_be32(payload) == 0
          || rtf_read_be32(payload + 4) == 0) {
        *failure_offset = chunk_offset;
        return RTF_EMBEDDED_INVALID;
      }
      saw_ihdr = true;
    }
    offset += 12 + (uint64_t)chunk_length;
    if (memcmp(type, "IEND", 4) == 0) {
      if (chunk_length != 0 || offset != length) {
        *failure_offset = chunk_offset;
        return RTF_EMBEDDED_INVALID;
      }
      return RTF_EMBEDDED_COMPLETE;
    }
  }
  *failure_offset = length == 0 ? 0 : length - 1;
  return RTF_EMBEDDED_INVALID;
}

// Validate JPEG marker framing, segment extents, entropy escaping, and EOI.
//
static inline RtfEmbeddedValidation rtf_validate_jpeg(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset) {

  if (failure_offset) {
    *failure_offset = 0;
  }
  if (!data || !failure_offset || length < 4
      || data[0] != 0xff || data[1] != 0xd8) {
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t offset = 2;
  bool in_scan = false;

  while (offset < length) {
    if (in_scan) {
      if (data[offset++] != 0xff) {
        continue;
      }
      const uint64_t marker_offset = offset - 1;

      while (offset < length && data[offset] == 0xff) {
        offset++;
      }
      if (offset >= length) {
        *failure_offset = marker_offset;
        return RTF_EMBEDDED_INVALID;
      }
      const uint8_t marker = data[offset++];

      if (marker == 0x00 || (marker >= 0xd0 && marker <= 0xd7)) {
        continue;
      }
      if (marker == 0xd9) {
        if (offset != length) {
          *failure_offset = marker_offset;
          return RTF_EMBEDDED_INVALID;
        }
        return RTF_EMBEDDED_COMPLETE;
      }
      in_scan = false;
      offset = marker_offset;
      continue;
    }

    const uint64_t marker_offset = offset;

    if (data[offset++] != 0xff) {
      *failure_offset = marker_offset;
      return RTF_EMBEDDED_INVALID;
    }
    while (offset < length && data[offset] == 0xff) {
      offset++;
    }
    if (offset >= length) {
      *failure_offset = marker_offset;
      return RTF_EMBEDDED_INVALID;
    }
    const uint8_t marker = data[offset++];

    if (marker == 0xd9) {
      if (offset != length) {
        *failure_offset = marker_offset;
        return RTF_EMBEDDED_INVALID;
      }
      return RTF_EMBEDDED_COMPLETE;
    }
    if (marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }
    if (marker == 0x00 || marker == 0xd8 || length - offset < 2) {
      *failure_offset = marker_offset;
      return RTF_EMBEDDED_INVALID;
    }
    const uint16_t segment_length = (uint16_t)(
        ((uint16_t)data[offset] << 8) | data[offset + 1]);

    if (segment_length < 2 || segment_length > length - offset) {
      *failure_offset = marker_offset;
      return RTF_EMBEDDED_INVALID;
    }
    offset += segment_length;
    if (marker == 0xda) {
      in_scan = true;
    }
  }
  *failure_offset = length - 1;
  return RTF_EMBEDDED_INVALID;
}

// Validate placeable and ordinary Windows Metafile record framing.
//
static inline RtfEmbeddedValidation rtf_validate_wmf(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset) {

  if (failure_offset) {
    *failure_offset = 0;
  }
  if (!data || !failure_offset) {
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t base = 0;

  if (length >= 22 && rtf_read_le32(data) == UINT32_C(0x9ac6cdd7)) {
    base = 22;
  }
  if (length - base < 18) {
    return RTF_EMBEDDED_INVALID;
  }
  const uint16_t type = rtf_read_le16(data + base);
  const uint16_t header_words = rtf_read_le16(data + base + 2);
  const uint16_t version = rtf_read_le16(data + base + 4);
  const uint32_t file_words = rtf_read_le32(data + base + 6);
  const uint32_t maximum_record = rtf_read_le32(data + base + 12);
  const uint64_t file_size = (uint64_t)file_words * 2;

  if ((type != 1 && type != 2) || header_words != 9
      || (version != UINT16_C(0x0100)
          && version != UINT16_C(0x0300))
      || file_size < 18 || file_size > length - base
      || maximum_record < 3 || maximum_record > file_words) {
    *failure_offset = base;
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t offset = 18;

  while (offset < file_size) {
    if (file_size - offset < 6) {
      *failure_offset = base + offset;
      return RTF_EMBEDDED_INVALID;
    }
    const uint32_t record_words = rtf_read_le32(data + base + offset);
    const uint16_t function = rtf_read_le16(data + base + offset + 4);
    const uint64_t record_size = (uint64_t)record_words * 2;

    if (record_words < 3 || record_size > file_size - offset) {
      *failure_offset = base + offset;
      return RTF_EMBEDDED_INVALID;
    }
    offset += record_size;
    if (function == 0) {
      if (record_words != 3 || offset > file_size
          || base + file_size > length
          || length - (base + offset) > 2) {
        *failure_offset = base + offset - record_size;
        return RTF_EMBEDDED_INVALID;
      }
      for (uint64_t trailing = base + offset;
           trailing < length; trailing++) {
        if (data[trailing] != 0) {
          *failure_offset = trailing;
          return RTF_EMBEDDED_INVALID;
        }
      }
      return RTF_EMBEDDED_COMPLETE;
    }
  }
  *failure_offset = base + file_size - 1;
  return RTF_EMBEDDED_INVALID;
}

// Validate the OLE1 wrapper used by RTF object data and, when present, parse
// an embedded Compound File Binary Format container using its native extent.
//
static inline RtfEmbeddedValidation rtf_validate_ole1(
    const uint8_t *data, uint64_t length, uint64_t *failure_offset) {

  if (failure_offset) {
    *failure_offset = 0;
  }
  if (!data || !failure_offset || length < 8
      || rtf_read_le32(data) != UINT32_C(0x00000501)) {
    return RTF_EMBEDDED_INVALID;
  }
  const uint32_t format = rtf_read_le32(data + 4);

  if (format != 1 && format != 2) {
    *failure_offset = 4;
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t offset = 8;

  for (uint32_t string_index = 0; string_index < 3; string_index++) {
    if (length - offset < 4) {
      *failure_offset = offset;
      return RTF_EMBEDDED_INVALID;
    }
    const uint32_t string_length = rtf_read_le32(data + offset);

    offset += 4;
    if ((uint64_t)string_length > length - offset
        || (string_length != 0
            && data[offset + string_length - 1] != 0)) {
      *failure_offset = offset - 4;
      return RTF_EMBEDDED_INVALID;
    }
    offset += string_length;
    if (format == 1 && string_index == 0 && offset == length) {
      return RTF_EMBEDDED_COMPLETE;
    }
  }
  if (format == 1) {
    return RTF_EMBEDDED_COMPLETE;
  }
  if (length - offset < 4) {
    *failure_offset = offset;
    return RTF_EMBEDDED_INVALID;
  }
  const uint32_t native_length = rtf_read_le32(data + offset);

  offset += 4;
  if (native_length == 0 || (uint64_t)native_length > length - offset) {
    *failure_offset = offset - 4;
    return RTF_EMBEDDED_INVALID;
  }

  static const uint8_t cfbf_magic[CFBF_MAGIC_SIZE] = {
      0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1
  };

  if (native_length >= CFBF_MAGIC_SIZE
      && memcmp(data + offset, cfbf_magic, CFBF_MAGIC_SIZE) == 0) {
    CfbfLayout layout;
    const bool valid = cfbf_parse(data + offset, native_length, &layout);
    const uint64_t cfbf_failure = layout.failure_offset;

    if (!valid) {
      *failure_offset = offset + (cfbf_failure < native_length
                                      ? cfbf_failure : native_length - 1);
      cfbf_layout_clear(&layout);
      return RTF_EMBEDDED_INVALID;
    }
    cfbf_layout_clear(&layout);
  }
  return RTF_EMBEDDED_COMPLETE;
}

static inline RtfEmbeddedValidation rtf_validate_hex_picture(
    const uint8_t *encoded, uint64_t encoded_length,
    RtfPictureKind kind, uint64_t *failure_offset) {

  uint8_t *decoded = NULL;
  uint64_t decoded_length = 0;
  uint64_t encoded_failure = 0;

  if (!failure_offset
      || !rtf_decode_hex(encoded, encoded_length, &decoded,
                         &decoded_length, &encoded_failure)) {
    if (failure_offset) {
      *failure_offset = encoded_failure;
    }
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t decoded_failure = 0;
  RtfEmbeddedValidation result = RTF_EMBEDDED_COMPLETE;

  switch (kind) {
  case RTF_PICTURE_PNG:
    result = rtf_validate_png(decoded, decoded_length, &decoded_failure);
    break;
  case RTF_PICTURE_JPEG:
    result = rtf_validate_jpeg(decoded, decoded_length, &decoded_failure);
    break;
  case RTF_PICTURE_EMF:
    result = rtf_validate_emf(decoded, decoded_length, decoded_length,
                              &decoded_failure);
    break;
  case RTF_PICTURE_WMF:
    result = rtf_validate_wmf(decoded, decoded_length, &decoded_failure);
    break;
  case RTF_PICTURE_UNKNOWN:
    break;
  }
  if (result == RTF_EMBEDDED_INVALID) {
    *failure_offset = rtf_hex_encoded_offset(
        encoded, encoded_length, decoded_failure);
  }
  free(decoded);
  return result;
}

static inline RtfEmbeddedValidation rtf_validate_hex_object(
    const uint8_t *encoded, uint64_t encoded_length,
    uint64_t *failure_offset) {

  uint8_t *decoded = NULL;
  uint64_t decoded_length = 0;
  uint64_t encoded_failure = 0;

  if (!failure_offset
      || !rtf_decode_hex(encoded, encoded_length, &decoded,
                         &decoded_length, &encoded_failure)) {
    if (failure_offset) {
      *failure_offset = encoded_failure;
    }
    return RTF_EMBEDDED_INVALID;
  }

  uint64_t decoded_failure = 0;
  const RtfEmbeddedValidation result = rtf_validate_ole1(
      decoded, decoded_length, &decoded_failure);

  if (result == RTF_EMBEDDED_INVALID) {
    *failure_offset = rtf_hex_encoded_offset(
        encoded, encoded_length, decoded_failure);
  }
  free(decoded);
  return result;
}

// Validate the package carried by an RTF theme-data destination. Older
// producers may use an unrecognized payload, but a payload beginning with a
// ZIP header must have complete, internally consistent ZIP structure and
// member data.
//
static inline RtfEmbeddedValidation rtf_validate_hex_zip(
    const uint8_t *encoded, uint64_t encoded_length,
    uint64_t *failure_offset) {

  uint8_t *decoded = NULL;
  uint64_t decoded_length = 0;
  uint64_t encoded_failure = 0;

  if (!failure_offset
      || !rtf_decode_hex(encoded, encoded_length, &decoded,
                         &decoded_length, &encoded_failure)) {
    if (failure_offset) {
      *failure_offset = encoded_failure;
    }
    return RTF_EMBEDDED_INVALID;
  }
  if (!zip_has_archive_header(decoded, decoded_length)) {
    free(decoded);
    return RTF_EMBEDDED_COMPLETE;
  }

  ZipLayout layout;
  uint64_t decoded_failure = sizeof(uint32_t);
  uint64_t failure_entry = UINT64_MAX;
  bool content_valid = false;

  memset(&layout, 0, sizeof(layout));
  const bool layout_found = zip_find_layout(
      decoded, decoded_length, 0, &layout, &decoded_failure,
      &failure_entry, &content_valid);
  (void)failure_entry;

  const bool complete = layout_found && content_valid
                        && !layout.displaced_structure
                        && !layout.encrypted
                        && layout.archive_size == decoded_length;

  if (!complete) {
    if (layout_found && decoded_failure >= decoded_length) {
      decoded_failure = decoded_length == 0 ? 0 : decoded_length - 1;
    }
    *failure_offset = rtf_hex_encoded_offset(
        encoded, encoded_length, decoded_failure);
  }
  zip_layout_clear(&layout);
  free(decoded);
  return complete ? RTF_EMBEDDED_COMPLETE : RTF_EMBEDDED_INVALID;
}

typedef struct {
  uint64_t local;
  uint64_t end;
  uint64_t expected_end;
  bool verified;
} RtfZipRepairMember;

static inline bool rtf_zip_repair_local(const uint8_t *data, uint64_t limit,
    uint64_t at, const ZipEntry *entry, uint64_t *start);
static inline uint64_t rtf_zip_repair_boundary(const uint8_t *data,
    uint64_t length, uint64_t decoded, bool lower);
static inline bool rtf_zip_repair_member(const uint8_t *data,
    const ZipEntry *entry);

// Bound actual DEFLATE output, not just the untrusted declared size. Unlike a
// tolerant ZIP reader, this extra-output gate also rejects unused input bytes.
static inline bool rtf_zip_repair_member(const uint8_t *data,
    const ZipEntry *entry) {
  if (entry->method == ZIP_METHOD_STORED) {
    return entry->compressed_size == entry->uncompressed_size
        && zip_crc32(data + entry->data_offset, entry->compressed_size) == entry->crc32;
  }
  if (entry->method != ZIP_METHOD_DEFLATE
      || entry->compressed_size > RTF_ZIP_REPAIR_PACKAGE_LIMIT
      || entry->uncompressed_size > RTF_ZIP_REPAIR_PACKAGE_LIMIT) {
    return false;
  }
  z_stream stream = {0};
  uint8_t output[32768];
  uLong crc = crc32(0L, Z_NULL, 0);
  if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) {
    return false;
  }
  stream.next_in = (Bytef *)(data + entry->data_offset);
  stream.avail_in = (uInt)entry->compressed_size;
  bool valid = false;
  while (true) {
    stream.next_out = output;
    stream.avail_out = sizeof(output);
    const int status = inflate(&stream, Z_NO_FLUSH);
    const uint64_t produced = sizeof(output) - stream.avail_out;
    if (stream.total_out > entry->uncompressed_size) {
      break;
    }
    crc = crc32(crc, output, (uInt)produced);
    if (status == Z_STREAM_END) {
      valid = stream.total_out == entry->uncompressed_size
          && stream.total_in == entry->compressed_size && (uint32_t)crc == entry->crc32;
      break;
    }
    if (status != Z_OK || (produced == 0 && stream.avail_in == 0)) {
      break;
    }
  }
  inflateEnd(&stream);
  return valid;
}

// Cross-check the local metadata before permitting any member decoder access.
static inline bool rtf_zip_repair_local(const uint8_t *data, uint64_t limit,
    uint64_t at, const ZipEntry *entry, uint64_t *start) {
  if (!zip_range_available(limit, at, ZIP_LOCAL_HEADER_SIZE)
      || zip_read_le32(data + at) != ZIP_LOCAL_HEADER_SIGNATURE
      || zip_read_le16(data + at + 6) != entry->flags
      || zip_read_le16(data + at + 8) != entry->method) {
    return false;
  }
  const uint64_t name = zip_read_le16(data + at + 26);
  const uint64_t extra = zip_read_le16(data + at + 28);
  *start = at + ZIP_LOCAL_HEADER_SIZE;
  if (!zip_range_available(limit, *start, name + extra)
      || !zip_entry_name_matches_local(entry, data + *start, (uint16_t)name,
                                        data + *start + name, (uint16_t)extra)) {
    return false;
  }
  if (!(entry->flags & ZIP_FLAG_DATA_DESCRIPTOR)
      && (zip_read_le32(data + at + 14) != entry->crc32
          || zip_read_le32(data + at + 18) != entry->compressed_size
          || zip_read_le32(data + at + 22) != entry->uncompressed_size)) {
    return false;
  }
  *start += name + extra;
  return true;
}

// Include whitespace at both ends of a decoded uncertainty interval.
static inline uint64_t rtf_zip_repair_boundary(const uint8_t *data,
    uint64_t length, uint64_t decoded, bool lower) {
  uint64_t digits = 0;
  uint64_t previous = 0;
  for (uint64_t i = 0; i < length; i++) {
    if (!rtf_ascii_hex(data[i])) {
      continue;
    }
    if (digits == decoded * 2) {
      return lower ? previous : i;
    }
    digits++;
    previous = i + 1;
  }
  return lower ? previous : length;
}

// Return 0 for unsupported, 1 for completely verified, or 2 for a CRC-anchored
// uncertainty interval. Strict mode never searches for shifted local records:
// every indexed member must form the complete, gap-free package at its offset.
static inline int rtf_zip_repair_inspect(const uint8_t *encoded,
    uint64_t length, bool strict, uint64_t *lower, uint64_t *upper) {
  uint8_t *data = NULL;
  uint64_t size = 0;
  uint64_t failure = 0;
  if (!encoded || length > RTF_ZIP_REPAIR_CONTEXT_LIMIT
      || !rtf_decode_hex(encoded, length, &data, &size, &failure)) {
    return 0;
  }
  if (size > RTF_ZIP_REPAIR_PACKAGE_LIMIT
      || !zip_range_available(size, 0, ZIP_LOCAL_HEADER_SIZE)
      || zip_read_le32(data) != ZIP_LOCAL_HEADER_SIGNATURE) {
    free(data);
    return 0;
  }
  ZipLayout layout = {0};
  bool found = false;
  bool unsupported = false;
  for (uint64_t at = 4; zip_range_available(size, at, ZIP_EOCD_SIZE); at++) {
    if (zip_read_le32(data + at) != ZIP_EOCD_SIGNATURE
        || at + ZIP_EOCD_SIZE + zip_read_le16(data + at + 20) != size) {
      continue;
    }
    ZipLayout trial = {0};
    if (!zip_parse_eocd(data, size, at, &trial) || trial.zip64
        || trial.entry_count > RTF_ZIP_REPAIR_MEMBER_LIMIT) {
      continue;
    }
    // Header zero survived. An interior omission is not a missing ZIP prefix.
    trial.central_offset += trial.leading_bytes;
    trial.leading_bytes = 0;
    if (trial.central_offset > RTF_ZIP_REPAIR_CONTEXT_LIMIT
        || !zip_parse_central_directory(data, size, &trial, &failure)) {
      zip_layout_clear(&trial);
      continue;
    }
    if (found) {
      unsupported = true;
      zip_layout_clear(&trial);
      break;
    }
    found = true;
    layout = trial;
  }
  if (!found || unsupported || layout.encrypted
      || (strict && (layout.central_offset != layout.observed_central_offset
                     || layout.archive_size != size))) {
    zip_layout_clear(&layout);
    free(data);
    return 0;
  }
  for (uint64_t i = 1; i < layout.entry_count; i++) {
    ZipEntry entry = layout.entries[i];
    uint64_t j = i;
    while (j != 0 && layout.entries[j - 1].local_offset > entry.local_offset) {
      layout.entries[j] = layout.entries[j - 1];
      j--;
    }
    layout.entries[j] = entry;
  }
  RtfZipRepairMember members[RTF_ZIP_REPAIR_MEMBER_LIMIT] = {{0}};
  uint64_t verified = 0;
  uint64_t expanded = 0;
  for (uint64_t i = 0; i < layout.entry_count && !unsupported; i++) {
    const ZipEntry *entry = &layout.entries[i];
    if (entry->encrypted || entry->zip64_sizes
        || (entry->method != ZIP_METHOD_STORED && entry->method != ZIP_METHOD_DEFLATE)
        || entry->compressed_size > RTF_ZIP_REPAIR_PACKAGE_LIMIT
        || entry->uncompressed_size > RTF_ZIP_REPAIR_PACKAGE_LIMIT
        || expanded > RTF_ZIP_REPAIR_CONTEXT_LIMIT - entry->uncompressed_size
        || (i != 0 && entry->local_offset == layout.entries[i - 1].local_offset)) {
      unsupported = true;
      break;
    }
    expanded += entry->uncompressed_size;
    uint64_t matches = 0;
    uint64_t local = 0;
    uint64_t start = 0;
    const uint64_t begin = strict ? entry->local_offset : 0;
    for (uint64_t at = begin;
         zip_range_available(layout.observed_central_offset, at, ZIP_LOCAL_HEADER_SIZE);
         at++) {
      uint64_t candidate_start = 0;
      if (rtf_zip_repair_local(data, layout.observed_central_offset,
                               at, entry, &candidate_start)) {
        matches++;
        local = at;
        start = candidate_start;
      }
      if (strict || matches > 1) {
        break;
      }
    }
    if (matches > 1) {
      unsupported = true;
      break;
    }
    if (matches == 0
        || !zip_range_available(layout.observed_central_offset, start,
                                 entry->compressed_size)) {
      continue;
    }
    ZipEntry observed = *entry;
    observed.data_offset = start;
    uint64_t end = start + entry->compressed_size;
    bool valid = rtf_zip_repair_member(data, &observed);
    if (valid && (entry->flags & ZIP_FLAG_DATA_DESCRIPTOR)) {
      valid = zip_parse_data_descriptor(data, layout.observed_central_offset,
                                         end, entry, &end);
    }
    if (!valid) {
      continue;
    }
    members[i] = (RtfZipRepairMember){local, end,
        entry->local_offset + end - local, true};
    verified++;
  }
  uint64_t previous = 0;
  uint64_t expected_previous = 0;
  uint64_t unknown = 0;
  uint64_t low = UINT64_MAX;
  uint64_t high = 0;
  for (uint64_t i = 0; i <= layout.entry_count && !unsupported; i++) {
    if (i < layout.entry_count && !members[i].verified) {
      unknown++;
      continue;
    }
    const uint64_t start = i == layout.entry_count
        ? layout.observed_central_offset : members[i].local;
    const uint64_t expected = i == layout.entry_count
        ? layout.central_offset : layout.entries[i].local_offset;
    if (start < previous || expected < expected_previous
        || (strict && start != previous)) {
      unsupported = true;
      break;
    }
    if (unknown != 0 || start - previous != expected - expected_previous) {
      if (low == UINT64_MAX) {
        low = previous;
      }
      high = start;
    }
    if (i < layout.entry_count) {
      previous = members[i].end;
      expected_previous = members[i].expected_end;
    }
    unknown = 0;
  }
  int result = 0;
  if (!unsupported && verified != 0) {
    if (low == UINT64_MAX && verified == layout.entry_count) {
      result = 1;
    }
    else if (!strict && lower && upper) {
      *lower = rtf_zip_repair_boundary(encoded, length, low, true);
      *upper = rtf_zip_repair_boundary(encoded, length, high, false);
      result = 2;
    }
  }
  zip_layout_clear(&layout);
  free(data);
  return result;
}

// Validate RTF group structure and return the inclusive offset of the root
// group's closing brace. Escaped delimiters and binary payloads do not affect
// group depth.
//
static inline void rtf_file_validate_core(
    char *data, uint64_t length, bool *validates,
    uint64_t *validates_to, bool *promising,
    uint32_t needleidx, uint32_t blocksize,
    void *carvehashkey, RtfValidationSummary *summary) {

  (void)needleidx;
  (void)carvehashkey;

  if (!validates || !validates_to || !promising) {
    return;
  }
  if (summary) {
    *summary = (RtfValidationSummary){0};
  }
  *validates = false;
  *promising = false;
  *validates_to = 0;

  const uint8_t *bytes = (const uint8_t *)data;

  if (!bytes || length < RTF_MINIMUM_SIZE
      || memcmp(bytes, "{\\rtf", 5) != 0
      || (!isdigit((unsigned char)bytes[5])
          && bytes[5] != '\\' && bytes[5] != ' '
          && bytes[5] != '\r' && bytes[5] != '\n')) {
    return;
  }

  uint32_t depth = 0;
  uint32_t emf_depth = 0;
  uint32_t pict_depth = 0;
  uint32_t objdata_depth = 0;
  uint32_t themedata_depth = 0;
  uint64_t pict_data_start = UINT64_MAX;
  uint64_t objdata_data_start = UINT64_MAX;
  uint64_t themedata_data_start = UINT64_MAX;
  RtfPictureKind pict_kind = RTF_PICTURE_UNKNOWN;
  uint64_t offset = 0;

  while (offset < length) {
    const uint8_t value = bytes[offset];

    if (value == '{') {
      depth++;
      if (depth > RTF_MAXIMUM_GROUP_DEPTH) {
        return;
      }
      *validates_to = offset;
      offset++;
      continue;
    }
    if (value == '}') {
      if (depth == 0) {
        return;
      }
      RtfEmbeddedValidation embedded = RTF_EMBEDDED_COMPLETE;
      uint64_t embedded_start = UINT64_MAX;
      uint64_t embedded_failure = 0;

      if (pict_depth != 0 && depth == pict_depth) {
        if (pict_kind != RTF_PICTURE_UNKNOWN
            && pict_data_start != UINT64_MAX
            && pict_data_start < offset) {
          embedded_start = pict_data_start;
          embedded = rtf_validate_hex_picture(
              bytes + pict_data_start, offset - pict_data_start,
              pict_kind, &embedded_failure);
          if (summary && embedded == RTF_EMBEDDED_COMPLETE) {
            summary->completed_deep_payloads++;
            if (pict_kind == RTF_PICTURE_PNG) {
              summary->completed_integrity_payloads++;
            }
          }
        }
        pict_depth = 0;
        pict_data_start = UINT64_MAX;
        pict_kind = RTF_PICTURE_UNKNOWN;
        if (summary) {
          summary->active_deep_payload = objdata_depth != 0
                                         || themedata_depth != 0;
        }
      }
      if (objdata_depth != 0 && depth == objdata_depth) {
        if (objdata_data_start != UINT64_MAX
            && objdata_data_start < offset) {
          embedded_start = objdata_data_start;
          embedded = rtf_validate_hex_object(
              bytes + objdata_data_start, offset - objdata_data_start,
              &embedded_failure);
          if (summary && embedded == RTF_EMBEDDED_COMPLETE) {
            summary->completed_deep_payloads++;
          }
        }
        objdata_depth = 0;
        objdata_data_start = UINT64_MAX;
        if (summary) {
          summary->active_deep_payload = pict_depth != 0
                                         && pict_kind
                                                != RTF_PICTURE_UNKNOWN;
          summary->active_deep_payload =
              summary->active_deep_payload || themedata_depth != 0;
        }
      }
      if (themedata_depth != 0 && depth == themedata_depth) {
        if (themedata_data_start != UINT64_MAX
            && themedata_data_start < offset) {
          embedded_start = themedata_data_start;
          embedded = rtf_validate_hex_zip(
              bytes + themedata_data_start,
              offset - themedata_data_start, &embedded_failure);
          if (summary && embedded != RTF_EMBEDDED_COMPLETE) {
            summary->failed_theme_start = themedata_data_start;
            summary->failed_theme_length = offset - themedata_data_start;
          }
          if (summary && embedded == RTF_EMBEDDED_COMPLETE) {
            summary->completed_deep_payloads++;
            summary->completed_integrity_payloads++;
          }
        }
        themedata_depth = 0;
        themedata_data_start = UINT64_MAX;
        if (summary) {
          summary->active_deep_payload = objdata_depth != 0
              || (pict_depth != 0
                  && pict_kind != RTF_PICTURE_UNKNOWN);
        }
      }
      if (embedded != RTF_EMBEDDED_COMPLETE
          && embedded_start != UINT64_MAX) {
        uint64_t failure = embedded_start + embedded_failure;

        if (blocksize != 0) {
          failure = failure / blocksize * blocksize;
        }
        *validates_to = failure == 0 ? 0 : failure - 1;
        *promising = depth != 0 && failure != 0;
        return;
      }
      depth--;
      if (emf_depth != 0 && depth < emf_depth) {
        emf_depth = 0;
      }
      *validates_to = offset;
      offset++;
      if (depth == 0) {
        while (offset < length
               && (bytes[offset] == ' ' || bytes[offset] == '\t'
                   || bytes[offset] == '\r' || bytes[offset] == '\n')) {
          offset++;
        }
        if (offset < length && bytes[offset] == 0) {
          offset++;
        }
        *validates_to = offset - 1;
        *validates = true;
        *promising = false;
        return;
      }
      continue;
    }
    if (value != '\\') {
      if (pict_depth != 0 && depth == pict_depth
          && pict_kind != RTF_PICTURE_UNKNOWN
          && pict_data_start == UINT64_MAX
          && value != ' ' && value != '\t'
          && value != '\r' && value != '\n') {
        pict_data_start = offset;
      }
      if (value == 0
          || (value < 0x20 && value != '\t'
              && value != '\r' && value != '\n')) {
        *promising = depth != 0;
        return;
      }
      *validates_to = offset;
      offset++;
      continue;
    }

    if (offset + 1 >= length) {
      *validates_to = length - 1;
      *promising = depth != 0;
      return;
    }
    const uint8_t control = bytes[offset + 1];

    if (control == '\'') {
      if (offset + 3 >= length
          || !rtf_ascii_hex(bytes[offset + 2])
          || !rtf_ascii_hex(bytes[offset + 3])) {
        if (offset + 3 >= length) {
          *validates_to = length - 1;
          *promising = depth != 0;
        }
        return;
      }
      *validates_to = offset + 3;
      offset += 4;
      continue;
    }
    if (!isalpha((unsigned char)control)) {
      *validates_to = offset + 1;
      offset += 2;
      continue;
    }

    const uint64_t name_start = offset + 1;
    uint64_t cursor = name_start;

    while (cursor < length && isalpha((unsigned char)bytes[cursor])) {
      cursor++;
      if (cursor - name_start > RTF_MAXIMUM_CONTROL_WORD) {
        return;
      }
    }
    const uint64_t name_length = cursor - name_start;
    bool negative = false;
    if (cursor < length && bytes[cursor] == '-') {
      negative = true;
      cursor++;
    }
    const uint64_t number_start = cursor;
    uint64_t number = 0;

    while (cursor < length && isdigit((unsigned char)bytes[cursor])) {
      const uint8_t digit = (uint8_t)(bytes[cursor] - '0');
      if (number > (UINT64_MAX - digit) / 10) {
        return;
      }
      number = number * 10 + digit;
      cursor++;
    }
    const bool has_number = cursor != number_start;
    if (cursor < length && bytes[cursor] == ' ') {
      cursor++;
    }

    if (rtf_control_name_equals(bytes + name_start, name_length,
                                "emfblip")) {
      emf_depth = depth;
    }
    if (rtf_control_name_equals(bytes + name_start, name_length, "pict")
        && pict_depth == 0) {
      pict_depth = depth;
      pict_data_start = UINT64_MAX;
      pict_kind = RTF_PICTURE_UNKNOWN;
    }
    if (pict_depth != 0 && depth == pict_depth) {
      if (rtf_control_name_equals(bytes + name_start, name_length,
                                  "pngblip")) {
        pict_kind = RTF_PICTURE_PNG;
        if (summary) {
          summary->active_deep_payload = true;
        }
      }
      else if (rtf_control_name_equals(bytes + name_start, name_length,
                                       "jpegblip")) {
        pict_kind = RTF_PICTURE_JPEG;
        if (summary) {
          summary->active_deep_payload = true;
        }
      }
      else if (rtf_control_name_equals(bytes + name_start, name_length,
                                       "emfblip")) {
        pict_kind = RTF_PICTURE_EMF;
        if (summary) {
          summary->active_deep_payload = true;
        }
      }
      else if (rtf_control_name_equals(bytes + name_start, name_length,
                                       "wmetafile")) {
        pict_kind = RTF_PICTURE_WMF;
        if (summary) {
          summary->active_deep_payload = true;
        }
      }
    }
    if (rtf_control_name_equals(bytes + name_start, name_length,
                                "objdata")
        && objdata_depth == 0) {
      objdata_depth = depth;
      objdata_data_start = cursor;
      if (summary) {
        summary->active_deep_payload = true;
      }
    }
    if (rtf_control_name_equals(bytes + name_start, name_length,
                                "themedata")
        && themedata_depth == 0) {
      themedata_depth = depth;
      themedata_data_start = cursor;
      if (summary) {
        summary->active_deep_payload = true;
      }
    }
    if (rtf_control_name_equals(bytes + name_start, name_length, "bin")) {
      if (!has_number || negative) {
        if (negative) {
          *validates_to = cursor == 0 ? 0 : cursor - 1;
          *promising = false;
          return;
        }
        *validates_to = cursor == 0 ? 0 : cursor - 1;
        offset = cursor;
        continue;
      }
      if (emf_depth != 0) {
        uint64_t failure_offset = 0;
        const uint64_t available = length - cursor;
        const RtfEmbeddedValidation embedded = rtf_validate_emf(
            bytes + cursor, number, available, &failure_offset);

        if (embedded == RTF_EMBEDDED_INVALID) {
          uint64_t failure = cursor + failure_offset;

          if (blocksize != 0) {
            failure = failure / blocksize * blocksize;
          }
          *validates_to = failure == 0 ? 0 : failure - 1;
          *promising = depth != 0 && failure != 0;
          return;
        }
        if (embedded == RTF_EMBEDDED_INCOMPLETE) {
          *validates_to = length - 1;
          *promising = depth != 0;
          return;
        }
      }
      if (number > length - cursor) {
        *validates_to = length - 1;
        *promising = depth != 0;
        return;
      }
      cursor += number;
    }
    *validates_to = cursor == 0 ? 0 : cursor - 1;
    offset = cursor;
  }

  *promising = depth != 0;
}

static inline void rtf_file_validate(char *data, uint64_t length,
                                     bool *validates,
                                     uint64_t *validates_to,
                                     bool *promising,
                                     uint32_t needleidx,
                                     uint32_t blocksize,
                                     void *carvehashkey) {

  rtf_file_validate_core(data, length, validates, validates_to, promising,
                         needleidx, blocksize, carvehashkey, NULL);
}

// A zero byte after the root group can be either an application terminator or
// block padding. Preserve both complete interpretations when the shorter one
// independently parses as a complete RTF.
//
static inline void rtf_write_terminal_extent_alternative(
    CarveInfo **candidate, uint64_t complete_length) {

  if (!scalpel_state.write_promising
      || !candidate || !*candidate || !(*candidate)->b
      || complete_length < 2
      || complete_length
             > blockvector_get_data_length((*candidate)->b)) {
    return;
  }
  BlockVector *blockvector = (*candidate)->b;
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(
      blockvector);

  if (!data || data[complete_length - 1] != 0) {
    return;
  }
  bool validates = false;
  bool promising = false;
  uint64_t validates_to = 0;

  rtf_file_validate_core((char *)data, complete_length - 1,
                         &validates, &validates_to, &promising,
                         (*candidate)->needleidx, scalpel_state.blocksize,
                         (*candidate)->carvehashkey, NULL);
  if (!validates || validates_to + 1 != complete_length - 1) {
    return;
  }

  const uint64_t saved_length = blockvector_get_data_length(blockvector);
  const uint64_t saved_validates_to = (*candidate)->best_validates_to;
  const CarveInfoFlavor saved_flavor = (*candidate)->flavor;

  blockvector_set_data_length(blockvector, complete_length - 1);
  (*candidate)->best_validates_to = complete_length - 2;
  (*candidate)->flavor = PROMISING;
  write_candidate(candidate, true);
  (*candidate)->flavor = saved_flavor;
  (*candidate)->best_validates_to = saved_validates_to;
  blockvector_set_data_length(blockvector, saved_length);
}

// A complete RTF contained in its header block can be accepted directly when
// its extent is unambiguous. Multi-block and reconstructed candidates remain
// promising because RTF has no file-wide integrity value proving block order.
//
static inline void rtf_candidate_validate(CarveInfo *candidate,
                                          bool *validates,
                                          uint64_t *validates_to,
                                          bool *promising) {

  if (!candidate || !candidate->b || !validates || !promising
      || !validates_to) {
    return;
  }

  if (!*validates && *promising) {
    rtf_zip_repair_capture(candidate);
  }

  if (*validates) {
    CarveInfo *preserved_candidate = candidate;

    rtf_write_terminal_extent_alternative(
        &preserved_candidate, *validates_to + 1);
  }

  // A bad block can complete a control sequence that began at the end of the
  // preceding block and make the whole candidate invalid. Preserve that
  // preceding block only when reparsing through its boundary proves that the
  // block-aligned prefix remains structurally promising.
  if (!*validates) {
    if (*promising || scalpel_state.blocksize == 0) {
      return;
    }
    const uint64_t data_length = blockvector_get_data_length(candidate->b);
    const uint64_t prefix_blocks = CEILDIV(*validates_to + 1,
                                           scalpel_state.blocksize);

    if (prefix_blocks == 0
        || prefix_blocks > UINT64_MAX / scalpel_state.blocksize) {
      return;
    }
    const uint64_t prefix_length = prefix_blocks * scalpel_state.blocksize;

    if (prefix_length > data_length) {
      return;
    }
    bool prefix_validates = false;
    bool prefix_promising = false;
    uint64_t prefix_validates_to = 0;

    rtf_file_validate(blockvector_get_data_pointer(candidate->b),
                      prefix_length, &prefix_validates,
                      &prefix_validates_to, &prefix_promising,
                      candidate->needleidx, scalpel_state.blocksize,
                      candidate->carvehashkey);
    if (!prefix_validates && prefix_promising
        && prefix_validates_to + 1 == prefix_length) {
      *validates_to = prefix_validates_to;
      *promising = true;
    }
    return;
  }

  const uint64_t validated_blocks = scalpel_state.blocksize == 0
      ? 0 : CEILDIV(*validates_to + 1, scalpel_state.blocksize);
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(
      candidate->b);
  const bool ambiguous_terminal_zero = data
      && *validates_to < blockvector_get_data_length(candidate->b)
      && data[*validates_to] == 0;

  if (candidate->flavor != NO_FLAVOR || validated_blocks != 1
      || ambiguous_terminal_zero) {
    // Accepting the NUL-terminated extent would delete the shorter alternative.
    // The backend rounds unfinished promising candidates down to a complete
    // block. Preserve an exact, structurally complete contiguous candidate
    // before retaining its block-aligned prefix for fragmented recovery.
    if (candidate->flavor == NO_FLAVOR && validated_blocks > 0
        && validated_blocks
               <= blockvector_get_num_blocks(candidate->b)
        && rtf_candidate_is_contiguous(candidate)
        && scalpel_state.write_promising) {
      BlockVector *complete = NULL;

      clone_blockvector(candidate->b, &complete, false);
      deflate_blockvector(complete);
      resize_blockvector(complete, validated_blocks);
      inflate_blockvector(complete);
      blockvector_set_data_length(complete, *validates_to + 1);

      BlockVector *saved_blockvector = candidate->b;
      const CarveInfoFlavor saved_flavor = candidate->flavor;
      CarveInfo *preserved_candidate = candidate;

      candidate->b = complete;
      candidate->flavor = PROMISING;
      write_candidate(&preserved_candidate, true);
      candidate->b = saved_blockvector;
      candidate->flavor = saved_flavor;
      free_blockvector(&complete);
    }
    *validates = false;
    *promising = true;
    return;
  }

  const uint64_t available_blocks = blockvector_get_num_blocks(candidate->b);
  if (available_blocks == 0
      || blockvector_get_actual_blocknumber(candidate->b, 0) < 0) {
    *validates = false;
    *promising = true;
  }
}

// Locate closing group delimiters. A dedicated callback is required because
// the generic two-byte prefix filter cannot represent a one-byte footer.
//
static inline char *rtf_footer_discovery(char *base, uint64_t offset,
                                         uint64_t remaining,
                                         char **matchpos,
                                         uint32_t *matchlen,
                                         uint32_t blocksize) {

  (void)blocksize;

  if (!base || !matchpos || !matchlen) {
    return NULL;
  }
  *matchpos = NULL;
  *matchlen = 0;
  if (remaining == 0) {
    return NULL;
  }

  char *found = (char *)memchr(base + offset, '}', (size_t)remaining);

  if (found) {
    *matchpos = found;
    *matchlen = 1;
  }
  return NULL;
}

// Rank blocks for RTF reassembly without excluding binary payload blocks.
// Reassembly compares these format-specific scores directly, so they must
// remain on one consistent scale regardless of other classifiers.
//
static inline uint32_t rtf_block_validate(
    char *data, uint64_t length, BlockValidationDecision *decision,
    uint64_t *validates_to, uint32_t needleidx, uint32_t blocksize,
    void *blockhashkey) {

  (void)blocksize;
  (void)blockhashkey;

  if (!data || !decision || !validates_to || length == 0) {
    return needleidx;
  }

  const uint8_t *bytes = (const uint8_t *)data;
  uint64_t content_length = length;

  while (content_length > 0 && bytes[content_length - 1] == 0) {
    content_length--;
  }
  if (content_length == 0) {
    *decision = BLOCK_CONFIDENCE_LOW;
    *validates_to = length - 1;
    return needleidx;
  }

  uint64_t text_bytes = 0;
  uint64_t syntax_bytes = 0;
  uint64_t control_bytes = 0;

  for (uint64_t offset = 0; offset < content_length; offset++) {
    const uint8_t value = bytes[offset];

    if (value >= 0x20 || value == '\t' || value == '\r' || value == '\n') {
      text_bytes++;
    }
    else {
      control_bytes++;
    }
    if (value == '\\' || value == '{' || value == '}') {
      syntax_bytes++;
    }
  }

  BlockValidationDecision confidence = (BlockValidationDecision)10;
  const uint64_t text_percent = text_bytes * UINT64_C(100) / content_length;

  if (content_length >= 5 && memcmp(bytes, "{\\rtf", 5) == 0) {
    confidence = BLOCK_CONFIDENCE_VALID;
  }
  else if (control_bytes == 0 && text_percent >= 98 && syntax_bytes >= 2) {
    confidence = (BlockValidationDecision)85;
  }
  else if (control_bytes == 0 && text_percent >= 98) {
    confidence = (BlockValidationDecision)70;
  }
  else if (text_percent >= 90 && syntax_bytes != 0) {
    confidence = (BlockValidationDecision)55;
  }
  else if (text_percent >= 75) {
    confidence = (BlockValidationDecision)35;
  }

  *decision = confidence;
  *validates_to = length - 1;
  return needleidx;
}

static inline bool rtf_candidate_is_contiguous(const CarveInfo *candidate) {

  if (!candidate || !candidate->b) {
    return false;
  }

  const uint64_t block_count = blockvector_get_num_blocks(candidate->b);

  if (block_count < 2) {
    return true;
  }
  const int64_t first_actual = blockvector_get_actual_blocknumber(
      candidate->b, 0);

  if (first_actual < 0) {
    return false;
  }
  for (uint64_t slot = 1; slot < block_count; slot++) {
    if (blockvector_get_actual_blocknumber(candidate->b, slot)
        != first_actual + (int64_t)slot) {
      return false;
    }
  }
  return true;
}

// Group byte values into broad lexical classes for a stable boundary score.
//
static inline uint32_t rtf_reassembly_byte_class(uint8_t value) {

  if (value >= '0' && value <= '9') {
    return 0;
  }
  if ((value >= 'a' && value <= 'f')
      || (value >= 'A' && value <= 'F')) {
    return 1;
  }
  if ((value >= 'g' && value <= 'z')
      || (value >= 'G' && value <= 'Z')) {
    return 2;
  }
  if (value == '\\' || value == '{' || value == '}') {
    return 3;
  }
  if (value == ' ' || value == '\t' || value == '\r' || value == '\n') {
    return 4;
  }
  if (value >= 0x20 && value < 0x7f) {
    return 5;
  }
  if (value >= 0x80) {
    return 6;
  }
  return 7;
}

// Identify hexadecimal payload context at a block boundary. Distribution
// changes inside encoded binary data do not identify a physical gap.
//
static inline bool rtf_reassembly_hex_window(const uint8_t *data,
                                              uint64_t length,
                                              bool trailing) {

  if (!data || length == 0) {
    return false;
  }
  uint64_t sample = RTF_REASSEMBLY_BRIDGE_BYTES;

  if (sample > length) {
    sample = length;
  }
  const uint64_t start = trailing ? length - sample : 0;
  uint64_t digits = 0;

  for (uint64_t offset = 0; offset < sample; offset++) {
    const uint8_t value = data[start + offset];

    if (rtf_ascii_hex(value)) {
      digits++;
      continue;
    }
    if (value != ' ' && value != '\t' && value != '\r' && value != '\n') {
      return false;
    }
  }
  return digits * 2 >= sample;
}

// Identify an RTF hexadecimal character escape divided exactly across a block
// boundary. The introducing backslash must not itself be escaped.
//
static inline bool rtf_reassembly_split_hex_escape(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length) {

  if (!left || left_length == 0 || !right || right_length == 0) {
    return false;
  }

  uint64_t left_token_length = 0;

  if (left[left_length - 1] == '\\'
      && right_length >= 3 && right[0] == '\''
      && rtf_ascii_hex(right[1]) && rtf_ascii_hex(right[2])) {
    left_token_length = 1;
  }
  else if (left_length >= 2 && left[left_length - 2] == '\\'
           && left[left_length - 1] == '\''
           && right_length >= 2
           && rtf_ascii_hex(right[0]) && rtf_ascii_hex(right[1])) {
    left_token_length = 2;
  }
  else if (left_length >= 3 && left[left_length - 3] == '\\'
           && left[left_length - 2] == '\''
           && rtf_ascii_hex(left[left_length - 1])
           && rtf_ascii_hex(right[0])) {
    left_token_length = 3;
  }
  if (left_token_length == 0) {
    return false;
  }

  const uint64_t token_start = left_length - left_token_length;
  uint64_t backslashes = 0;
  uint64_t offset = token_start;

  do {
    backslashes++;
    if (offset == 0 || left[offset - 1] != '\\') {
      break;
    }
    offset--;
  } while (true);

  return (backslashes & 1) != 0;
}

// Identify a control word divided across a block boundary when the completed
// word already occurs in the parsed prefix. Repeated formatting controls give
// strong ordering evidence without relying on a fixed control-word dictionary.
//
static inline bool rtf_reassembly_split_repeated_control_word(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length) {

  if (!left || left_length == 0 || !right || right_length == 0) {
    return false;
  }

  uint64_t left_word_start = left_length;

  while (left_word_start != 0) {
    const uint8_t value = left[left_word_start - 1];

    if (!isalpha((unsigned char)value)
        && !isdigit((unsigned char)value) && value != '-') {
      break;
    }
    left_word_start--;
  }
  if (left_word_start == 0 || left_word_start == left_length
      || left[left_word_start - 1] != '\\') {
    return false;
  }

  const uint64_t slash_offset = left_word_start - 1;
  uint64_t backslashes = 1;
  uint64_t slash_scan = slash_offset;

  while (slash_scan != 0 && left[slash_scan - 1] == '\\') {
    backslashes++;
    slash_scan--;
  }
  if ((backslashes & 1) == 0) {
    return false;
  }

  uint8_t completed_word[64];
  const uint64_t left_word_length = left_length - left_word_start;

  if (left_word_length >= sizeof(completed_word)) {
    return false;
  }
  memcpy(completed_word, left + left_word_start,
         (size_t)left_word_length);

  uint64_t right_word_length = 0;

  while (right_word_length < right_length
         && left_word_length + right_word_length < sizeof(completed_word)) {
    const uint8_t value = right[right_word_length];

    if (!isalpha((unsigned char)value)
        && !isdigit((unsigned char)value) && value != '-') {
      break;
    }
    completed_word[left_word_length + right_word_length] = value;
    right_word_length++;
  }
  if (right_word_length == 0
      || (right_word_length < right_length
          && (isalpha((unsigned char)right[right_word_length])
              || isdigit((unsigned char)right[right_word_length])
              || right[right_word_length] == '-'))) {
    return false;
  }

  const uint64_t completed_length = left_word_length + right_word_length;
  uint64_t word_offset = 0;

  while (word_offset < completed_length
         && isalpha((unsigned char)completed_word[word_offset])) {
    word_offset++;
  }
  if (word_offset == 0) {
    return false;
  }
  if (word_offset < completed_length && completed_word[word_offset] == '-') {
    word_offset++;
    if (word_offset == completed_length
        || !isdigit((unsigned char)completed_word[word_offset])) {
      return false;
    }
  }
  while (word_offset < completed_length
         && isdigit((unsigned char)completed_word[word_offset])) {
    word_offset++;
  }
  if (word_offset != completed_length) {
    return false;
  }

  for (uint64_t offset = 0;
       offset + 1 + completed_length <= slash_offset; offset++) {
    if (left[offset] != '\\'
        || memcmp(left + offset + 1, completed_word,
                  (size_t)completed_length) != 0) {
      continue;
    }
    const uint8_t delimiter = left[offset + 1 + completed_length];

    if (isalpha((unsigned char)delimiter)
        || isdigit((unsigned char)delimiter) || delimiter == '-') {
      continue;
    }

    uint64_t preceding_backslashes = 1;
    uint64_t preceding_scan = offset;

    while (preceding_scan != 0 && left[preceding_scan - 1] == '\\') {
      preceding_backslashes++;
      preceding_scan--;
    }
    if ((preceding_backslashes & 1) != 0) {
      return true;
    }
  }
  return false;
}

// A stalled candidate may have joined two runs inside a repeated control
// word. An earlier matching word prefix motivates an alternative search;
// unfamiliar control words remain legal and are never rejected by this cue.
//
static inline bool rtf_reassembly_split_control_alternative(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length) {

  if (!left || left_length == 0 || !right || right_length == 0
      || !isalpha((unsigned char)right[0])) {
    return false;
  }
  uint64_t start = left_length;

  while (start != 0 && left_length - start < 64
         && isalpha((unsigned char)left[start - 1])) {
    start--;
  }
  if (start == 0 || start == left_length || left[start - 1] != '\\'
      || left_length - start >= 64) {
    return false;
  }
  uint64_t backslashes = 1;
  uint64_t scan = start - 1;

  while (scan != 0 && left[scan - 1] == '\\') {
    backslashes++;
    scan--;
  }
  if ((backslashes & 1) == 0
      || rtf_reassembly_split_repeated_control_word(
             left, left_length, right, right_length)) {
    return false;
  }
  const uint64_t name_length = left_length - start;

  for (uint64_t offset = 0; offset + 1 + name_length < start - 1;
       offset++) {
    if (left[offset] != '\\'
        || memcmp(left + offset + 1, left + start,
                  (size_t)name_length) != 0
        || !isalpha((unsigned char)left[offset + 1 + name_length])) {
      continue;
    }
    backslashes = 1;
    scan = offset;
    while (scan != 0 && left[scan - 1] == '\\') {
      backslashes++;
      scan--;
    }
    if ((backslashes & 1) != 0) {
      return true;
    }
  }
  return false;
}

// Compare the byte classes immediately surrounding a proposed boundary.
// Lower values indicate a more natural continuation of the current content.
//
static inline uint64_t rtf_reassembly_boundary_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length) {

  if (!left || left_length == 0 || !right || right_length == 0) {
    return UINT64_MAX;
  }

  uint64_t sample = RTF_REASSEMBLY_SEAM_BYTES;

  if (sample > left_length) {
    sample = left_length;
  }
  if (sample > right_length) {
    sample = right_length;
  }

  uint32_t left_classes[8] = {0};
  uint32_t right_classes[8] = {0};

  for (uint64_t index = 0; index < sample; index++) {
    left_classes[rtf_reassembly_byte_class(
        left[left_length - sample + index])]++;
    right_classes[rtf_reassembly_byte_class(right[index])]++;
  }

  uint64_t difference = 0;

  for (uint32_t category = 0; category < 8; category++) {
    difference += left_classes[category] > right_classes[category]
        ? left_classes[category] - right_classes[category]
        : right_classes[category] - left_classes[category];
  }
  return difference;
}

// Compare raw-byte and byte-bigram distributions across one block boundary.
// This preserves more local-order information than the coarse seam score.
//
static inline uint64_t rtf_reassembly_prefix_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *right, uint64_t right_length) {

  if (!left || left_length == 0 || !right || right_length == 0) {
    return UINT64_MAX;
  }

  uint64_t left_sample = RTF_REASSEMBLY_BRIDGE_BYTES;
  uint64_t right_sample = RTF_REASSEMBLY_BRIDGE_BYTES;

  if (left_sample > left_length) {
    left_sample = left_length;
  }
  if (right_sample > right_length) {
    right_sample = right_length;
  }

  uint16_t left_histogram[256] = {0};
  uint16_t right_histogram[256] = {0};
  uint16_t left_bigrams[RTF_REASSEMBLY_BIGRAM_BUCKETS] = {0};
  uint16_t right_bigrams[RTF_REASSEMBLY_BIGRAM_BUCKETS] = {0};
  const uint8_t *left_start = left + left_length - left_sample;

  for (uint64_t offset = 0; offset < left_sample; offset++) {
    left_histogram[left_start[offset]]++;
  }
  for (uint64_t offset = 0; offset < right_sample; offset++) {
    right_histogram[right[offset]]++;
  }
  for (uint64_t offset = 0; offset + 1 < left_sample; offset++) {
    const uint32_t bucket =
        ((uint32_t)left_start[offset] * UINT32_C(257)
         + left_start[offset + 1])
        % RTF_REASSEMBLY_BIGRAM_BUCKETS;

    left_bigrams[bucket]++;
  }
  for (uint64_t offset = 0; offset + 1 < right_sample; offset++) {
    const uint32_t bucket =
        ((uint32_t)right[offset] * UINT32_C(257) + right[offset + 1])
        % RTF_REASSEMBLY_BIGRAM_BUCKETS;

    right_bigrams[bucket]++;
  }

  uint64_t difference = 0;

  for (uint32_t value = 0; value < 256; value++) {
    difference += left_histogram[value] > right_histogram[value]
        ? left_histogram[value] - right_histogram[value]
        : right_histogram[value] - left_histogram[value];
  }
  for (uint32_t bucket = 0;
       bucket < RTF_REASSEMBLY_BIGRAM_BUCKETS; bucket++) {
    difference += UINT64_C(2)
        * (left_bigrams[bucket] > right_bigrams[bucket]
               ? left_bigrams[bucket] - right_bigrams[bucket]
               : right_bigrams[bucket] - left_bigrams[bucket]);
  }
  return difference;
}

// Compare bounded byte-class histograms across a proposed block boundary.
// Lower values indicate a more natural continuation of the current content.
//
static inline uint64_t rtf_reassembly_seam_cost(
    BlockVector *blockvector, int64_t apparent) {

  if (!blockvector || apparent < 0 || scalpel_state.blocksize == 0) {
    return UINT64_MAX;
  }

  const uint64_t data_length = blockvector_get_data_length(blockvector);
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(
      blockvector);
  const int64_t actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror, apparent);
  uint64_t available = 0;
  const uint8_t *source = (const uint8_t *)
      filemirror_actual_block_data_pointer(scalpel_state.filemirror, actual,
                                           &available);

  if (!data || data_length == 0 || !source || available == 0) {
    return UINT64_MAX;
  }

  return rtf_reassembly_boundary_cost(data, data_length, source, available);
}

// Order bounded displaced-block hypotheses using independent lexical and file
// type confidence rankings. Structural parsing remains the acceptance test.
//
static inline bool rtf_reassembly_choice_better(
    const RtfReassemblyChoice *candidate,
    const RtfReassemblyChoice *current,
    RtfReassemblyRanking ranking) {

  if (!candidate || !current) {
    return false;
  }
  if (ranking == RTF_REASSEMBLY_RANK_CONFIDENCE
      && candidate->confidence != current->confidence) {
    return candidate->confidence > current->confidence;
  }
  if (candidate->bridge_cost != current->bridge_cost) {
    return candidate->bridge_cost < current->bridge_cost;
  }
  if (ranking == RTF_REASSEMBLY_RANK_LEXICAL
      && candidate->confidence != current->confidence) {
    return candidate->confidence > current->confidence;
  }
  if (candidate->reserved != current->reserved) {
    return candidate->reserved < current->reserved;
  }
  return candidate->apparent < current->apparent;
}

// Retain the best bounded set of block choices in sorted order.
//
static inline void rtf_reassembly_retain_choice(
    RtfReassemblyChoice *choices, uint64_t *choice_count, uint64_t limit,
    const RtfReassemblyChoice *choice, RtfReassemblyRanking ranking) {

  if (!choices || !choice_count || !choice || limit == 0) {
    return;
  }

  uint64_t position = 0;

  while (position < *choice_count
         && !rtf_reassembly_choice_better(choice, &choices[position],
                                          ranking)) {
    position++;
  }
  if (position >= limit) {
    return;
  }

  uint64_t new_count = *choice_count;

  if (new_count < limit) {
    new_count++;
  }
  for (uint64_t move = new_count - 1; move > position; move--) {
    choices[move] = choices[move - 1];
  }
  choices[position] = *choice;
  *choice_count = new_count;
}

// Merge independently ranked choices without repeating an equivalent trial.
// A terminal-only trial remains distinct because it omits the physical suffix.
//
static inline void rtf_reassembly_append_unique_choice(
    RtfReassemblyChoice *choices, uint64_t *choice_count,
    uint64_t capacity, const RtfReassemblyChoice *choice) {

  if (!choices || !choice_count || !choice || *choice_count >= capacity) {
    return;
  }
  for (uint64_t index = 0; index < *choice_count; index++) {
    if (choices[index].apparent == choice->apparent
        && choices[index].terminal_only == choice->terminal_only) {
      return;
    }
  }
  choices[(*choice_count)++] = *choice;
}

// Compare byte and byte-bigram distributions across both sides of an inserted
// block. Bigrams retain local order that a byte histogram alone discards.
//
static inline uint64_t rtf_reassembly_bridge_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *middle, uint64_t middle_length,
    const uint8_t *right, uint64_t right_length) {

  const uint64_t left_cost = rtf_reassembly_prefix_cost(
      left, left_length, middle, middle_length);
  const uint64_t right_cost = rtf_reassembly_prefix_cost(
      middle, middle_length, right, right_length);

  if (left_cost == UINT64_MAX || right_cost == UINT64_MAX) {
    return UINT64_MAX;
  }
  return left_cost + right_cost;
}

// Preserve the line cadence used by hexadecimal RTF destinations across both
// sides of an inserted block. This distinguishes blocks whose byte histograms
// are identical but whose encoded-byte alignment is not.
//
static inline uint64_t rtf_reassembly_hex_bridge_cost(
    const uint8_t *left, uint64_t left_length,
    const uint8_t *middle, uint64_t middle_length,
    const uint8_t *right, uint64_t right_length) {

  if (!left || left_length == 0 || !middle || middle_length == 0
      || !right || right_length == 0) {
    return UINT64_MAX;
  }

  uint32_t gap_counts[RTF_REASSEMBLY_BRIDGE_BYTES + 1] = {0};
  uint64_t first_middle_newline = UINT64_MAX;
  uint64_t last_middle_newline = UINT64_MAX;
  uint64_t previous_middle_newline = UINT64_MAX;
  uint64_t modal_gap = 0;
  uint32_t modal_count = 0;

  for (uint64_t offset = 0; offset < middle_length; offset++) {
    const uint8_t value = middle[offset];

    if (!rtf_ascii_hex(value) && value != ' ' && value != '\t'
        && value != '\r' && value != '\n') {
      return UINT64_MAX;
    }
    if (value != '\n') {
      continue;
    }
    if (first_middle_newline == UINT64_MAX) {
      first_middle_newline = offset;
    }
    if (previous_middle_newline != UINT64_MAX) {
      const uint64_t gap = offset - previous_middle_newline;

      if (gap <= RTF_REASSEMBLY_BRIDGE_BYTES) {
        gap_counts[gap]++;
        if (gap_counts[gap] > modal_count) {
          modal_gap = gap;
          modal_count = gap_counts[gap];
        }
      }
    }
    previous_middle_newline = offset;
    last_middle_newline = offset;
  }
  if (modal_gap == 0 || first_middle_newline == last_middle_newline) {
    return UINT64_MAX;
  }

  uint64_t last_left_newline = UINT64_MAX;

  for (uint64_t offset = left_length; offset != 0; offset--) {
    if (left[offset - 1] == '\n') {
      last_left_newline = offset - 1;
      break;
    }
  }
  uint64_t first_right_newline = UINT64_MAX;

  for (uint64_t offset = 0; offset < right_length; offset++) {
    if (right[offset] == '\n') {
      first_right_newline = offset;
      break;
    }
  }
  if (last_left_newline == UINT64_MAX
      || first_right_newline == UINT64_MAX) {
    return UINT64_MAX;
  }

  const uint64_t left_gap = left_length - last_left_newline
                            + first_middle_newline;
  const uint64_t right_gap = middle_length - last_middle_newline
                             + first_right_newline;
  uint64_t cost = left_gap > modal_gap ? left_gap - modal_gap
                                       : modal_gap - left_gap;
  const uint64_t right_cost = right_gap > modal_gap
                                  ? right_gap - modal_gap
                                  : modal_gap - right_gap;

  if (right_cost > UINT64_MAX - cost) {
    return UINT64_MAX;
  }
  cost += right_cost;

  previous_middle_newline = UINT64_MAX;
  for (uint64_t offset = first_middle_newline;
       offset <= last_middle_newline; offset++) {
    if (middle[offset] != '\n') {
      continue;
    }
    if (previous_middle_newline != UINT64_MAX) {
      const uint64_t gap = offset - previous_middle_newline;
      const uint64_t gap_cost = gap > modal_gap ? gap - modal_gap
                                                : modal_gap - gap;

      if (gap_cost > UINT64_MAX - cost) {
        return UINT64_MAX;
      }
      cost += gap_cost;
    }
    previous_middle_newline = offset;
  }
  return cost;
}

// Confirm that a statistically unusual physical block remains a valid
// continuation of the RTF prefix and suffix assembled so far.
//
static inline bool rtf_reassembly_suffix_consumes_block(
    const CarveInfo *candidate, uint64_t gap_slot,
    const int64_t *suffix, uint64_t suffix_count,
    int64_t apparent) {

  if (!candidate || !candidate->b || !suffix || apparent < 0
      || scalpel_state.blocksize == 0
      || gap_slot > UINT64_MAX / scalpel_state.blocksize
      || suffix_count > UINT64_MAX - gap_slot - 1) {
    return false;
  }
  const uint64_t trial_blocks = gap_slot + suffix_count + 1;

  if (trial_blocks > SIZE_MAX / scalpel_state.blocksize) {
    return false;
  }
  const uint64_t trial_length = trial_blocks
                                * (uint64_t)scalpel_state.blocksize;
  const uint64_t current_start = (trial_blocks - 1)
                                 * (uint64_t)scalpel_state.blocksize;
  const uint64_t prefix_length = gap_slot
                                 * (uint64_t)scalpel_state.blocksize;
  const uint8_t *parent_data = (const uint8_t *)
      blockvector_get_data_pointer(candidate->b);

  if (!parent_data
      || prefix_length > blockvector_get_data_length(candidate->b)) {
    return false;
  }
  uint8_t *trial_data = (uint8_t *)malloc((size_t)trial_length);

  check_memory_allocation(trial_data, __LINE__, __FILE__,
                          "RTF suffix continuation probe");
  memcpy(trial_data, parent_data, (size_t)prefix_length);

  for (uint64_t slot = 0; slot <= suffix_count; slot++) {
    const int64_t block_apparent = slot < suffix_count
        ? suffix[slot] : apparent;
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, block_apparent);
    uint64_t source_length = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                             actual, &source_length);

    if (actual < 0 || !source || source_length == 0) {
      free(trial_data);
      return false;
    }
    const uint64_t copy_length = source_length < scalpel_state.blocksize
        ? source_length : scalpel_state.blocksize;
    uint8_t *destination = trial_data + prefix_length
                           + slot * (uint64_t)scalpel_state.blocksize;

    memcpy(destination, source, (size_t)copy_length);
    if (copy_length < scalpel_state.blocksize) {
      memset(destination + copy_length, 0,
             (size_t)(scalpel_state.blocksize - copy_length));
    }
  }

  bool validates = false;
  bool promising = false;
  uint64_t validates_to = 0;

  rtf_file_validate((char *)trial_data, trial_length,
                    &validates, &validates_to, &promising,
                    candidate->needleidx, scalpel_state.blocksize,
                    NULL);
  free(trial_data);
  return (validates && validates_to >= current_start)
         || (promising && validates_to + 1 == trial_length);
}

// Explore one parser proven partial without replacing the established
// candidate path. The clone passes through the same reassembly function, so
// validation, checkpointing, and output handling remain centralized.
//
static inline bool rtf_reassembly_explore_partial(
    ThreadWork *work, CarveInfo **candidate,
    BlockVector *partial, uuid_string_t uuidp,
    uuid_string_t uuidc) {

  if (!work || !candidate || !*candidate || !partial) {
    free_blockvector(&partial);
    return false;
  }

  CarveInfo *branch = (CarveInfo *)malloc(sizeof(*branch));

  check_memory_allocation(branch, __LINE__, __FILE__,
                          "RTF partial candidate");
  memcpy(branch, *candidate, sizeof(*branch));
  branch->b = partial;
  // A branch can join the checkpoint queue independently of its parent.
  branch->best_choices = malloc(sizeof(Queue));
  check_memory_allocation(branch->best_choices, __LINE__, __FILE__,
                          "RTF partial block choices");
  init_queue(branch->best_choices, sizeof(int64_t), true, NULL, true);
  branch->clone = true;
  branch->cloned = true;
  branch->partial_artifact_written = false;
  branch->newblock = -1;
  branch->no_initial_block_extension = false;
  branch->inprogress_pathname[0] = 0;
  uuid_generate_random(branch->clone_binuuid);
  gen_carve_hash_key(branch->carvehashkey, branch);
  (*candidate)->cloned = true;

  uuid_string_t branch_uuidc;

  uuid_unparse_lower(branch->clone_binuuid, branch_uuidc);
  rtf_reassembly(work, &branch, uuidp, branch_uuidc);

  // A checkpoint transfers the branch to the promising queue without
  // clearing the caller's pointer. In every other path reassembly consumes it.
  if (branch
      && atomic_load_explicit(&REASS_RETURN_TO_IDLE,
                              memory_order_acquire)) {
    branch = NULL;
  }
  if (branch) {
    destroy_candidate(&branch);
  }
  if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
    return true;
  }
  if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)
      && reassembly_time_to_checkpoint(work->id, *candidate,
                                       uuidp, uuidc)) {
    return true;
  }
  return false;
}

// Preserve a complete adjacent interpretation when the gap heuristic's better
// lookahead is already in the selected partial. The caller charges spare space
// in its existing hypothesis budget; neither the partial nor its search changes.
//
static inline bool rtf_reassembly_write_adjacent_hypothesis(
    CarveInfo **candidate, BlockVector *partial) {

  if (!candidate || !*candidate || !partial
      || !scalpel_state.write_promising || scalpel_state.blocksize == 0) {
    return false;
  }
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t blocks = blockvector_get_num_blocks(partial);
  const uint64_t length = blockvector_get_data_length(partial);
  const uint64_t maximum_size =
      scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE;

  if (blocks == 0 || blocks >= UINT64_MAX / blocksize
      || length != blocks * blocksize
      || length >= maximum_size) {
    return false;
  }
  const int64_t previous_actual = blockvector_get_actual_blocknumber(
      partial, blocks - 1);
  const uint64_t actual_blocks = CEILDIV(
      filemirror_filesize(scalpel_state.filemirror), blocksize);

  if (previous_actual < 0 || previous_actual > INT64_MAX - 2
      || (uint64_t)(previous_actual + 2) >= actual_blocks) {
    return false;
  }
  const int64_t adjacent_actual = previous_actual + 1;
  const int64_t lookahead_actual = adjacent_actual + 1;
  const int64_t adjacent_apparent = filemirror_apparent_blocknumber(
      scalpel_state.filemirror, adjacent_actual);
  const int64_t lookahead_apparent = filemirror_apparent_blocknumber(
      scalpel_state.filemirror, lookahead_actual);

  if (adjacent_apparent < 0 || lookahead_apparent < 0
      || filemirror_actual_block_covered(scalpel_state.filemirror,
                                          adjacent_actual)
      || filemirror_actual_block_covered(scalpel_state.filemirror,
                                          lookahead_actual)
      || apparent_block_in_blockvector(partial, adjacent_apparent)
      || !apparent_block_in_blockvector(partial, lookahead_apparent)) {
    return false;
  }
  uint64_t adjacent_length = 0;
  uint64_t lookahead_length = 0;
  const uint8_t *adjacent_data = (const uint8_t *)
      filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                           adjacent_actual, &adjacent_length);
  const uint8_t *lookahead_data = (const uint8_t *)
      filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                           lookahead_actual, &lookahead_length);
  const uint8_t *prefix_data = (const uint8_t *)
      blockvector_get_data_pointer(partial);

  if (!prefix_data || !adjacent_data || !lookahead_data
      || adjacent_length == 0 || lookahead_length == 0
      || (adjacent_length >= 5 && memcmp(adjacent_data, "{\\rtf", 5) == 0)
      || rtf_reassembly_boundary_cost(prefix_data, length, adjacent_data,
                                       adjacent_length) <= RTF_REASSEMBLY_SEAM_BYTES
      || rtf_reassembly_boundary_cost(prefix_data, length, lookahead_data,
                                       lookahead_length) > RTF_REASSEMBLY_SEAM_BYTES
      || (rtf_reassembly_hex_window(prefix_data, length, true)
          && rtf_reassembly_hex_window(adjacent_data, adjacent_length, false)
          && rtf_reassembly_hex_window(lookahead_data, lookahead_length, false))) {
    return false;
  }
  BlockVector *hypothesis = NULL;
  uint64_t extension = adjacent_length < blocksize ? adjacent_length : blocksize;

  if (extension > maximum_size - length) {
    extension = maximum_size - length;
  }
  const uint64_t trial_length = length + extension;

  clone_blockvector(partial, &hypothesis, false);
  resize_blockvector(hypothesis, blocks + 1);
  blockvector_set_apparent_blocknumber(hypothesis, blocks, adjacent_apparent);
  // Materialization reads whole mapped blocks but preserves this capped extent.
  blockvector_set_data_length(hypothesis, trial_length);
  inflate_blockvector(hypothesis);

  bool validates = false;
  bool promising = false;
  uint64_t validates_to = 0;

  rtf_file_validate(blockvector_get_data_pointer(hypothesis),
                    blockvector_get_data_length(hypothesis),
                    &validates, &validates_to, &promising,
                    (*candidate)->needleidx, scalpel_state.blocksize,
                    (*candidate)->carvehashkey);
  if (!validates || validates_to < length
      || validates_to >= maximum_size
      || validates_to >= blockvector_get_data_length(hypothesis)) {
    free_blockvector(&hypothesis);
    return false;
  }
  blockvector_set_data_length(hypothesis, validates_to + 1);

  BlockVector *parent = (*candidate)->b;
  const CarveInfoFlavor saved_flavor = (*candidate)->flavor;
  const uint64_t saved_validates_to = (*candidate)->best_validates_to;

  (*candidate)->b = hypothesis;
  (*candidate)->flavor = PROMISING;
  (*candidate)->best_validates_to = validates_to;
  write_candidate(candidate, true);
  (*candidate)->b = parent;
  (*candidate)->flavor = saved_flavor;
  (*candidate)->best_validates_to = saved_validates_to;
  free_blockvector(&hypothesis);
  return true;
}

// Verify one preflight-bounded ZIP member. A false declared size permits only
// one detection byte beyond its declared output, before any normal parser call.
//
static inline bool rtf_structure_member(const uint8_t *data,
    const ZipEntry *entry) {

  if (entry->method == ZIP_METHOD_STORED) {
    return entry->compressed_size == entry->uncompressed_size
        && zip_crc32(data + entry->data_offset, entry->compressed_size) == entry->crc32;
  }
  if (entry->method != ZIP_METHOD_DEFLATE) {
    return false;
  }
  z_stream stream = {0};
  uint8_t output[4096];
  uLong crc = crc32(0L, Z_NULL, 0);
  if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) {
    return false;
  }
  stream.next_in = (Bytef *)(data + entry->data_offset);
  stream.avail_in = (uInt)entry->compressed_size;
  bool valid = false;
  while (stream.total_out <= entry->uncompressed_size) {
    const uint64_t remaining = entry->uncompressed_size - stream.total_out;
    const uInt capacity = remaining < sizeof(output)
        ? (uInt)remaining + 1 : sizeof(output);
    stream.next_out = output;
    stream.avail_out = capacity;
    const int status = inflate(&stream, Z_NO_FLUSH);
    const uInt produced = capacity - stream.avail_out;
    if (stream.total_out > entry->uncompressed_size) {
      break;
    }
    crc = crc32(crc, output, produced);
    if (status == Z_STREAM_END) {
      valid = stream.total_out == entry->uncompressed_size
          && stream.total_in == entry->compressed_size && (uint32_t)crc == entry->crc32;
      break;
    }
    if (status != Z_OK || (produced == 0 && stream.avail_in == 0)) {
      break;
    }
  }
  inflateEnd(&stream);
  return valid;
}

// Preflight one closed theme wholly inside the retained suffix. Reject every
// other possible deep destination; only a small, single-layout stored/DEFLATE
// package can enter this optional pass. Verification uses the same immutable
// bytes after reserving expanded work. This never changes RTF acceptance.
//
static inline bool rtf_structure_theme_check(const uint8_t *data,
    uint64_t length, uint64_t inserted_end, uint64_t prefix_end,
    uint64_t *work, bool verify) {

  if (!data || !work || length > RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT
      || inserted_end > prefix_end || prefix_end > length) {
    return false;
  }
  const char *deny[] = {"\\pict", "\\objdata", "\\bin"};
  uint64_t begin = 0, end = 0, themes = 0;
  for (uint64_t at = 0; at < length; at++) {
    if (data[at] != '\\') {
      continue;
    }
    for (size_t i = 0; i < sizeof(deny) / sizeof(deny[0]); i++) {
      const size_t n = strlen(deny[i]);
      if (n <= length - at && memcmp(data + at, deny[i], n) == 0) {
        return false;
      }
    }
    if (length - at < 10 || memcmp(data + at, "\\themedata", 10) != 0) {
      continue;
    }
    if (++themes != 1 || at < 3 || at - 3 < inserted_end
        || memcmp(data + at - 3, "{\\*", 3) != 0) {
      return false;
    }
    begin = at + 10;
    if (begin == length || (data[begin] != ' ' && data[begin] != '\r'
        && data[begin] != '\n' && data[begin] != '\t')) {
      return false;
    }
    end = begin;
    while (end < prefix_end && (rtf_ascii_hex(data[end]) || data[end] == ' '
        || data[end] == '\r' || data[end] == '\n' || data[end] == '\t')) {
      end++;
    }
    if (end == prefix_end || data[end] != '}') {
      return false;
    }
  }
  if (themes != 1) {
    return false;
  }
  uint8_t *decoded = NULL;
  uint64_t size = 0, failure = 0;
  if (!rtf_decode_hex(data + begin, end - begin, &decoded, &size, &failure)) {
    return false;
  }
  ZipLayout layout = {0};
  uint64_t endings = 0;
  for (uint64_t at = 0; at + 4 <= size; at++) {
    endings += zip_read_le32(decoded + at) == ZIP_EOCD_SIGNATURE;
  }
  bool valid = size >= ZIP_EOCD_SIZE
      && endings == 1
      && size <= RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT
      && zip_parse_eocd(decoded, size, size - ZIP_EOCD_SIZE, &layout)
      && !layout.zip64 && !layout.leading_bytes && !layout.encrypted
      && layout.entry_count > 0 && layout.entry_count <= 16
      && layout.archive_size == size
      && zip_parse_central_directory(decoded, size, &layout, &failure)
      && layout.central_offset == layout.observed_central_offset;
  uint64_t expanded = 0, previous = 0;
  for (uint64_t i = 0; valid && i < layout.entry_count; i++) {
    ZipEntry *entry = &layout.entries[i];
    uint64_t start = 0;
    valid = !entry->encrypted && !entry->zip64_sizes
        && !(entry->flags & ~UINT16_C(0x0806))
        && (entry->method == ZIP_METHOD_STORED || entry->method == ZIP_METHOD_DEFLATE)
        && entry->uncompressed_size <= RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT - expanded
        && entry->local_offset == previous
        && rtf_zip_repair_local(decoded, layout.central_offset, previous, entry, &start)
        && zip_range_available(layout.central_offset, start, entry->compressed_size);
    if (valid) {
      expanded += entry->uncompressed_size;
      previous = start + entry->compressed_size;
      if (verify) {
        entry->data_offset = start;
        valid = rtf_structure_member(decoded, entry);
      }
    }
  }
  valid = valid && previous == layout.central_offset;
  if (valid) {
    // Reserve input and four expanded passes before decoding. The strict
    // proof plus at most three normal parses fit; each malformed member gets
    // at most one additional detection byte.
    *work = length + 4 * expanded + layout.entry_count;
  }
  zip_layout_clear(&layout);
  free(decoded);
  return valid;
}

// Calculate the proof-work reservation without entering a decompressor.
//
static inline bool rtf_structure_theme_bounds(const uint8_t *data,
    uint64_t length, uint64_t inserted_end, uint64_t prefix_end, uint64_t *work) {

  return rtf_structure_theme_check(data, length, inserted_end, prefix_end, work, false);
}
// Verify the preflighted package with bounded actual output and member CRCs.
//
static inline bool rtf_structure_theme_verify(const uint8_t *data, uint64_t length) {

  uint64_t work = 0;
  return rtf_structure_theme_check(data, length, 0, length, &work, true);
}

// Give the first saved partial choices one block of adjacent context without
// replacing the selected child. This optional pass spends only leftover output
// capacity, with independent input-byte/block limits before the PARTIAL barrier.
// Complete interpretations remain PROMISING because syntax is not provenance.
//
static inline uint64_t rtf_reassembly_write_terminal_context(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    const int64_t *suffix, uint64_t suffix_count,
    const RtfReassemblyChoice *choices, uint64_t choice_count,
    uint64_t capacity, uint64_t *bytes, bool actual_budget,
    uint64_t *offered, bool structure_proof) {

  if (!candidate || !*candidate || !parent || !suffix || !choices || !bytes
      || *bytes > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT
      || !scalpel_state.write_promising || scalpel_state.blocksize == 0
      || gap_slot == 0 || suffix_count == 0 || capacity == 0
      || gap_slot > RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT - 3
      || suffix_count > RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT - gap_slot - 2) {
    return 0;
  }
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t blocks = gap_slot + 1 + suffix_count;
  if (blocksize > RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT / (blocks + 1)
      || gap_slot > blockvector_get_num_blocks(parent)
      || gap_slot * blocksize > blockvector_get_data_length(parent)) {
    return 0;
  }
  const uint64_t length = blocks * blocksize;
  const uint64_t maximum =
      scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE;
  const uint64_t minimum =
      scalpel_state.search_specs[(*candidate)->needleidx].MINIMUMSIZE;
  if (length >= maximum) {
    return 0;
  }
  const int64_t apparent_blocks = filemirror_apparent_blocks(
      scalpel_state.filemirror);
  if (suffix[suffix_count - 1] < 0
      || suffix[suffix_count - 1] >= apparent_blocks) {
    return 0;
  }
  const int64_t last_actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror, suffix[suffix_count - 1]);
  const uint64_t actual_blocks = CEILDIV(
      filemirror_filesize(scalpel_state.filemirror), blocksize);
  if (last_actual < 0 || last_actual == INT64_MAX
      || (uint64_t)(last_actual + 1) >= actual_blocks) {
    return 0;
  }
  int64_t mapping[RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT];
  for (uint64_t slot = 0; slot < gap_slot; slot++) {
    mapping[slot] = blockvector_get_apparent_blocknumber(parent, slot);
  }
  for (uint64_t slot = 0; slot < suffix_count; slot++) {
    mapping[gap_slot + 1 + slot] = suffix[slot];
  }
  mapping[blocks] = filemirror_apparent_blocknumber(
      scalpel_state.filemirror, last_actual + 1);
  uint8_t *data = malloc((size_t)(length + blocksize));
  check_memory_allocation(data, __LINE__, __FILE__, "RTF terminal context");
  uint64_t written = 0;
  if (capacity > RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT) {
    capacity = RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT;
  }
  if (choice_count > RTF_REASSEMBLY_PARTIAL_HYPOTHESIS_LIMIT) {
    choice_count = RTF_REASSEMBLY_PARTIAL_HYPOTHESIS_LIMIT;
  }
  for (uint64_t index = 0; index < choice_count && written < capacity; index++) {
    if (choices[index].terminal_only) {
      continue;
    }
    // Preserve the incumbent reservation policy; supplemental trials charge
    // actual parser calls. The optional meter records work for the shared cap.
    const uint64_t charge = actual_budget ? length
        : length + 2 * (length + blocksize);
    if (charge > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - *bytes) {
      break;
    }
    if (!actual_budget) {
      *bytes += charge;
    }
    mapping[gap_slot] = choices[index].apparent;
    uint64_t extension = blocksize;
    bool available = true;
    for (uint64_t slot = 0; available && slot <= blocks; slot++) {
      const int64_t apparent = mapping[slot];
      const int64_t actual = apparent < 0 || apparent >= apparent_blocks
          ? -1 : filemirror_actual_blocknumber(
          scalpel_state.filemirror, apparent);
      if (actual < 0 || (uint64_t)actual >= actual_blocks
          || filemirror_apparent_blocknumber(scalpel_state.filemirror, actual)
                 != apparent
          || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
        available = false;
        break;
      }
      for (uint64_t previous = 0; previous < slot; previous++) {
        if (mapping[previous] == apparent) {
          available = false;
          break;
        }
      }
      uint64_t source_length = 0;
      const uint8_t *source = available ? (const uint8_t *)
          filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                               actual, &source_length) : NULL;
      if (!source || source_length == 0
          || (slot < blocks && source_length != blocksize)
          || ((slot == gap_slot || slot == blocks) && source_length >= 5
              && memcmp(source, "{\\rtf", 5) == 0)) {
        available = false;
        break;
      }
      uint64_t count = blocksize;
      if (slot == blocks) {
        if (extension > source_length) {
          extension = source_length;
        }
        if (extension > maximum - length) {
          extension = maximum - length;
        }
        count = extension;
      }
      memcpy(data + slot * blocksize, source, (size_t)count);
    }
    if (!available) {
      continue;
    }
    if (structure_proof) {
      const uint8_t *parent_data = (const uint8_t *)blockvector_get_data_pointer(parent);
      uint64_t proof_work = 0;
      if (!rtf_structure_font_witness(parent_data, blockvector_get_data_length(parent),
              scalpel_state.blocksize, gap_slot, data + gap_slot * blocksize, blocksize)
          || !rtf_structure_theme_bounds(data, length + extension,
              (gap_slot + 1) * blocksize, length, &proof_work)
          || proof_work > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - *bytes) {
        continue;
      }
      *bytes += proof_work;
      if (!rtf_structure_theme_verify(data, length + extension)
          || length > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - *bytes) {
        continue;
      }
    }
    else {
      // Input-byte limits alone do not bound embedded image/archive decoding.
      // Conservatively leave any possible deep destination to the existing search;
      // even a literal/escaped occurrence may opt out of this optional shortcut.
      bool deep = false;
      const char *destinations[] = {"\\pict", "\\objdata", "\\themedata"};
      for (uint64_t offset = 0; !deep && offset < length + extension; offset++) {
        if (data[offset] != '\\') {
          continue;
        }
        for (uint64_t word = 0;
             word < sizeof(destinations) / sizeof(destinations[0]); word++) {
          const size_t size = strlen(destinations[word]);
          if (size <= length + extension - offset
              && memcmp(data + offset, destinations[word], size) == 0) {
            deep = true;
            break;
          }
        }
      }
      if (deep) {
        continue;
      }
    }
    bool validates = false;
    bool promising = false;
    uint64_t validates_to = 0;
    if (actual_budget) {
      *bytes += length;
    }
    if (offered) {
      *offered += length;
    }
    rtf_file_validate((char *)data, length, &validates, &validates_to,
                      &promising, (*candidate)->needleidx,
                      scalpel_state.blocksize, (*candidate)->carvehashkey);
    if (validates || !promising || validates_to != length - 1) {
      continue;
    }
    validates = false;
    promising = false;
    validates_to = 0;
    if (actual_budget) {
      if (length + extension > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - *bytes) {
        break;
      }
      *bytes += length + extension;
    }
    if (offered) {
      *offered += length + extension;
    }
    rtf_file_validate((char *)data, length + extension, &validates, &validates_to,
                      &promising, (*candidate)->needleidx,
                      scalpel_state.blocksize, (*candidate)->carvehashkey);
    if (!validates || validates_to < length
        || validates_to >= length + extension || validates_to + 1 < minimum) {
      continue;
    }
    const uint64_t complete_length = validates_to + 1;
    bool shorter = false;
    if (data[complete_length - 1] == 0 && complete_length > minimum
        && written + 1 < capacity
        && (!actual_budget || complete_length - 1
                <= RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - *bytes)) {
      validates = false;
      promising = false;
      validates_to = 0;
      if (actual_budget) {
        *bytes += complete_length - 1;
      }
      if (offered) {
        *offered += complete_length - 1;
      }
      rtf_file_validate((char *)data, complete_length - 1,
                        &validates, &validates_to, &promising,
                        (*candidate)->needleidx, scalpel_state.blocksize,
                        (*candidate)->carvehashkey);
      shorter = validates && validates_to == complete_length - 2;
    }
    BlockVector *hypothesis = NULL;
    init_blockvector(scalpel_state.filemirror, &hypothesis, blocks + 1, false);
    for (uint64_t slot = 0; slot <= blocks; slot++) {
      blockvector_set_apparent_blocknumber(hypothesis, slot, mapping[slot]);
    }
    blockvector_set_data_length(hypothesis, complete_length);
    inflate_blockvector(hypothesis);
    const uint8_t *materialized = (const uint8_t *)
        blockvector_get_data_pointer(hypothesis);
    if (!materialized || blockvector_get_data_length(hypothesis) != complete_length
        || memcmp(materialized, data, (size_t)complete_length) != 0) {
      free_blockvector(&hypothesis);
      continue;
    }
    const CarveInfoFlavor saved_flavor = (*candidate)->flavor;
    const uint64_t saved_validates_to = (*candidate)->best_validates_to;
    (*candidate)->b = hypothesis;
    (*candidate)->flavor = PROMISING;
    if (shorter) {
      blockvector_set_data_length(hypothesis, complete_length - 1);
      (*candidate)->best_validates_to = complete_length - 2;
      write_candidate(candidate, true);
      written++;
    }
    blockvector_set_data_length(hypothesis, complete_length);
    (*candidate)->best_validates_to = complete_length - 1;
    write_candidate(candidate, true);
    written++;
    (*candidate)->b = parent;
    (*candidate)->flavor = saved_flavor;
    (*candidate)->best_validates_to = saved_validates_to;
    free_blockvector(&hypothesis);
  }
  free(data);
  return written;
}

static inline uint64_t rtf_reassembly_write_terminal_continuations(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    const int64_t *suffix, uint64_t suffix_count,
    const RtfReassemblyChoice *choices, uint64_t choice_count,
    uint64_t capacity) {

  uint64_t reserved = 0, offered = 0;
  const uint64_t limit = capacity < RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT
      ? capacity : RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT;
  const uint64_t written = rtf_reassembly_write_terminal_context(candidate, parent, gap_slot,
      suffix, suffix_count, choices, choice_count, limit, &reserved, false, &offered, false);
  return written + rtf_reassembly_write_terminal_context(candidate, parent, gap_slot,
      suffix, suffix_count, choices, choice_count, limit - written, &offered, true, NULL, true);
}

// After contiguous extension stalls, two adjacent physical blocks can belong
// in the opposite order. Offer this one bounded permutation without replacing
// the old path or treating syntax as provenance.
static inline uint64_t rtf_reassembly_write_adjacent_swap(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    uint64_t capacity) {
  const uint64_t blocksize = scalpel_state.blocksize;
  if (!candidate || !*candidate || !parent || capacity == 0
      || !scalpel_state.write_promising || blocksize == 0 || gap_slot == 0
      || gap_slot > RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT - 2
      || gap_slot != blockvector_get_num_blocks(parent)
      || blocksize > RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT / (gap_slot + 2)) {
    return 0;
  }
  const uint64_t prefix_length = gap_slot * blocksize;
  const uint64_t length = (gap_slot + 2) * blocksize;
  const uint64_t maximum = scalpel_state.search_specs[
      (*candidate)->needleidx].MAXIMUMSIZE;
  const uint8_t *prefix = (const uint8_t *)blockvector_get_data_pointer(parent);
  const int64_t left = blockvector_get_actual_blocknumber(parent, gap_slot - 1);
  const uint64_t actual_blocks = CEILDIV(
      filemirror_filesize(scalpel_state.filemirror), blocksize);
  const int64_t apparent_blocks = filemirror_apparent_blocks(
      scalpel_state.filemirror);
  if (!prefix || blockvector_get_data_length(parent) != prefix_length
      || length > maximum || left < 0 || left > INT64_MAX - 2
      || (uint64_t)left + 2 >= actual_blocks || apparent_blocks <= 0) {
    return 0;
  }
  uint8_t *data = (uint8_t *)malloc((size_t)(length + blocksize));
  check_memory_allocation(data, __LINE__, __FILE__, "RTF adjacent swap");
  memcpy(data, prefix, (size_t)prefix_length);
  int64_t apparent[2];
  for (unsigned i = 0; i < 2; i++) {
    const int64_t actual = left + 2 - i;
    uint64_t available = 0;
    apparent[i] = filemirror_apparent_blocknumber(
        scalpel_state.filemirror, actual);
    if (apparent[i] < 0 || apparent[i] >= apparent_blocks
        || filemirror_actual_blocknumber(
               scalpel_state.filemirror, apparent[i]) != actual
        || (i != 0 && apparent[i] == apparent[0])
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)
        || apparent_block_in_blockvector(parent, apparent[i])) {
      free(data);
      return 0;
    }
    const uint8_t *source = (const uint8_t *)filemirror_actual_block_data_pointer(
        scalpel_state.filemirror, actual, &available);
    if (!source || available != blocksize
        || (blocksize >= 5 && memcmp(source, "{\\rtf", 5) == 0)) {
      free(data);
      return 0;
    }
    memcpy(data + prefix_length + i * blocksize, source, (size_t)blocksize);
  }
  // Keep optional trials out of embedded decoders, including ambiguous syntax.
  const char *destinations[] = {"\\pict", "\\objdata", "\\themedata", "\\bin"};
  for (unsigned order = 0; order < 2; order++) {
    // First exclude an already complete physical-order interpretation. The
    // extra block is scratch space; both parser inputs remain at most 64 KiB.
    if (order == 0) {
      memcpy(data + length, data + prefix_length, (size_t)blocksize);
      memcpy(data + prefix_length, data + prefix_length + blocksize,
             (size_t)blocksize);
      memcpy(data + prefix_length + blocksize, data + length,
             (size_t)blocksize);
    }
    for (uint64_t at = 0; at < length; at++) {
      if (data[at] != '\\') {
        continue;
      }
      for (size_t i = 0; i < sizeof(destinations) / sizeof(destinations[0]); i++) {
        const size_t size = strlen(destinations[i]);
        if (size <= length - at && memcmp(data + at, destinations[i], size) == 0) {
          free(data);
          return 0;
        }
      }
    }
    if (order == 0) {
      bool direct_valid = false, direct_promising = false;
      uint64_t direct_to = 0;
      rtf_file_validate((char *)data, length, &direct_valid, &direct_to,
          &direct_promising, (*candidate)->needleidx, scalpel_state.blocksize,
          (*candidate)->carvehashkey);
      if (direct_valid) {
        free(data);
        return 0;
      }
      memcpy(data + length, data + prefix_length, (size_t)blocksize);
      memcpy(data + prefix_length, data + prefix_length + blocksize,
             (size_t)blocksize);
      memcpy(data + prefix_length + blocksize, data + length,
             (size_t)blocksize);
    }
  }
  bool valid = false, promising = false;
  uint64_t to = 0;
  rtf_file_validate((char *)data, prefix_length + blocksize, &valid, &to,
      &promising, (*candidate)->needleidx, scalpel_state.blocksize,
      (*candidate)->carvehashkey);
  if (valid || !promising || to + 1 != prefix_length + blocksize) {
    free(data);
    return 0;
  }
  rtf_file_validate((char *)data, length, &valid, &to, &promising,
      (*candidate)->needleidx, scalpel_state.blocksize,
      (*candidate)->carvehashkey);
  if (!valid || to < prefix_length + blocksize || to >= length) {
    free(data);
    return 0;
  }
  const uint64_t complete_length = to + 1;
  const uint64_t minimum = scalpel_state.search_specs[
      (*candidate)->needleidx].MINIMUMSIZE;
  if (complete_length < minimum) {
    free(data);
    return 0;
  }
  bool shorter = false;
  if (capacity > 1 && complete_length > minimum && data[complete_length - 1] == 0) {
    rtf_file_validate((char *)data, complete_length - 1, &valid, &to, &promising,
        (*candidate)->needleidx, scalpel_state.blocksize,
        (*candidate)->carvehashkey);
    shorter = valid && to + 1 == complete_length - 1;
  }
  BlockVector *hypothesis = NULL;
  init_blockvector(scalpel_state.filemirror, &hypothesis, gap_slot + 2, false);
  for (uint64_t slot = 0; slot < gap_slot; slot++) {
    blockvector_set_apparent_blocknumber(hypothesis, slot,
        blockvector_get_apparent_blocknumber(parent, slot));
  }
  for (unsigned i = 0; i < 2; i++) {
    blockvector_set_apparent_blocknumber(hypothesis, gap_slot + i, apparent[i]);
  }
  blockvector_set_data_length(hypothesis, complete_length);
  inflate_blockvector(hypothesis);
  const uint8_t *materialized = (const uint8_t *)
      blockvector_get_data_pointer(hypothesis);
  if (!materialized || blockvector_get_data_length(hypothesis) != complete_length
      || memcmp(materialized, data, (size_t)complete_length) != 0) {
    free_blockvector(&hypothesis);
    free(data);
    return 0;
  }
  const CarveInfoFlavor flavor = (*candidate)->flavor;
  const uint64_t best = (*candidate)->best_validates_to;
  (*candidate)->b = hypothesis;
  (*candidate)->flavor = PROMISING;
  uint64_t written = 0;
  if (shorter) {
    blockvector_set_data_length(hypothesis, complete_length - 1);
    (*candidate)->best_validates_to = complete_length - 2;
    write_candidate(candidate, true);
    written++;
  }
  blockvector_set_data_length(hypothesis, complete_length);
  (*candidate)->best_validates_to = complete_length - 1;
  write_candidate(candidate, true);
  written++;
  (*candidate)->b = parent;
  (*candidate)->flavor = flavor;
  (*candidate)->best_validates_to = best;
  free_blockvector(&hypothesis);
  free(data);
  return written;
}

// A locally displaced block may belong before an earlier accepted boundary,
// not just at the parser's eventual stall. Keep the old path and cap both the
// parser bytes and alternative publications; grammar alone is not provenance.
static inline uint64_t rtf_reassembly_write_earlier_local(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    uint64_t capacity) {
  const uint64_t bs = scalpel_state.blocksize;
  if (!candidate || !*candidate || !parent || !scalpel_state.write_promising
      || capacity == 0 || bs == 0 || gap_slot < 2
      || gap_slot > RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT - 2
      || gap_slot != blockvector_get_num_blocks(parent)
      || bs > RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT / (gap_slot + 2)) {
    return 0;
  }
  const uint64_t length = (gap_slot + 2) * bs;
  const uint64_t prefix_length = gap_slot * bs;
  const uint64_t window = length - bs;
  const uint64_t minimum = scalpel_state.search_specs[
      (*candidate)->needleidx].MINIMUMSIZE;
  const uint64_t maximum = scalpel_state.search_specs[
      (*candidate)->needleidx].MAXIMUMSIZE;
  const uint64_t actual_count = CEILDIV(
      filemirror_filesize(scalpel_state.filemirror), bs);
  const int64_t apparent_count = filemirror_apparent_blocks(
      scalpel_state.filemirror);
  const uint8_t *prefix = (const uint8_t *)blockvector_get_data_pointer(parent);
  const int64_t last = blockvector_get_actual_blocknumber(parent, gap_slot - 1);
  if (!prefix || blockvector_get_data_length(parent) != prefix_length
      || length > maximum || last < 0 || last > INT64_MAX - 2
      || (uint64_t)last + 2 >= actual_count || apparent_count <= 0) {
    return 0;
  }
  int64_t mapping[RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT];
  for (uint64_t slot = 0; slot < gap_slot; slot++) {
    mapping[slot] = blockvector_get_apparent_blocknumber(parent, slot);
    if (mapping[slot] < 0 || mapping[slot] >= apparent_count) {
      return 0;
    }
    const int64_t actual = blockvector_get_actual_blocknumber(parent, slot);
    if (actual < 0 || (uint64_t)actual >= actual_count
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, actual)
               != mapping[slot]
        || filemirror_actual_blocknumber(scalpel_state.filemirror,
                                         mapping[slot]) != actual
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
      return 0;
    }
    for (uint64_t prior = 0; prior < slot; prior++) {
      if (mapping[prior] == mapping[slot]) {
        return 0;
      }
    }
  }
  uint8_t *data = (uint8_t *)malloc((size_t)(2 * length));
  check_memory_allocation(data, __LINE__, __FILE__, "RTF earlier local trial");
  uint8_t *trial = data + length;
  memcpy(data, prefix, (size_t)prefix_length);
  for (unsigned i = 0; i < 2; i++) {
    const int64_t actual = last + 1 + i;
    const int64_t apparent = filemirror_apparent_blocknumber(
        scalpel_state.filemirror, actual);
    if (apparent < 0 || apparent >= apparent_count
        || filemirror_actual_blocknumber(scalpel_state.filemirror, apparent) != actual
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)
        || apparent_block_in_blockvector(parent, apparent)
        || (i && apparent == mapping[gap_slot])) {
      free(data);
      return 0;
    }
    uint64_t available = 0;
    const uint8_t *source = (const uint8_t *)filemirror_actual_block_data_pointer(
        scalpel_state.filemirror, actual, &available);
    if (!source || available != bs || (bs >= 5 && memcmp(source, "{\\rtf", 5) == 0)) {
      free(data);
      return 0;
    }
    mapping[gap_slot + i] = apparent;
    memcpy(data + prefix_length + i * bs, source, (size_t)bs);
  }
  const char *deep[] = {"\\pict", "\\objdata", "\\themedata", "\\bin"};
  for (uint64_t at = 0; at < length; at++) {
    if (data[at] != '\\') {
      continue;
    }
    for (size_t i = 0; i < sizeof(deep) / sizeof(deep[0]); i++) {
      const size_t n = strlen(deep[i]);
      if (n <= length - at && memcmp(data + at, deep[i], n) == 0) {
        free(data);
        return 0;
      }
    }
  }
  bool valid = false, promising = false;
  uint64_t to = 0;
  uint64_t bytes = length;
  rtf_file_validate((char *)data, length, &valid, &to, &promising,
      (*candidate)->needleidx, scalpel_state.blocksize, (*candidate)->carvehashkey);
  const bool completed_context = valid;
  const uint64_t extent = valid && to < length ? to + 1 : 0;
  if (completed_context) {
    // The owned window may contain post-root bytes. Query only the parsed
    // root, ending inside the first adjacent block, never that trailing data.
    if (extent <= prefix_length || extent > window) {
      free(data);
      return 0;
    }
    // Initial copy and validation are each bounded by the checked 64 KiB
    // window. Include both in the new branch's shared work allowance.
    bytes += length;
  }
  // Rank seams by the change in lexical fit, without using fixture identities.
  uint64_t seams[RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT];
  int64_t costs[RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT];
  uint64_t count = 0;
  for (uint64_t gap = 1; gap < gap_slot; gap++) {
    const uint64_t boundary = gap * bs;
    if (completed_context) {
      // Defer each optional query until its trial. Later queries must not
      // consume the shared allowance before an earlier accepted seam runs.
      seams[count++] = gap;
      continue;
    }
    // New optional seams keep their natural order. The original incomplete
    // path retains its lexical ranking and publication order unchanged.
    int64_t cost = 0;
    if (!completed_context) {
      const uint64_t bridge = rtf_reassembly_bridge_cost(data, boundary,
          data + window, bs, data + boundary, window - boundary);
      const uint64_t prior = rtf_reassembly_prefix_cost(data, boundary,
          data + boundary, window - boundary);
      cost = (int64_t)bridge - (int64_t)prior;
    }
    uint64_t at = count;
    while (at && costs[at - 1] > cost) {
      costs[at] = costs[at - 1];
      seams[at] = seams[at - 1];
      at--;
    }
    costs[at] = cost;
    seams[at] = gap;
    count++;
  }
  // Keep every earlier seam first. A completed root can also have a
  // displaced block immediately before its first adjacent closing block.
  if (completed_context) {
    seams[count++] = gap_slot;
  }
  if (capacity > RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT) {
    capacity = RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT;
  }
  uint64_t written = 0;
  for (uint64_t choice = 0; choice < count && written < capacity; choice++) {
    const uint64_t gap = seams[choice];
    if (completed_context && !rtf_reassembly_completed_local_cue(
            data, length, extent, (uint32_t)bs, gap, &bytes)) {
      continue;
    }
    if (length > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - bytes) {
      break;
    }
    if (completed_context) {
      // Reserve the permutation copy before touching its destination.
      bytes += length;
    }
    const uint64_t boundary = gap * bs;
    memcpy(trial, data, (size_t)boundary);
    memcpy(trial + boundary, data + window, (size_t)bs);
    memcpy(trial + boundary + bs, data + boundary, (size_t)(window - boundary));
    bool skip = false;
    for (uint64_t at = 0; at < length && !skip; at++) {
      if (completed_context) {
        if (bytes == RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT) {
          skip = true;
          break;
        }
        bytes++;
      }
      if (trial[at] != '\\') {
        continue;
      }
      for (size_t i = 0; i < sizeof(deep) / sizeof(deep[0]); i++) {
        const size_t n = strlen(deep[i]);
        if (completed_context && n <= length - at) {
          if (n > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - bytes) {
            skip = true;
            break;
          }
          bytes += n;
        }
        if (n <= length - at && memcmp(trial + at, deep[i], n) == 0) {
          skip = true;
          break;
        }
      }
    }
    if (skip) {
      continue;
    }
    if (completed_context
        && length > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - bytes) {
      break;
    }
    bytes += length;
    rtf_file_validate((char *)trial, length, &valid, &to, &promising,
        (*candidate)->needleidx, scalpel_state.blocksize, (*candidate)->carvehashkey);
    if (!valid || to < window || to >= length || to + 1 < minimum) {
      continue;
    }
    const uint64_t complete_length = to + 1;
    bool shorter = false;
    if (capacity - written > 1 && complete_length > minimum
        && trial[complete_length - 1] == 0
        && complete_length - 1 <= RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - bytes) {
      bytes += complete_length - 1;
      rtf_file_validate((char *)trial, complete_length - 1, &valid, &to, &promising,
          (*candidate)->needleidx, scalpel_state.blocksize, (*candidate)->carvehashkey);
      shorter = valid && to + 1 == complete_length - 1;
    }
    if (completed_context) {
      // Inflate may copy full mapped blocks; the final proof compares only
      // the parsed output. Reserve both before allocating or materializing.
      if (length + complete_length > RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - bytes) {
        break;
      }
      bytes += length + complete_length;
    }
    BlockVector *hypothesis = NULL;
    init_blockvector(scalpel_state.filemirror, &hypothesis, gap_slot + 2, false);
    for (uint64_t slot = 0; slot < gap_slot + 2; slot++) {
      const uint64_t from = slot < gap ? slot : slot == gap ? gap_slot + 1 : slot - 1;
      blockvector_set_apparent_blocknumber(hypothesis, slot, mapping[from]);
    }
    blockvector_set_data_length(hypothesis, complete_length);
    inflate_blockvector(hypothesis);
    const uint8_t *materialized = (const uint8_t *)blockvector_get_data_pointer(hypothesis);
    if (!materialized || blockvector_get_data_length(hypothesis) != complete_length
        || memcmp(materialized, trial, (size_t)complete_length) != 0) {
      free_blockvector(&hypothesis);
      continue;
    }
    const CarveInfoFlavor flavor = (*candidate)->flavor;
    const uint64_t best = (*candidate)->best_validates_to;
    (*candidate)->b = hypothesis;
    (*candidate)->flavor = PROMISING;
    if (shorter) {
      blockvector_set_data_length(hypothesis, complete_length - 1);
      (*candidate)->best_validates_to = complete_length - 2;
      write_candidate(candidate, true);
      written++;
    }
    blockvector_set_data_length(hypothesis, complete_length);
    (*candidate)->best_validates_to = complete_length - 1;
    write_candidate(candidate, true);
    written++;
    (*candidate)->b = parent;
    (*candidate)->flavor = flavor;
    (*candidate)->best_validates_to = best;
    free_blockvector(&hypothesis);
  }
  free(data);
  return written;
}

// A repaired interpretation can consume the old apparent end without closing
// its outer group. Retain bounded adjacent completions as alternatives, without
// displacing the old outputs or creating another recursive child search.
//
static inline uint64_t rtf_reassembly_write_completed_context_pass(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    const int64_t *suffix, uint64_t suffix_count,
    const RtfReassemblyChoice *choices, uint64_t choice_count,
    uint64_t capacity, uint64_t *bytes, bool actual_budget,
    uint64_t *offered) {

  if (!candidate || !*candidate || !parent || !suffix || !choices
      || !scalpel_state.write_promising || scalpel_state.blocksize == 0
      || !bytes || capacity == 0
      || gap_slot == 0 || suffix_count == 0 || choice_count == 0
      || choice_count > RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT * 6
      || gap_slot > RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT - 3
      || suffix_count > RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT - gap_slot - 2) {
    return 0;
  }
  if (scalpel_state.blocksize > RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT
                                  / (gap_slot + suffix_count + 2)
      || gap_slot > blockvector_get_num_blocks(parent)
      || gap_slot * (uint64_t)scalpel_state.blocksize
             > blockvector_get_data_length(parent)) {
    return 0;
  }
  int64_t context[RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT];
  memcpy(context, suffix, (size_t)suffix_count * sizeof(*suffix));
  uint64_t written = 0;
  if (capacity > RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT) {
    capacity = RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT;
  }
  const int64_t apparent_blocks = filemirror_apparent_blocks(
      scalpel_state.filemirror);
  const uint64_t actual_blocks = CEILDIV(
      filemirror_filesize(scalpel_state.filemirror), scalpel_state.blocksize);
  for (uint64_t depth = 0; depth < RTF_REASSEMBLY_COMPLETED_CONTEXT_LIMIT
       && written < capacity
       && *bytes < RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT; depth++) {
    written += rtf_reassembly_write_terminal_context(candidate, parent, gap_slot,
        context, suffix_count, choices, choice_count,
        capacity - written, bytes, actual_budget, offered, false);
    if (gap_slot + 2 + suffix_count >= RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT
        || context[suffix_count - 1] < 0
        || context[suffix_count - 1] >= apparent_blocks) {
      break;
    }
    const int64_t last_actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, context[suffix_count - 1]);
    if (last_actual < 0 || last_actual == INT64_MAX
        || (uint64_t)(last_actual + 1) >= actual_blocks) {
      break;
    }
    const int64_t next = filemirror_apparent_blocknumber(
        scalpel_state.filemirror, last_actual + 1);
    if (next < 0 || next >= apparent_blocks
        || filemirror_actual_blocknumber(scalpel_state.filemirror, next)
               != last_actual + 1
        || filemirror_actual_block_covered(scalpel_state.filemirror,
                                          last_actual + 1)) {
      break;
    }
    uint64_t length = 0;
    const uint8_t *data = (const uint8_t *)filemirror_actual_block_data_pointer(
        scalpel_state.filemirror, last_actual + 1, &length);
    if (!data || length != scalpel_state.blocksize
        || (length >= 5 && memcmp(data, "{\\rtf", 5) == 0)) {
      break;
    }
    bool duplicate = false;
    for (uint64_t slot = 0; slot < gap_slot; slot++) {
      if (blockvector_get_apparent_blocknumber(parent, slot) == next) {
        duplicate = true;
        break;
      }
    }
    for (uint64_t slot = 0; !duplicate && slot < suffix_count; slot++) {
      if (context[slot] == next) {
        duplicate = true;
      }
    }
    if (duplicate) {
      break;
    }
    context[suffix_count++] = next;
  }
  return written;
}

// Preserve the incumbent pass before trying choices excluded by terminal-only
// entries. Supplemental work shares the original actual-input and output caps.
static inline uint64_t rtf_reassembly_write_completed_context(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    const int64_t *suffix, uint64_t suffix_count,
    const RtfReassemblyChoice *choices, uint64_t choice_count) {

  if (!candidate || !*candidate || !parent || !suffix || !choices
      || !scalpel_state.write_promising || choice_count == 0
      || choice_count > RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT * 6) {
    return 0;
  }
  uint64_t reserved = 0;
  uint64_t offered = 0;
  uint64_t written = rtf_reassembly_write_completed_context_pass(
      candidate, parent, gap_slot, suffix, suffix_count, choices, choice_count,
      RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT, &reserved, false, &offered);
  if (written >= RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT
      || offered >= RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT) {
    return written;
  }
  RtfReassemblyChoice extra[RTF_REASSEMBLY_PARTIAL_HYPOTHESIS_LIMIT];
  uint64_t eligible = 0;
  uint64_t count = 0;
  for (uint64_t i = 0; i < choice_count
       && eligible < RTF_REASSEMBLY_PARTIAL_HYPOTHESIS_LIMIT; i++) {
    if (!choices[i].terminal_only) {
      eligible++;
      if (i >= RTF_REASSEMBLY_PARTIAL_HYPOTHESIS_LIMIT) {
        extra[count++] = choices[i];
      }
    }
  }
  return written + rtf_reassembly_write_completed_context_pass(
      candidate, parent, gap_slot, suffix, suffix_count, extra, count,
      RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT - written, &offered, true, NULL);
}

// Test one parser-located physical gap after an inserted block. A complete RTF
// proves the reconstructed bytes are structurally valid, but not that the block
// mapping is unique, so successful hypotheses remain PROMISING.
//
static inline bool rtf_reassembly_write_composed_hypothesis(
    CarveInfo **candidate, BlockVector *parent, uint64_t gap_slot,
    int64_t inserted_apparent, const int64_t *suffix,
    uint64_t suffix_count, uint64_t skipped_suffix,
    uint8_t *trial_data, uint64_t trial_length) {

  if (!candidate || !*candidate || !parent || !suffix || !trial_data
      || scalpel_state.blocksize == 0 || inserted_apparent < 0
      || skipped_suffix >= suffix_count
      || suffix_count - skipped_suffix <= 1
      || gap_slot > UINT64_MAX - skipped_suffix - 1) {
    return false;
  }
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t skipped_block = gap_slot + 1 + skipped_suffix;

  if (skipped_block > UINT64_MAX / blocksize) {
    return false;
  }
  const uint64_t skipped_offset = skipped_block * blocksize;

  if (skipped_offset > trial_length
      || blocksize > trial_length - skipped_offset) {
    return false;
  }
  const int64_t skipped_actual = filemirror_actual_blocknumber(
      scalpel_state.filemirror, suffix[skipped_suffix]);
  uint64_t skipped_source_length = 0;
  const uint8_t *skipped_source = (const uint8_t *)
      filemirror_actual_block_data_pointer(
          scalpel_state.filemirror, skipped_actual, &skipped_source_length);

  if (skipped_actual < 0 || !skipped_source || skipped_source_length == 0) {
    return false;
  }
  const uint64_t tail_length = trial_length - skipped_offset - blocksize;
  const uint64_t composed_length = trial_length - blocksize;

  memmove(trial_data + skipped_offset,
          trial_data + skipped_offset + blocksize,
          (size_t)tail_length);

  bool composed_validates = false;
  bool composed_promising = false;
  uint64_t composed_validates_to = 0;

  rtf_file_validate((char *)trial_data, composed_length,
                    &composed_validates, &composed_validates_to,
                    &composed_promising, (*candidate)->needleidx,
                    scalpel_state.blocksize, (*candidate)->carvehashkey);

  memmove(trial_data + skipped_offset + blocksize,
          trial_data + skipped_offset, (size_t)tail_length);
  const uint64_t restore_length = skipped_source_length < blocksize
      ? skipped_source_length : blocksize;

  memcpy(trial_data + skipped_offset, skipped_source,
         (size_t)restore_length);
  if (restore_length < blocksize) {
    memset(trial_data + skipped_offset + restore_length, 0,
           (size_t)(blocksize - restore_length));
  }

  if (!composed_validates
      || composed_validates_to + 1 <= skipped_offset) {
    return false;
  }
  const uint64_t hypothesis_blocks = CEILDIV(
      composed_validates_to + 1, blocksize);

  if (hypothesis_blocks <= gap_slot
      || hypothesis_blocks > gap_slot + suffix_count) {
    return false;
  }
  const uint64_t used_suffix_blocks = hypothesis_blocks - gap_slot - 1;

  for (uint64_t slot = 0; slot < used_suffix_blocks; slot++) {
    const uint64_t suffix_slot = slot >= skipped_suffix ? slot + 1 : slot;

    if (suffix_slot >= suffix_count
        || suffix[suffix_slot] == inserted_apparent) {
      return false;
    }
  }

  BlockVector *hypothesis = NULL;

  clone_blockvector(parent, &hypothesis, false);
  deflate_blockvector(hypothesis);
  resize_blockvector(hypothesis, hypothesis_blocks);
  for (uint64_t slot = 0; slot < gap_slot; slot++) {
    blockvector_set_apparent_blocknumber(
        hypothesis, slot,
        blockvector_get_apparent_blocknumber(parent, slot));
  }
  blockvector_set_apparent_blocknumber(
      hypothesis, gap_slot, inserted_apparent);
  for (uint64_t slot = 0; slot < used_suffix_blocks; slot++) {
    const uint64_t suffix_slot = slot >= skipped_suffix ? slot + 1 : slot;

    blockvector_set_apparent_blocknumber(
        hypothesis, gap_slot + 1 + slot, suffix[suffix_slot]);
  }
  inflate_blockvector(hypothesis);
  blockvector_set_data_length(hypothesis, composed_validates_to + 1);

  const CarveInfoFlavor saved_flavor = (*candidate)->flavor;
  const uint64_t saved_validates_to = (*candidate)->best_validates_to;

  (*candidate)->b = hypothesis;
  (*candidate)->flavor = PROMISING;
  (*candidate)->best_validates_to = composed_validates_to;
  rtf_write_terminal_extent_alternative(
      candidate, composed_validates_to + 1);
  write_candidate(candidate, true);
  (*candidate)->b = parent;
  (*candidate)->flavor = saved_flavor;
  (*candidate)->best_validates_to = saved_validates_to;
  free_blockvector(&hypothesis);
  return true;
}

// Preserve structurally complete one-block insertion hypotheses between a
// parsed prefix and a physically contiguous suffix. The search is bounded
// because RTF has no integrity value that can prove a unique displaced block.
// Returning true means the caller must stop processing the candidate.
//
static inline bool rtf_reassembly_write_inserted_hypotheses(
    ThreadWork *work, CarveInfo **candidate, uint64_t gap_slot,
    bool *extended, bool following_relocated_run,
    uuid_string_t uuidp, uuid_string_t uuidc) {

  return rtf_reassembly_write_inserted_at_stage(
      work, candidate, gap_slot, extended, following_relocated_run,
      uuidp, uuidc, false);
}

// An insertion search after block-scan exhaustion must return to that stage,
// not replay the scan and replace the pending insertion's rankings.
static inline bool rtf_reassembly_write_inserted_at_stage(
    ThreadWork *work, CarveInfo **candidate, uint64_t gap_slot,
    bool *extended, bool following_relocated_run,
    uuid_string_t uuidp, uuid_string_t uuidc, bool block_scan_exhausted) {

  if (extended) {
    *extended = false;
  }
  if (!candidate || !*candidate) {
    return false;
  }
  RtfCarveState *state = rtf_search_load(*candidate);
  // Calls preceding the interrupted search already finished on this prefix.
  if (state && (state->progress.phase == RTF_SEARCH_BLOCK
                || state->progress.phase == RTF_SEARCH_COMPLETED
                || state->progress.gap_slot != gap_slot)) {
    rtf_free_carve_state((void **)&state);
    return false;
  }
  if (!state) {
    state = calloc(1, sizeof(*state));
    check_memory_allocation(state, __LINE__, __FILE__, "RTF search progress");
    state->progress.magic = RTF_SEARCH_MAGIC;
    state->progress.gap_slot = gap_slot;
    state->progress.following_relocated_run = following_relocated_run;
    state->block_scan_exhausted = block_scan_exhausted;
    state->insertion = calloc(1, sizeof(*state->insertion));
    check_memory_allocation(state->insertion, __LINE__, __FILE__, "RTF insertion progress");
  }
  const bool yielded = rtf_reassembly_insert_search(
      work, candidate, gap_slot, extended, uuidp, uuidc, state, NULL, NULL, false);
  if (!yielded && *candidate && state->progress.phase != RTF_SEARCH_NONE) {
    RtfCarveState cleared = {.progress.magic = RTF_SEARCH_MAGIC};
    rtf_search_store(*candidate, &cleared);
  }
  rtf_free_carve_state((void **)&state);
  return yielded;
}

#ifndef RTF_PARTIAL_CONTEXT_OBSERVE
#define RTF_PARTIAL_CONTEXT_OBSERVE(event, candidate, state) ((void)0)
#endif
#ifndef RTF_SWAP_OBSERVE
#define RTF_SWAP_OBSERVE(event, candidate, state) ((void)0)
#endif

#ifndef RTF_BYTE_CHILD_OBSERVE
#define RTF_BYTE_CHILD_OBSERVE(event, candidate, state) ((void)0)
#endif

static inline bool rtf_reassembly_byte_progress(
    uint64_t partial_blocks, uint64_t complete_bytes, uint64_t blocksize) {
  return blocksize != 0 && partial_blocks != 0
      && partial_blocks <= UINT64_MAX / blocksize
      && complete_bytes != UINT64_MAX
      && partial_blocks * blocksize > complete_bytes;
}

static inline bool rtf_reassembly_insert_search(ThreadWork *work,
    CarveInfo **candidate, uint64_t gap_slot, bool *extended,
    uuid_string_t uuidp, uuid_string_t uuidc, RtfCarveState *state,
    RtfCarveState *repair_owner, BlockVector *original,
    bool completed_child) {

  RtfZipRepair *repair = repair_owner ? repair_owner->repair : NULL;

  if (extended) {
    *extended = false;
  }
  if (!work || !candidate || !*candidate || !(*candidate)->b
      || !scalpel_state.write_promising || scalpel_state.blocksize == 0
      || gap_slot == 0) {
    return false;
  }

  BlockVector *parent = (*candidate)->b;
  const uint64_t parent_blocks = blockvector_get_num_blocks(parent);
  const uint64_t parent_length = blockvector_get_data_length(parent);
  const int64_t image_blocks = filemirror_apparent_blocks(
      scalpel_state.filemirror);
  const uint64_t actual_blocks = CEILDIV(
      filemirror_filesize(scalpel_state.filemirror),
      scalpel_state.blocksize);

  if (gap_slot == 0 || gap_slot > parent_blocks || parent_length == 0
      || image_blocks <= 0
      || (repair && actual_blocks > INT64_MAX)
      || gap_slot > UINT64_MAX / scalpel_state.blocksize) {
    return false;
  }
  const uint64_t prefix_length = gap_slot
                                 * (uint64_t)scalpel_state.blocksize;

  if (prefix_length == 0 || prefix_length > parent_length) {
    return false;
  }
  const uint8_t *parent_data = (const uint8_t *)
      blockvector_get_data_pointer(parent);
  const int64_t left_actual = blockvector_get_actual_blocknumber(
      parent, gap_slot - 1);
  int64_t right_actual = -1;
  const bool preserve_existing_suffix = gap_slot < parent_blocks;
  completed_child = completed_child && !extended && !repair && state->completed
      && !(*candidate)->clone && preserve_existing_suffix
      && parent_blocks < RTF_REASSEMBLY_COMPLETION_BLOCK_LIMIT
      && scalpel_state.blocksize <= RTF_REASSEMBLY_COMPLETION_WINDOW_LIMIT
                                      / (parent_blocks + 1);

  if (preserve_existing_suffix) {
    right_actual = blockvector_get_actual_blocknumber(parent, gap_slot);
  }

  if (!parent_data || left_actual < 0
      || prefix_length > SIZE_MAX - scalpel_state.blocksize) {
    return false;
  }
  const uint64_t probe_length = prefix_length + scalpel_state.blocksize;
  uint8_t *probe_data = (uint8_t *)malloc((size_t)probe_length);

  check_memory_allocation(probe_data, __LINE__, __FILE__,
                          "RTF physical suffix probe");
  memcpy(probe_data, parent_data, (size_t)prefix_length);

  RtfReassemblyChoice best_right = {
      .apparent = -1,
      .bridge_cost = UINT64_MAX,
      .reserved = INT64_MAX,
      .confidence = BLOCK_CONFIDENCE_INVALID,
      .terminal_only = false
  };

  const bool repairing_internal_gap = gap_slot < parent_blocks;
  const int64_t first_right_actual = left_actual
      + (repairing_internal_gap ? 1 : 2);

  for (int64_t actual = first_right_actual;
       right_actual < 0 && actual >= 0
       && (uint64_t)actual < actual_blocks
       && actual - left_actual <= RTF_REASSEMBLY_LOCAL_BLOCKS;
       actual++) {
    const int64_t apparent = filemirror_apparent_blocknumber(
        scalpel_state.filemirror, actual);
    uint64_t source_length = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                             actual, &source_length);
    const BlockValidationDecision confidence = filemirror_get_blocktype(
        scalpel_state.filemirror, actual, (*candidate)->needleidx);

    if (apparent < 0 || !source || source_length == 0
        || filemirror_actual_block_covered(scalpel_state.filemirror,
                                           actual)
        || (source_length >= 5 && memcmp(source, "{\\rtf", 5) == 0)) {
      continue;
    }
    bool in_prefix = false;

    for (uint64_t slot = 0; slot < gap_slot; slot++) {
      if (blockvector_get_apparent_blocknumber(parent, slot) == apparent) {
        in_prefix = true;
        break;
      }
    }
    if (in_prefix) {
      continue;
    }

    const uint64_t copy_length = source_length < scalpel_state.blocksize
        ? source_length : scalpel_state.blocksize;

    memcpy(probe_data + prefix_length, source, (size_t)copy_length);
    if (copy_length < scalpel_state.blocksize) {
      memset(probe_data + prefix_length + copy_length, 0,
             (size_t)(scalpel_state.blocksize - copy_length));
    }

    bool probe_validates = false;
    bool probe_promising = false;
    uint64_t probe_validates_to = 0;

    rtf_file_validate((char *)probe_data, probe_length,
                      &probe_validates, &probe_validates_to,
                      &probe_promising, (*candidate)->needleidx,
                      scalpel_state.blocksize, (*candidate)->carvehashkey);
    const bool consumes_source =
        (probe_validates && probe_validates_to + 1 > prefix_length)
        || (probe_promising && probe_validates_to + 1 == probe_length);

    if (repairing_internal_gap && !consumes_source) {
      continue;
    }

    RtfReassemblyChoice choice = {
        .apparent = apparent,
        .bridge_cost = rtf_reassembly_boundary_cost(
            parent_data, prefix_length, source, source_length),
        .reserved = scalpel_state.reservations
            ? filemirror_actual_block_reserved(scalpel_state.filemirror,
                                               actual) : 0,
        .confidence = confidence,
        .terminal_only = false
    };

    if (best_right.apparent < 0
        || rtf_reassembly_choice_better(
               &choice, &best_right, RTF_REASSEMBLY_RANK_LEXICAL)) {
      best_right = choice;
    }
    // The adjacent block was already rejected before an end-gap search. Keep
    // the first physical block after that hole so abrupt binary or object data
    // is not mistaken for an unrelated run. Internal repair instead examines
    // the full local window.
    if (!repairing_internal_gap) {
      break;
    }
  }
  free(probe_data);
  if (right_actual < 0 && best_right.apparent >= 0) {
    right_actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, best_right.apparent);
  }
  if (right_actual < 0) {
    return false;
  }

  uint64_t suffix_capacity = preserve_existing_suffix
      ? parent_blocks - gap_slot : UINT64_C(64);
  uint64_t suffix_count = 0;

  if (suffix_capacity == 0) {
    return false;
  }
  int64_t *suffix = (int64_t *)malloc(
      (size_t)suffix_capacity * sizeof(*suffix));

  check_memory_allocation(suffix, __LINE__, __FILE__,
                          "RTF physical suffix");
  if (preserve_existing_suffix) {
    for (uint64_t slot = gap_slot; slot < parent_blocks; slot++) {
      const int64_t apparent = blockvector_get_apparent_blocknumber(
          parent, slot);

      if (apparent < 0) {
        break;
      }
      suffix[suffix_count++] = apparent;
    }
  }
  else {
    const uint64_t maximum_blocks = scalpel_state.search_specs[
        (*candidate)->needleidx].MAXIMUMSIZE / scalpel_state.blocksize;

    for (uint64_t actual = (uint64_t)right_actual;
         actual < actual_blocks
         && gap_slot + 1 + suffix_count < maximum_blocks;
         actual++) {
      const int64_t apparent = filemirror_apparent_blocknumber(
          scalpel_state.filemirror, (int64_t)actual);

      if (apparent < 0
          || filemirror_actual_block_covered(scalpel_state.filemirror,
                                             (int64_t)actual)) {
        break;
      }
      uint64_t source_length = 0;
      const uint8_t *source = (const uint8_t *)
          filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                               (int64_t)actual,
                                               &source_length);

      if (!source || source_length == 0
          || (suffix_count != 0 && source_length >= 5
              && memcmp(source, "{\\rtf", 5) == 0)) {
        break;
      }

      // Stop before a later physical hole so the caller can repair each
      // discontinuity independently. Hexadecimal payloads are intentionally
      // excluded because their byte distributions can change abruptly inside
      // an otherwise contiguous encoded object.
      if (suffix_count >= RTF_REASSEMBLY_SUFFIX_FLOOR
          && actual + 1 < actual_blocks) {
        uint64_t previous_length = 0;
        uint64_t lookahead_length = 0;
        const uint8_t *previous = (const uint8_t *)
            filemirror_actual_block_data_pointer(
                scalpel_state.filemirror, (int64_t)actual - 1,
                &previous_length);
        const uint8_t *lookahead = (const uint8_t *)
            filemirror_actual_block_data_pointer(
                scalpel_state.filemirror, (int64_t)actual + 1,
                &lookahead_length);
        const bool previous_to_current_hex =
            rtf_reassembly_hex_window(previous, previous_length, true)
            && rtf_reassembly_hex_window(source, source_length, false);
        const bool current_to_lookahead_hex =
            rtf_reassembly_hex_window(source, source_length, false)
            && rtf_reassembly_hex_window(lookahead, lookahead_length, false);
        const bool hexadecimal_context = previous_to_current_hex
                                         || current_to_lookahead_hex;

        if (!hexadecimal_context && previous && previous_length != 0
            && lookahead && lookahead_length != 0
            && !filemirror_actual_block_covered(
                   scalpel_state.filemirror, (int64_t)actual + 1)
            && rtf_reassembly_boundary_cost(
                   previous, previous_length, source,
                   source_length) > RTF_REASSEMBLY_SEAM_BYTES
            && rtf_reassembly_boundary_cost(
                   previous, previous_length, lookahead,
                   lookahead_length) <= RTF_REASSEMBLY_SEAM_BYTES
            && !rtf_reassembly_suffix_consumes_block(
                   *candidate, gap_slot, suffix, suffix_count, apparent)) {
          break;
        }
      }
      bool in_prefix = false;

      for (uint64_t slot = 0; slot < gap_slot; slot++) {
        if (blockvector_get_apparent_blocknumber(parent, slot) == apparent) {
          in_prefix = true;
          break;
        }
      }
      if (in_prefix) {
        break;
      }
      if (suffix_count == suffix_capacity) {
        if (suffix_capacity > SIZE_MAX / 2 / sizeof(*suffix)) {
          break;
        }
        suffix_capacity *= 2;
        suffix = (int64_t *)realloc(
            suffix, (size_t)suffix_capacity * sizeof(*suffix));
        check_memory_allocation(suffix, __LINE__, __FILE__,
                                "RTF physical suffix");
      }
      suffix[suffix_count++] = apparent;
    }
  }

  if (suffix_count == 0
      || suffix_count > (SIZE_MAX - prefix_length
                         - scalpel_state.blocksize)
                        / scalpel_state.blocksize) {
    free(suffix);
    return false;
  }
  const uint64_t suffix_length = suffix_count
                                 * (uint64_t)scalpel_state.blocksize;
  const uint64_t trial_length = prefix_length
                                + scalpel_state.blocksize + suffix_length;
  uint8_t *trial_data = (uint8_t *)malloc((size_t)trial_length);

  check_memory_allocation(trial_data, __LINE__, __FILE__,
                          "RTF insertion trial data");
  memcpy(trial_data, parent_data, (size_t)prefix_length);
  for (uint64_t slot = 0; slot < suffix_count; slot++) {
    const int64_t actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, suffix[slot]);
    uint64_t source_length = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                             actual, &source_length);

    if (!source || source_length == 0) {
      free(trial_data);
      free(suffix);
      return false;
    }
    const uint64_t copy_length = source_length < scalpel_state.blocksize
        ? source_length : scalpel_state.blocksize;

    memcpy(trial_data + prefix_length + scalpel_state.blocksize
               + slot * (uint64_t)scalpel_state.blocksize,
           source, (size_t)copy_length);
    if (copy_length < scalpel_state.blocksize) {
      memset(trial_data + prefix_length + scalpel_state.blocksize
                 + slot * (uint64_t)scalpel_state.blocksize + copy_length,
             0, (size_t)(scalpel_state.blocksize - copy_length));
    }
  }

  uint64_t direct_fallback_blocks = 0;
  uint64_t direct_fallback_length = 0;
  uint64_t longest_complete_blocks = 0;
  bool direct_hypothesis_written = false;

  // A complete direct suffix is definitive enough to commit immediately. An
  // incomplete direct suffix remains available as a fallback after testing
  // whether a displaced block completes the file at this discontinuity.
  if (extended && !preserve_existing_suffix) {
    const uint64_t direct_length = prefix_length + suffix_length;
    uint8_t *direct_data = (uint8_t *)malloc((size_t)direct_length);

    check_memory_allocation(direct_data, __LINE__, __FILE__,
                            "RTF direct suffix data");
    memcpy(direct_data, parent_data, (size_t)prefix_length);
    memcpy(direct_data + prefix_length,
           trial_data + prefix_length + scalpel_state.blocksize,
           (size_t)suffix_length);

    bool direct_validates = false;
    bool direct_promising = false;
    uint64_t direct_validates_to = 0;

    rtf_file_validate((char *)direct_data, direct_length,
                      &direct_validates, &direct_validates_to,
                      &direct_promising, (*candidate)->needleidx,
                      scalpel_state.blocksize, (*candidate)->carvehashkey);
    uint64_t committed_blocks = 0;
    uint64_t committed_length = 0;

    if (direct_validates) {
      committed_blocks = CEILDIV(direct_validates_to + 1,
                                 scalpel_state.blocksize);
      committed_length = direct_validates_to + 1;
    }
    else if (gap_slot == parent_blocks) {
      const uint64_t parsed_blocks = (direct_validates_to + 1)
                                     / scalpel_state.blocksize;

      if (parsed_blocks > gap_slot
          && parsed_blocks <= gap_slot + suffix_count) {
        const uint64_t parsed_length = parsed_blocks
                                       * (uint64_t)scalpel_state.blocksize;
        bool prefix_validates = false;
        bool prefix_promising = false;
        uint64_t prefix_validates_to = 0;

        rtf_file_validate((char *)direct_data, parsed_length,
                          &prefix_validates, &prefix_validates_to,
                          &prefix_promising, (*candidate)->needleidx,
                          scalpel_state.blocksize,
                          (*candidate)->carvehashkey);
        if (!prefix_validates && prefix_promising
            && prefix_validates_to + 1 == parsed_length) {
          direct_fallback_blocks = parsed_blocks;
          direct_fallback_length = parsed_length;
        }
      }
    }

    free(direct_data);
    if (committed_blocks > gap_slot
        && committed_blocks <= gap_slot + suffix_count) {
      BlockVector *direct_hypothesis = NULL;

      clone_blockvector(parent, &direct_hypothesis, false);
      parent_data = (const uint8_t *)blockvector_get_data_pointer(parent);
      if (!parent_data) {
        free_blockvector(&direct_hypothesis);
        free(trial_data);
        free(suffix);
        return false;
      }
      deflate_blockvector(direct_hypothesis);
      resize_blockvector(direct_hypothesis, committed_blocks);
      for (uint64_t slot = 0; slot < committed_blocks - gap_slot; slot++) {
        blockvector_set_apparent_blocknumber(
            direct_hypothesis, gap_slot + slot, suffix[slot]);
      }
      inflate_blockvector(direct_hypothesis);
      blockvector_set_data_length(direct_hypothesis, committed_length);

      const CarveInfoFlavor saved_flavor = (*candidate)->flavor;
      const uint64_t saved_validates_to = (*candidate)->best_validates_to;

      (*candidate)->b = direct_hypothesis;
      (*candidate)->flavor = PROMISING;
      (*candidate)->best_validates_to = committed_length - 1;
      rtf_write_terminal_extent_alternative(candidate, committed_length);
      write_candidate(candidate, true);
      (*candidate)->b = parent;
      (*candidate)->flavor = saved_flavor;
      (*candidate)->best_validates_to = saved_validates_to;
      free_blockvector(&direct_hypothesis);
      direct_hypothesis_written = true;
      longest_complete_blocks = committed_blocks;
    }
  }

  RtfValidationSummary prefix_summary = {0};
  bool prefix_validates = false;
  bool prefix_promising = false;
  uint64_t prefix_validates_to = 0;

  rtf_file_validate_core((char *)parent_data, prefix_length,
                         &prefix_validates, &prefix_validates_to,
                         &prefix_promising, (*candidate)->needleidx,
                         scalpel_state.blocksize, (*candidate)->carvehashkey,
                         &prefix_summary);

  const uint8_t *right_data = trial_data + prefix_length
                              + scalpel_state.blocksize;
  const bool embedded_hex_gap = prefix_summary.active_deep_payload
      && rtf_reassembly_hex_window(parent_data, prefix_length, true)
      && rtf_reassembly_hex_window(right_data,
                                   scalpel_state.blocksize, false);
  const uint64_t hypothesis_limit = embedded_hex_gap
      ? RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT
      : RTF_REASSEMBLY_HYPOTHESIS_LIMIT;

  RtfReassemblyChoice
      choices[RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT * 6];
  RtfReassemblyChoice
      hex_choices[RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT];
  RtfReassemblyChoice
      syntax_choices[RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT];
  RtfReassemblyChoice
      lexical_choices[RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT];
  RtfReassemblyChoice
      confidence_choices[RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT];
  RtfReassemblyChoice
      terminal_choices[RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT];
  RtfReassemblyChoice
      clean_terminal_choices[RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT];
  uint64_t choice_count = 0;
  uint64_t hex_choice_count = 0;
  uint64_t syntax_choice_count = 0;
  uint64_t lexical_choice_count = 0;
  uint64_t confidence_choice_count = 0;
  uint64_t terminal_choice_count = 0;
  uint64_t clean_terminal_choice_count = 0;
  uint64_t hypotheses_written = 0;
  uint64_t composed_hypotheses_written = 0;
  uint64_t clean_terminal_hypotheses = 0;
  uint64_t scanned = 0;
  RtfInsertionProgress *progress = state->insertion;
  if (state->progress.phase != RTF_SEARCH_NONE) {
    hex_choice_count = progress->counts[0];
    syntax_choice_count = progress->counts[1];
    lexical_choice_count = progress->counts[2];
    confidence_choice_count = progress->counts[3];
    terminal_choice_count = progress->counts[4];
    clean_terminal_choice_count = progress->counts[5];
    memcpy(hex_choices, progress->ranks[0], hex_choice_count * sizeof(*hex_choices));
    memcpy(syntax_choices, progress->ranks[1], syntax_choice_count * sizeof(*syntax_choices));
    memcpy(lexical_choices, progress->ranks[2], lexical_choice_count * sizeof(*lexical_choices));
    memcpy(confidence_choices, progress->ranks[3], confidence_choice_count * sizeof(*confidence_choices));
    memcpy(terminal_choices, progress->ranks[4], terminal_choice_count * sizeof(*terminal_choices));
    memcpy(clean_terminal_choices, progress->ranks[5], clean_terminal_choice_count * sizeof(*clean_terminal_choices));
    hypotheses_written = progress->written;
    composed_hypotheses_written = progress->composed;
    clean_terminal_hypotheses = progress->clean_terminal;
    if (progress->longest_complete > longest_complete_blocks) {
      longest_complete_blocks = progress->longest_complete;
    }
  }
  const int64_t scan_end = repair ? (int64_t)actual_blocks : image_blocks;
  for (int64_t scan = (int64_t)state->progress.next_apparent;
       scan < scan_end && state->progress.phase <= RTF_SEARCH_RANK; scan++) {
    if (repair && repair->scanned == RTF_ZIP_REPAIR_SCAN_LIMIT) {
      break;
    }
    if (repair) {
      repair->scanned++;
    }
    scanned++;
    const int64_t actual = repair ? scan : filemirror_actual_blocknumber(
        scalpel_state.filemirror, scan);
    const int64_t apparent = repair ? filemirror_apparent_blocknumber(
        scalpel_state.filemirror, actual) : scan;
    bool in_mapping = false;

    for (uint64_t slot = 0; slot < gap_slot; slot++) {
      if (blockvector_get_apparent_blocknumber(parent, slot) == apparent) {
        in_mapping = true;
        break;
      }
    }
    if (actual >= 0 && apparent >= 0 && !in_mapping
        && !filemirror_actual_block_covered(scalpel_state.filemirror,
                                            actual)) {
      const BlockValidationDecision confidence = filemirror_get_blocktype(
          scalpel_state.filemirror, actual, (*candidate)->needleidx);
      uint64_t source_length = 0;
      const uint8_t *source = (const uint8_t *)
          filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                               actual, &source_length);

      if (confidence != BLOCK_CONFIDENCE_INVALID && source
          && source_length == scalpel_state.blocksize
          && !(source_length >= 5
               && memcmp(source, "{\\rtf", 5) == 0)) {
        RtfReassemblyChoice choice;

        choice.apparent = repair ? actual : apparent;
        choice.bridge_cost = rtf_reassembly_bridge_cost(
            parent_data, prefix_length, source, source_length,
            right_data, scalpel_state.blocksize);
        choice.reserved = scalpel_state.reservations
            ? filemirror_actual_block_reserved(scalpel_state.filemirror,
                                               actual) : 0;
        choice.confidence = confidence;
        choice.terminal_only = false;
        if (embedded_hex_gap) {
          RtfReassemblyChoice hex_choice = choice;
          const uint64_t cadence_cost = rtf_reassembly_hex_bridge_cost(
              parent_data, prefix_length, source, source_length,
              right_data, scalpel_state.blocksize);
          const uint64_t lexical_cost = choice.bridge_cost;
          const uint64_t lexical_scale =
              RTF_REASSEMBLY_BRIDGE_BYTES * UINT64_C(16);

          hex_choice.bridge_cost = UINT64_MAX;
          if (cadence_cost != UINT64_MAX && lexical_cost != UINT64_MAX
              && lexical_scale != 0) {
            const uint64_t bounded_lexical = lexical_cost < lexical_scale
                                                 ? lexical_cost
                                                 : lexical_scale - 1;

            if (cadence_cost
                <= (UINT64_MAX - bounded_lexical) / lexical_scale) {
              hex_choice.bridge_cost = cadence_cost * lexical_scale
                                       + bounded_lexical;
            }
          }
          if (hex_choice.bridge_cost != UINT64_MAX) {
            rtf_reassembly_retain_choice(
                hex_choices, &hex_choice_count, hypothesis_limit,
                &hex_choice, RTF_REASSEMBLY_RANK_LEXICAL);
          }
        }
        if (rtf_reassembly_split_hex_escape(
                parent_data, prefix_length, source, source_length)
            || rtf_reassembly_split_hex_escape(
                source, source_length, right_data,
                scalpel_state.blocksize)
            || rtf_reassembly_split_repeated_control_word(
                parent_data, prefix_length, source, source_length)
            || rtf_reassembly_split_repeated_control_word(
                source, source_length, right_data,
                scalpel_state.blocksize)) {
          rtf_reassembly_retain_choice(
              syntax_choices, &syntax_choice_count, hypothesis_limit,
              &choice, RTF_REASSEMBLY_RANK_LEXICAL);
        }
        rtf_reassembly_retain_choice(
            lexical_choices, &lexical_choice_count, hypothesis_limit,
            &choice, RTF_REASSEMBLY_RANK_LEXICAL);

        RtfReassemblyChoice confidence_choice = choice;

        rtf_reassembly_retain_choice(
            confidence_choices, &confidence_choice_count,
            hypothesis_limit, &confidence_choice,
            RTF_REASSEMBLY_RANK_CONFIDENCE);

        RtfReassemblyChoice terminal_choice = choice;

        terminal_choice.bridge_cost = rtf_reassembly_prefix_cost(
            parent_data, prefix_length, source, source_length);
        terminal_choice.terminal_only = true;
        rtf_reassembly_retain_choice(
            terminal_choices, &terminal_choice_count,
            hypothesis_limit, &terminal_choice,
            RTF_REASSEMBLY_RANK_LEXICAL);

        // After an earlier discontinuity has been repaired, a later displaced
        // final block can rank behind ordinary text blocks. Give terminal blocks
        // an independent ranking when the physical suffix cannot complete the
        // candidate; direct completions retain the normal bounded ordering.
        if (!direct_hypothesis_written && !embedded_hex_gap
            && !rtf_candidate_is_contiguous(*candidate)) {
          uint64_t terminal_length = source_length;

          while (terminal_length != 0) {
            const uint8_t value = source[terminal_length - 1];

            if (value != 0 && value != ' ' && value != '\t'
                && value != '\r' && value != '\n') {
              break;
            }
            terminal_length--;
          }
          if (terminal_length != 0
              && source[terminal_length - 1] == '}') {
            rtf_reassembly_retain_choice(
                clean_terminal_choices, &clean_terminal_choice_count,
                hypothesis_limit, &terminal_choice,
                RTF_REASSEMBLY_RANK_LEXICAL);
          }
        }
      }
    }

    if ((scanned % RTF_REASSEMBLY_POLL_INTERVAL) == 0) {
      if (repair) {
        RTF_ZIP_REPAIR_OBSERVE("rank", repair, scan + 1);
      }
      if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
        free(trial_data);
        free(suffix);
        return true;
      }
      if (atomic_load_explicit(&REASS_RETURN_TO_IDLE,
                               memory_order_acquire)) {
        state->progress.phase = RTF_SEARCH_RANK;
        state->progress.next_apparent = (uint64_t)scan + 1;
        const uint64_t counts[] = {hex_choice_count, syntax_choice_count, lexical_choice_count,
            confidence_choice_count, terminal_choice_count, clean_terminal_choice_count};
        const RtfReassemblyChoice *ranks[] = {hex_choices, syntax_choices, lexical_choices,
            confidence_choices, terminal_choices, clean_terminal_choices};
        for (size_t i = 0; i < 6; i++) {
          progress->counts[i] = counts[i];
          memcpy(progress->ranks[i], ranks[i], counts[i] * sizeof(*ranks[i]));
        }
        if (rtf_zip_repair_checkpoint(work, *candidate, uuidp, uuidc,
                                      state, repair_owner, original)) {
          free(trial_data);
          free(suffix);
          return true;
        }
      }
    }
  }

  // Retain rankings for interruptions while testing their interleaved choices.
  const uint64_t counts[] = {hex_choice_count, syntax_choice_count, lexical_choice_count,
      confidence_choice_count, terminal_choice_count, clean_terminal_choice_count};
  const RtfReassemblyChoice *ranks[] = {hex_choices, syntax_choices, lexical_choices,
      confidence_choices, terminal_choices, clean_terminal_choices};
  for (size_t i = 0; i < 6; i++) {
    progress->counts[i] = counts[i];
    memcpy(progress->ranks[i], ranks[i], counts[i] * sizeof(*ranks[i]));
  }

  // Interleave independent rankings so a strong candidate in any ranking is
  // tested promptly. Left-only choices are full hypotheses inside an active
  // hexadecimal payload because the right boundary can be uninformative.
  if (scalpel_state.mode_verbose && embedded_hex_gap) {
    const uint64_t report_count = hex_choice_count < 8
                                      ? hex_choice_count : 8;

    lock_fprintf(stdout,
                 "RTF hexadecimal ranking: header=%" PRId64
                 " gap slot=%" PRIu64 " candidates=%" PRIu64 ".\n",
                 blockvector_get_actual_blocknumber(parent, 0), gap_slot,
                 hex_choice_count);
    for (uint64_t rank = 0; rank < report_count; rank++) {
      lock_fprintf(stdout,
                   "  rank=%" PRIu64 " actual=%" PRId64
                   " hexadecimal score=%" PRIu64 " confidence=%u.\n",
                   rank + 1,
                   repair ? hex_choices[rank].apparent : filemirror_actual_blocknumber(
                       scalpel_state.filemirror,
                       hex_choices[rank].apparent),
                   hex_choices[rank].bridge_cost,
                   (unsigned int)hex_choices[rank].confidence);
    }
  }
  const uint64_t choice_capacity = hypothesis_limit * 6;
  const uint64_t terminal_limit = embedded_hex_gap
      && terminal_choice_count > RTF_REASSEMBLY_EMBEDDED_PREFIX_LIMIT
      ? RTF_REASSEMBLY_EMBEDDED_PREFIX_LIMIT : terminal_choice_count;
  const uint64_t preserved_hypothesis_limit = embedded_hex_gap
      ? RTF_REASSEMBLY_EMBEDDED_PRESERVED_HYPOTHESIS_LIMIT
      : RTF_REASSEMBLY_PRESERVED_HYPOTHESIS_LIMIT;
  const uint64_t prioritized_hex_count = hex_choice_count
      < RTF_REASSEMBLY_EMBEDDED_HEX_PRIORITY_LIMIT
      ? hex_choice_count : RTF_REASSEMBLY_EMBEDDED_HEX_PRIORITY_LIMIT;

  // Embedded objects can make ordinary lexical boundaries uninformative.
  // Test a small leading hexadecimal window first, then balance the remaining
  // hexadecimal candidates against every other independent ranking.
  for (uint64_t rank = 0; rank < prioritized_hex_count; rank++) {
    rtf_reassembly_append_unique_choice(
        choices, &choice_count, choice_capacity, &hex_choices[rank]);
  }

  for (uint64_t rank = 0; rank < hypothesis_limit; rank++) {
    if (rank < syntax_choice_count) {
      rtf_reassembly_append_unique_choice(
          choices, &choice_count, choice_capacity,
          &syntax_choices[rank]);
    }
    if (rank < clean_terminal_choice_count) {
      rtf_reassembly_append_unique_choice(
          choices, &choice_count, choice_capacity,
          &clean_terminal_choices[rank]);
    }
    if (rank < lexical_choice_count) {
      rtf_reassembly_append_unique_choice(
          choices, &choice_count, choice_capacity,
          &lexical_choices[rank]);
    }
    if (rank < confidence_choice_count) {
      rtf_reassembly_append_unique_choice(
          choices, &choice_count, choice_capacity,
          &confidence_choices[rank]);
    }
    if (rank < terminal_limit) {
      RtfReassemblyChoice terminal_choice = terminal_choices[rank];

      terminal_choice.terminal_only = !embedded_hex_gap;
      rtf_reassembly_append_unique_choice(
          choices, &choice_count, choice_capacity, &terminal_choice);
    }
    if (rank + prioritized_hex_count < hex_choice_count) {
      rtf_reassembly_append_unique_choice(
          choices, &choice_count, choice_capacity,
          &hex_choices[rank + prioritized_hex_count]);
    }
  }

  // Retain the strongest block-aligned partial so independently repaired
  // discontinuities can be composed without accepting the file as validated.
  int64_t best_partial_apparent = -1;
  uint64_t best_partial_blocks = 0;
  uint64_t best_partial_suffix_blocks = 0;
  bool best_partial_integrity = false;
  RtfReassemblyChoice best_partial_choice = {
      .apparent = -1,
      .bridge_cost = UINT64_MAX,
      .reserved = INT64_MAX,
      .confidence = BLOCK_CONFIDENCE_INVALID,
      .terminal_only = false
  };
  if (state->progress.phase >= RTF_SEARCH_TRIAL) {
    best_partial_apparent = progress->best_partial;
    best_partial_blocks = progress->partial_blocks;
    best_partial_suffix_blocks = progress->partial_suffix_blocks;
    best_partial_integrity = progress->partial_integrity;
    best_partial_choice = progress->partial_choice;
  }

  for (uint64_t choice_index = progress->choice_index;
       choice_index < choice_count
       && state->progress.phase != RTF_SEARCH_PARTIAL
       && hypotheses_written < preserved_hypothesis_limit;
       choice_index++) {
    // Divide the existing aggregate trial allowance between interval slots;
    // cumulative counters survive gaps, checkpoints and map invalidation.
    if (repair && (choice_index >= RTF_ZIP_REPAIR_TRIAL_LIMIT
                                      / (repair->last - repair->first + 1)
        || repair->trials == RTF_ZIP_REPAIR_TRIAL_LIMIT
        || repair->outputs == RTF_ZIP_REPAIR_OUTPUT_LIMIT
        || trial_length > RTF_ZIP_REPAIR_BYTE_LIMIT - repair->bytes)) {
      break;
    }
    if (repair) {
      repair->trials++;
      repair->bytes += trial_length;
    }
    const int64_t actual = repair ? choices[choice_index].apparent : filemirror_actual_blocknumber(
        scalpel_state.filemirror, choices[choice_index].apparent);
    const int64_t inserted_apparent = repair
        ? (actual >= 0 && (uint64_t)actual < actual_blocks
            ? filemirror_apparent_blocknumber(scalpel_state.filemirror, actual) : -1)
        : choices[choice_index].apparent;
    if (repair && (inserted_apparent < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)
        || filemirror_get_blocktype(scalpel_state.filemirror, actual,
             (*candidate)->needleidx) == BLOCK_CONFIDENCE_INVALID)) {
      // Keep the saved interleaving and choice indices stable. Dropping a rank
      // here would renumber later trials and replay work after compaction.
      goto rtf_insertion_choice_complete;
    }
    uint64_t source_length = 0;
    const uint8_t *source = (const uint8_t *)
        filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                             actual, &source_length);

    if (!source || source_length != scalpel_state.blocksize) {
      progress->choice_index = choice_index + 1;
      continue;
    }
    memcpy(trial_data + prefix_length, source,
           (size_t)scalpel_state.blocksize);

    // Do not let a forged group delimiter, unrecognized theme, or partial CRC
    // progress enter any old publication/composition path. The exact retained
    // destination, including its closing brace, must survive the insertion.
    if (repair) {
      const uint64_t end = repair->theme_start + repair->theme_length
                           + scalpel_state.blocksize;
      if (end >= trial_length || trial_data[end] != '}'
          || rtf_zip_repair_inspect(trial_data + repair->theme_start,
                 repair->theme_length + scalpel_state.blocksize,
                 true, NULL, NULL) != 1) {
        goto rtf_insertion_choice_complete;
      }
    }

    bool trial_validates = false;
    bool trial_promising = false;
    uint64_t trial_validates_to = 0;
    RtfValidationSummary trial_summary = {0};
    uint64_t choice_suffix_blocks = choices[choice_index].terminal_only
        ? 0 : suffix_count;

    if (choice_suffix_blocks > RTF_REASSEMBLY_INITIAL_SUFFIX_BLOCKS) {
      choice_suffix_blocks = RTF_REASSEMBLY_INITIAL_SUFFIX_BLOCKS;
    }
    uint64_t choice_trial_length = prefix_length
        + scalpel_state.blocksize
        + choice_suffix_blocks * (uint64_t)scalpel_state.blocksize;

    // Expand the physical suffix only while this block consumes the complete
    // trial window. This preserves unbounded file recovery without parsing a
    // long irrelevant suffix for every rejected block.
    while (true) {
      trial_validates = false;
      trial_promising = false;
      trial_validates_to = 0;
      trial_summary = (RtfValidationSummary){0};
      rtf_file_validate_core((char *)trial_data, choice_trial_length,
                             &trial_validates, &trial_validates_to,
                             &trial_promising, (*candidate)->needleidx,
                             scalpel_state.blocksize,
                             (*candidate)->carvehashkey, &trial_summary);

      const bool consumed_trial = !trial_validates && trial_promising
          && trial_validates_to + 1 == choice_trial_length;

      if (choices[choice_index].terminal_only || !consumed_trial
          || choice_suffix_blocks == suffix_count) {
        break;
      }
      if (choice_suffix_blocks > suffix_count / 2) {
        choice_suffix_blocks = suffix_count;
      }
      else {
        choice_suffix_blocks *= 2;
      }
      choice_trial_length = prefix_length + scalpel_state.blocksize
          + choice_suffix_blocks * (uint64_t)scalpel_state.blocksize;
    }

    const uint64_t parsed_length = trial_validates_to + 1;
    const uint64_t verified_length = parsed_length
        / scalpel_state.blocksize * scalpel_state.blocksize;
    bool verified_prefix_validates = false;
    bool verified_prefix_promising = false;
    uint64_t verified_prefix_validates_to = 0;

    if ((extended || completed_child)
        && choice_index < RTF_REASSEMBLY_PARTIAL_HYPOTHESIS_LIMIT
        && !choices[choice_index].terminal_only
        && verified_length > prefix_length + scalpel_state.blocksize) {
      rtf_file_validate((char *)trial_data, verified_length,
                        &verified_prefix_validates,
                        &verified_prefix_validates_to,
                        &verified_prefix_promising,
                        (*candidate)->needleidx, scalpel_state.blocksize,
                        (*candidate)->carvehashkey);
    }
    const bool verified_partial = !verified_prefix_validates
        && verified_prefix_promising
        && verified_prefix_validates_to + 1 == verified_length;
    const bool integrity_progress = prefix_summary.active_deep_payload
        && trial_summary.completed_integrity_payloads
               > prefix_summary.completed_integrity_payloads;

    // Compose a displaced block with a later physical gap only after the parser
    // consumes the inserted block and locates the second discontinuity.
    if (!repair && !trial_validates && !choices[choice_index].terminal_only
        && parsed_length > prefix_length + scalpel_state.blocksize
        && suffix_count > 1) {
      const uint64_t failure_block = trial_validates_to
                                     / scalpel_state.blocksize;
      const uint64_t suffix_start_block = gap_slot + 1;

      if (failure_block >= suffix_start_block) {
        const uint64_t estimated_skip = failure_block - suffix_start_block;
        const int32_t adjustments[] = {0, -1, 1};

        for (uint64_t adjustment_index = 0;
             adjustment_index < sizeof(adjustments) / sizeof(adjustments[0])
             && hypotheses_written
                    < preserved_hypothesis_limit
             && composed_hypotheses_written
                    < RTF_REASSEMBLY_COMPOSED_HYPOTHESIS_LIMIT;
             adjustment_index++) {
          const int32_t adjustment = adjustments[adjustment_index];
          const int64_t signed_skip = (int64_t)estimated_skip + adjustment;

          if (signed_skip < 0 || (uint64_t)signed_skip + 1 >= suffix_count) {
            continue;
          }
          const uint64_t skipped_suffix = (uint64_t)signed_skip;
          const bool wrote_hypothesis =
              rtf_reassembly_write_composed_hypothesis(
                  candidate, parent, gap_slot,
                  choices[choice_index].apparent, suffix, suffix_count,
                  skipped_suffix, trial_data, trial_length);

          if (!wrote_hypothesis) {
            continue;
          }
          hypotheses_written++;
          composed_hypotheses_written++;
        }
      }
    }

    if (verified_partial) {
      const uint64_t partial_blocks = verified_length
                                      / scalpel_state.blocksize;
      const uint64_t used_suffix_blocks = partial_blocks - gap_slot - 1;
      bool duplicates_suffix = used_suffix_blocks > suffix_count;

      for (uint64_t slot = 0;
           !duplicates_suffix && slot < used_suffix_blocks; slot++) {
        if (suffix[slot] == inserted_apparent) {
          duplicates_suffix = true;
          break;
        }
      }
      if (!duplicates_suffix) {
        bool partial_syntax = false;
        bool best_partial_syntax = false;

        // Preserve the split-token evidence used to rank trials. Derive it
        // from the saved ranks so checkpoint restore uses the same ordering.
        for (uint64_t rank = 0; rank < syntax_choice_count; rank++) {
          partial_syntax |= syntax_choices[rank].apparent
                            == choices[choice_index].apparent;
          best_partial_syntax |= syntax_choices[rank].apparent
                                 == best_partial_apparent;
        }
        const bool better_partial = best_partial_apparent < 0
            || partial_blocks > best_partial_blocks
            || (partial_blocks == best_partial_blocks
                && integrity_progress && !best_partial_integrity)
            || (partial_blocks == best_partial_blocks
                && integrity_progress == best_partial_integrity
                && partial_syntax && !best_partial_syntax)
            || (partial_blocks == best_partial_blocks
                && integrity_progress == best_partial_integrity
                && partial_syntax == best_partial_syntax
                && rtf_reassembly_choice_better(
                       &choices[choice_index], &best_partial_choice,
                       RTF_REASSEMBLY_RANK_LEXICAL));

        if (better_partial) {
          best_partial_apparent = choices[choice_index].apparent;
          best_partial_blocks = partial_blocks;
          best_partial_suffix_blocks = used_suffix_blocks;
          best_partial_integrity = integrity_progress;
          best_partial_choice = choices[choice_index];
        }
      }
    }

    const bool acceptable_hypothesis = choices[choice_index].terminal_only
        ? trial_validates && trial_validates_to + 1 > prefix_length
        : trial_validates
              && trial_validates_to + 1
                     > prefix_length + scalpel_state.blocksize;

    if (acceptable_hypothesis) {
      if (state->completed && state->complete_bytes != UINT64_MAX
          && trial_validates_to + 1 > state->complete_bytes) {
        state->complete_bytes = trial_validates_to + 1;
      }
      const uint64_t hypothesis_blocks = CEILDIV(
          trial_validates_to + 1, scalpel_state.blocksize);

      if (hypothesis_blocks > longest_complete_blocks) {
        longest_complete_blocks = hypothesis_blocks;
      }
      const uint64_t used_suffix_blocks = hypothesis_blocks > gap_slot + 1
          ? hypothesis_blocks - gap_slot - 1 : 0;
      bool duplicates_suffix = false;
      bool clean_terminal_padding = !choices[choice_index].terminal_only;
      uint64_t terminal_padding_end =
          (trial_validates_to / scalpel_state.blocksize + 1)
          * (uint64_t)scalpel_state.blocksize;

      if (terminal_padding_end > choice_trial_length) {
        terminal_padding_end = choice_trial_length;
      }
      for (uint64_t offset = trial_validates_to + 1;
           clean_terminal_padding && offset < terminal_padding_end;
           offset++) {
        const uint8_t value = trial_data[offset];

        clean_terminal_padding = value == 0 || value == ' '
                                 || value == '\t' || value == '\r'
                                 || value == '\n';
      }

      // The physical suffix may continue past the logical end of the RTF and
      // contain the displaced block. Exclude it only when the validated
      // hypothesis actually consumes that occurrence from the suffix.
      for (uint64_t slot = 0; slot < used_suffix_blocks; slot++) {
        if (suffix[slot] == inserted_apparent) {
          duplicates_suffix = true;
          break;
        }
      }

      if (!duplicates_suffix
          && hypothesis_blocks <= gap_slot + 1 + suffix_count) {
        BlockVector *hypothesis = NULL;

        clone_blockvector(parent, &hypothesis, false);
        deflate_blockvector(hypothesis);
        resize_blockvector(hypothesis, hypothesis_blocks);
        for (uint64_t slot = 0; slot < gap_slot; slot++) {
          blockvector_set_apparent_blocknumber(
              hypothesis, slot,
              blockvector_get_apparent_blocknumber(parent, slot));
        }
        blockvector_set_apparent_blocknumber(
            hypothesis, gap_slot, inserted_apparent);
        for (uint64_t slot = gap_slot + 1;
             slot < hypothesis_blocks; slot++) {
          blockvector_set_apparent_blocknumber(
              hypothesis, slot, suffix[slot - gap_slot - 1]);
        }
        inflate_blockvector(hypothesis);
        blockvector_set_data_length(hypothesis, trial_validates_to + 1);

        const CarveInfoFlavor saved_flavor = (*candidate)->flavor;
        const uint64_t saved_validates_to = (*candidate)->best_validates_to;

        (*candidate)->b = hypothesis;
        (*candidate)->flavor = PROMISING;
        (*candidate)->best_validates_to = trial_validates_to;
        if (!repair) {
          rtf_write_terminal_extent_alternative(candidate, trial_validates_to + 1);
        }
        else if (repair->outputs + 1 < RTF_ZIP_REPAIR_OUTPUT_LIMIT
                 && trial_data[trial_validates_to] == 0) {
          // The package is unchanged by removing outer terminal padding. Charge
          // this complete alternative as an output even if publication dedups.
          repair->outputs++;
          rtf_write_terminal_extent_alternative(candidate, trial_validates_to + 1);
        }
        write_candidate(candidate, true);
        if (repair) {
          repair->outputs++;
        }
        (*candidate)->b = parent;
        (*candidate)->flavor = saved_flavor;
        (*candidate)->best_validates_to = saved_validates_to;
        free_blockvector(&hypothesis);
        hypotheses_written++;
        if (clean_terminal_padding) {
          clean_terminal_hypotheses++;
        }
        // The loop condition stops at the cap after recording this trial.
        // An early break here would replay its publication after a checkpoint.
      }
    }

rtf_insertion_choice_complete:
    progress->choice_index = choice_index + 1;
    progress->written = hypotheses_written;
    progress->composed = composed_hypotheses_written;
    progress->clean_terminal = clean_terminal_hypotheses;
    progress->longest_complete = longest_complete_blocks;
    progress->best_partial = best_partial_apparent;
    progress->partial_blocks = best_partial_blocks;
    progress->partial_suffix_blocks = best_partial_suffix_blocks;
    progress->partial_integrity = best_partial_integrity;
    progress->partial_choice = best_partial_choice;
    if (((choice_index + 1) % 8) == 0) {
      if (repair) {
        RTF_ZIP_REPAIR_OBSERVE("trial", repair, choice_index + 1);
      }
      if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
        free(trial_data);
        free(suffix);
        return true;
      }
      if (atomic_load_explicit(&REASS_RETURN_TO_IDLE,
                               memory_order_acquire)) {
        state->progress.phase = RTF_SEARCH_TRIAL;
        if (rtf_zip_repair_checkpoint(work, *candidate, uuidp, uuidc,
                                      state, repair_owner, original)) {
          free(trial_data);
          free(suffix);
          return true;
        }
      }
    }
  }
  if (scalpel_state.mode_verbose) {
    lock_fprintf(
        stdout,
        "RTF displaced-block search: header=%" PRId64
        " gap slot=%" PRIu64 " right=%" PRId64
        " suffix blocks=%" PRIu64 " ranked=%" PRIu64
        " preserved=%" PRIu64 ".\n",
        blockvector_get_actual_blocknumber(parent, 0), gap_slot,
        right_actual, suffix_count, choice_count, hypotheses_written);
  }
  if (state->progress.phase != RTF_SEARCH_PARTIAL && !extended && !repair
      && preserve_existing_suffix && hypotheses_written != 0
      && hypotheses_written <= preserved_hypothesis_limit) {
    // A separate eight-output allowance leaves every old hypothesis available.
    hypotheses_written += rtf_reassembly_write_completed_context(
        candidate, parent, gap_slot, suffix, suffix_count, choices, choice_count);
    // The completed-search caller advances to the next gap after this barrier.
    // Restoring the same view must not publish these alternatives again.
    state->progress.phase = RTF_SEARCH_PARTIAL;
    progress->written = hypotheses_written;
    progress->composed = composed_hypotheses_written;
    progress->clean_terminal = clean_terminal_hypotheses;
    progress->longest_complete = longest_complete_blocks;
    if (completed_child && best_partial_apparent >= 0
        && best_partial_apparent < image_blocks
        && best_partial_blocks > gap_slot + 1
        && best_partial_blocks <= parent_blocks + 1
        && best_partial_suffix_blocks == best_partial_blocks - gap_slot - 1
        && best_partial_suffix_blocks <= suffix_count
        && rtf_reassembly_byte_progress(best_partial_blocks,
                                        state->complete_bytes,
                                        scalpel_state.blocksize)) {
      RTF_BYTE_CHILD_OBSERVE("before-child", *candidate, state);
      BlockVector *partial = NULL;
      init_blockvector(scalpel_state.filemirror, &partial, best_partial_blocks, false);
      for (uint64_t slot = 0; slot < gap_slot; slot++) {
        blockvector_set_apparent_blocknumber(partial, slot,
            blockvector_get_apparent_blocknumber(parent, slot));
      }
      blockvector_set_apparent_blocknumber(partial, gap_slot, best_partial_apparent);
      for (uint64_t slot = 0; slot < best_partial_suffix_blocks; slot++) {
        blockvector_set_apparent_blocknumber(partial, gap_slot + 1 + slot,
                                             suffix[slot]);
      }
      inflate_blockvector(partial);
      blockvector_set_data_length(partial,
          best_partial_blocks * (uint64_t)scalpel_state.blocksize);
      // The existing PARTIAL barrier covers both bounded context and this
      // single nonrecursive child. Save parent accounting before child handoff.
      rtf_search_save(*candidate, state);
      RTF_BYTE_CHILD_OBSERVE("saved-parent", *candidate, state);
      if (rtf_reassembly_explore_partial(work, candidate, partial, uuidp, uuidc)) {
        free(trial_data);
        free(suffix);
        return true;
      }
      RTF_BYTE_CHILD_OBSERVE("after-child", *candidate, state);
    }
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      free(trial_data);
      free(suffix);
      return true;
    }
    if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)
        && rtf_zip_repair_checkpoint(work, *candidate, uuidp, uuidc,
                                    state, NULL, NULL)) {
      free(trial_data);
      free(suffix);
      return true;
    }
  }
  // A shorter completion can occupy as many blocks as a useful partial.
  // Keep the old child decision, but offer bounded terminal context after all
  // old trials, using only their unused publication capacity.
  if (state->progress.phase != RTF_SEARCH_PARTIAL
      && extended && !repair && !(*candidate)->clone
      && preserve_existing_suffix && best_partial_apparent >= 0
      && !best_partial_integrity && best_partial_blocks <= longest_complete_blocks
      && best_partial_blocks == parent_blocks + 1
      && best_partial_suffix_blocks == suffix_count
      && hypotheses_written != 0
      && hypotheses_written < preserved_hypothesis_limit) {
    RTF_PARTIAL_CONTEXT_OBSERVE("entry", *candidate, state);
    if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
      state->progress.phase = RTF_SEARCH_TRIAL;
      if (rtf_zip_repair_checkpoint(work, *candidate, uuidp, uuidc,
                                    state, NULL, NULL)) {
        free(trial_data);
        free(suffix);
        return true;
      }
    }
    const uint64_t added = rtf_reassembly_write_terminal_continuations(
        candidate, parent, gap_slot, suffix, suffix_count, choices, choice_count,
        preserved_hypothesis_limit - hypotheses_written);
    if (added != 0) {
      hypotheses_written += added;
      state->progress.phase = RTF_SEARCH_PARTIAL;
      progress->written = hypotheses_written;
      progress->composed = composed_hypotheses_written;
      progress->clean_terminal = clean_terminal_hypotheses;
      progress->longest_complete = longest_complete_blocks;
      rtf_search_save(*candidate, state);
      RTF_PARTIAL_CONTEXT_OBSERVE("saved", *candidate, state);
      if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
        free(trial_data);
        free(suffix);
        return true;
      }
      if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)
          && rtf_zip_repair_checkpoint(work, *candidate, uuidp, uuidc,
                                      state, NULL, NULL)) {
        free(trial_data);
        free(suffix);
        return true;
      }
    }
  }
  if (state->progress.phase != RTF_SEARCH_PARTIAL
      && extended && !repair && !(*candidate)->clone && !preserve_existing_suffix
      && !(best_partial_apparent >= 0
          && (best_partial_integrity || best_partial_blocks > longest_complete_blocks))
      && hypotheses_written != 0 && hypotheses_written <= preserved_hypothesis_limit) {
    RTF_SWAP_OBSERVE("entry", *candidate, state);
    if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
      state->progress.phase = RTF_SEARCH_TRIAL;
      if (rtf_zip_repair_checkpoint(work, *candidate, uuidp, uuidc,
                                    state, NULL, NULL)) {
        free(trial_data);
        free(suffix);
        return true;
      }
    }
    uint64_t added = rtf_reassembly_write_adjacent_swap(
        candidate, parent, gap_slot,
        preserved_hypothesis_limit - hypotheses_written);
    // Keep the old spare-capacity path. At saturation, give the distinct
    // earlier-order search its own eight-output bound rather than replacing
    // an old hypothesis. The existing PARTIAL barrier saves this accounting.
    const uint64_t earlier_capacity = hypotheses_written == preserved_hypothesis_limit
        ? RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT
        : preserved_hypothesis_limit - hypotheses_written - added;
    if (earlier_capacity != 0) {
      added += rtf_reassembly_write_earlier_local(candidate, parent, gap_slot,
          earlier_capacity);
    }
    if (added != 0) {
      hypotheses_written += added;
      state->progress.phase = RTF_SEARCH_PARTIAL;
      progress->written = hypotheses_written;
      progress->composed = composed_hypotheses_written;
      progress->clean_terminal = clean_terminal_hypotheses;
      progress->longest_complete = longest_complete_blocks;
      rtf_search_save(*candidate, state);
      RTF_SWAP_OBSERVE("saved", *candidate, state);
      if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
        free(trial_data);
        free(suffix);
        return true;
      }
      if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)
          && rtf_zip_repair_checkpoint(work, *candidate, uuidp, uuidc,
                                      state, NULL, NULL)) {
        free(trial_data);
        free(suffix);
        return true;
      }
    }
  }
  if (state->progress.phase != RTF_SEARCH_PARTIAL
      && extended && !(*candidate)->clone && best_partial_apparent >= 0
      && (best_partial_integrity
          || best_partial_blocks > longest_complete_blocks)) {
    BlockVector *partial = NULL;

    clone_blockvector(parent, &partial, false);
    deflate_blockvector(partial);
    resize_blockvector(partial, best_partial_blocks);
    blockvector_set_apparent_blocknumber(
        partial, gap_slot, best_partial_apparent);
    for (uint64_t slot = 0; slot < best_partial_suffix_blocks; slot++) {
      blockvector_set_apparent_blocknumber(partial, gap_slot + 1 + slot,
                                           suffix[slot]);
    }
    inflate_blockvector(partial);
    blockvector_set_data_length(
        partial, best_partial_blocks * (uint64_t)scalpel_state.blocksize);
    // Only spend unused capacity after the old trials. Requiring an old output
    // also keeps the zero-output fallback route unchanged. PARTIAL already
    // prevents replay when the child checkpoints independently of its parent.
    if (!repair && hypotheses_written != 0
        && hypotheses_written < preserved_hypothesis_limit
        && rtf_reassembly_write_adjacent_hypothesis(candidate, partial)) {
      hypotheses_written++;
    }
    if (!repair && preserve_existing_suffix && hypotheses_written != 0
        && hypotheses_written < preserved_hypothesis_limit) {
      hypotheses_written += rtf_reassembly_write_terminal_continuations(
          candidate, parent, gap_slot, suffix, suffix_count, choices, choice_count,
          preserved_hypothesis_limit - hypotheses_written);
    }
    // Preserve the old partial and its publications before offering bounded
    // earlier-order alternatives on the original parent. Do not set PARTIAL
    // until the existing save below: the old child must still be explored.
    if (!repair && !preserve_existing_suffix && hypotheses_written != 0
        && hypotheses_written <= preserved_hypothesis_limit) {
      const uint64_t earlier_capacity = hypotheses_written == preserved_hypothesis_limit
          ? RTF_REASSEMBLY_COMPLETION_OUTPUT_LIMIT
          : preserved_hypothesis_limit - hypotheses_written;
      hypotheses_written += rtf_reassembly_write_earlier_local(
          candidate, parent, gap_slot, earlier_capacity);
    }
    state->progress.phase = RTF_SEARCH_PARTIAL;
    // The child can checkpoint independently; do not launch it again when the
    // parent resumes. Preserve the parent's completed hypothesis accounting.
    progress->written = hypotheses_written;
    progress->composed = composed_hypotheses_written;
    progress->clean_terminal = clean_terminal_hypotheses;
    progress->longest_complete = longest_complete_blocks;
    rtf_search_save(*candidate, state);
    if (rtf_reassembly_explore_partial(
            work, candidate, partial, uuidp, uuidc)) {
      free(trial_data);
      free(suffix);
      return true;
    }
  }
  if (clean_terminal_hypotheses != 0) {
    // An internal insertion is only an ordering hypothesis. Keep the
    // established path as well, even when an alternative parses completely.
    if (!extended || preserve_existing_suffix) {
      free(trial_data);
      free(suffix);
      return false;
    }
    free(trial_data);
    free(suffix);
    destroy_candidate(candidate);
    return true;
  }
  if (direct_hypothesis_written) {
    free(trial_data);
    free(suffix);
    destroy_candidate(candidate);
    return true;
  }
  if (extended && direct_fallback_blocks > gap_slot
      && direct_fallback_blocks <= gap_slot + suffix_count) {
    deflate_blockvector(parent);
    resize_blockvector(parent, direct_fallback_blocks);
    for (uint64_t slot = 0;
         slot < direct_fallback_blocks - gap_slot; slot++) {
      blockvector_set_apparent_blocknumber(parent, gap_slot + slot,
                                           suffix[slot]);
    }
    inflate_blockvector(parent);
    blockvector_set_data_length(parent, direct_fallback_length);
    *extended = true;
    free(trial_data);
    free(suffix);
    return false;
  }
  if (hypotheses_written != 0) {
    if (!extended || preserve_existing_suffix) {
      free(trial_data);
      free(suffix);
      return false;
    }
    free(trial_data);
    free(suffix);
    destroy_candidate(candidate);
    return true;
  }
  free(trial_data);
  free(suffix);
  return false;
}

// An apparent ending followed by another control can justify an optional search,
// but cannot establish provenance or reject the existing interpretation.
//
static inline bool rtf_completed_tail_group_cue(
    const uint8_t *data, uint64_t length, uint64_t boundary,
    const uint8_t *physical, uint64_t physical_length) {
  if (!data || !physical || boundary == 0 || boundary >= length
      || length - boundary >= physical_length || physical_length > 65536
      || (data[boundary] != '\\'
          && !isdigit((unsigned char)data[boundary]))
      || memcmp(data + boundary, physical, (size_t)(length - boundary)) != 0) {
    return false;
  }
  uint64_t start = boundary;
  while (start != 0 && boundary - start < 64
      && isalpha((unsigned char)data[start - 1])) {
    start--;
  }
  if (start == 0 || start == boundary || boundary - start == 64
      || data[start - 1] != '\\'
      || (start > 1 && data[start - 2] == '\\')) {
    return false;
  }
  uint64_t end = length;
  while (end > boundary && (data[end - 1] == ' ' || data[end - 1] == '\t'
      || data[end - 1] == '\r' || data[end - 1] == '\n')) {
    end--;
  }
  if (end == boundary || data[end - 1] != '}') {
    return false;
  }
  uint64_t at = length - boundary;
  uint64_t limit = physical_length;
  if (limit - at > 256) {
    limit = at + 256;
  }
  while (at < limit && (physical[at] == ' ' || physical[at] == '\t'
      || physical[at] == '\r' || physical[at] == '\n')) {
    at++;
  }
  if (at == limit) {
    return false;
  }
  const bool group = physical[at] == '{';
  if (group) {
    at++;
    while (at < limit && (physical[at] == ' ' || physical[at] == '\t'
        || physical[at] == '\r' || physical[at] == '\n')) {
      at++;
    }
  }
  if (at == limit || physical[at++] != '\\') {
    return false;
  }
  if (group && at < limit && physical[at] == '*') {
    at++;
    while (at < limit && (physical[at] == ' ' || physical[at] == '\t'
        || physical[at] == '\r' || physical[at] == '\n')) {
      at++;
    }
    if (at == limit || physical[at++] != '\\') {
      return false;
    }
  }
  const uint64_t word = at;
  while (at < limit && at - word < 64
      && isalpha((unsigned char)physical[at])) {
    at++;
  }
  return at != word && at < limit && at - word < 64
      && !(at - word == 3 && memcmp(physical + word, "rtf", 3) == 0);
}

// Bounded optional search cues, never validation or output decisions.
// The caller supplies an already completed extent; no pointers survive a query.
#ifndef RESIDUAL_ADMISSION_H
#define RESIDUAL_ADMISSION_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#define RESIDUAL_SUFFIX 1u
#define RESIDUAL_ORPHAN_FONT 2u
#define RESIDUAL_MAX_EXTENT UINT64_C(65536)
#define RESIDUAL_MAX_QUERIES UINT64_C(128)
#define RESIDUAL_BATCH_UNITS UINT64_C(1048576)
#define RESIDUAL_QUERY_UNITS UINT64_C(262144)
#define RESIDUAL_MAX_DEPTH 128
#define RESIDUAL_MAX_WORD 64
#define RESIDUAL_MIN_SUFFIX 8

typedef struct ResidualBudget {
  uint64_t queries_left, units_left;
} ResidualBudget;

typedef struct ResidualStats {
  uint64_t queries, reads, compares, steps, skipped_binary, max_depth;
  bool exhausted;
} ResidualStats;

typedef struct ResidualScan {
  const uint8_t *data;
  uint64_t extent, local_units;
  ResidualBudget *budget;
  ResidualStats *stats;
} ResidualScan;

typedef struct ResidualGroup {
  uint64_t start;
  uint8_t controls;
  bool ignored, payload, font_table, own_table, star, font_number;
} ResidualGroup;

static inline bool
residual_alpha(uint8_t c);
static inline bool
residual_digit(uint8_t c);
static inline bool
residual_charge(ResidualScan *scan, bool read);
static inline uint8_t
residual_byte(ResidualScan *scan, uint64_t at);
static inline bool
residual_equal(ResidualScan *scan, const uint8_t *word,
    uint64_t length, const char *expected);
static inline uint32_t
residual_cue_query(const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary, ResidualBudget *budget,
    ResidualStats *stats);
static inline uint32_t
residual_cue_sequence(const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary, ResidualBudget *query,
    ResidualStats *stats);
static inline uint32_t
residual_cue_admission(const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t gap, bool pending, bool already_eligible,
    ResidualStats *stats);

static inline bool residual_alpha(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static inline bool residual_digit(uint8_t c) {
  return c >= '0' && c <= '9';
}

static inline bool residual_charge(ResidualScan *scan, bool read) {
  if (scan->budget->units_left == 0 || scan->local_units == RESIDUAL_QUERY_UNITS) {
    scan->stats->exhausted = true;
    return false;
  }
  scan->budget->units_left--;
  scan->local_units++;
  if (read) {
    scan->stats->reads++;
  }
  else {
    scan->stats->compares++;
  }
  return true;
}

static inline uint8_t residual_byte(ResidualScan *scan, uint64_t at) {
  if (at >= scan->extent || !residual_charge(scan, true)) {
    return 0;
  }
  return scan->data[at];
}

static inline bool residual_equal(ResidualScan *scan, const uint8_t *word,
                                 uint64_t length, const char *expected) {
  for (uint64_t i = 0; i < length; i++) {
    if (!residual_charge(scan, false) || expected[i] == 0
        || word[i] != (uint8_t)expected[i]) {
      return false;
    }
  }
  return expected[length] == 0;
}

// Fail closed on missing root context, excessive work, unsupported Unicode
// fallback context, or malformed lexical state. False only skips an optional
// search: it does not reject or change the existing completed hypothesis.
static inline uint32_t residual_cue_query(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats) {
  if (!data || !budget || !stats || extent > materialized
      || extent > RESIDUAL_MAX_EXTENT || extent < 7 || blocksize == 0
      || blocksize > RESIDUAL_MAX_EXTENT || boundary == 0
      || boundary >= extent || boundary % blocksize != 0
      || budget->queries_left == 0 || budget->units_left == 0) {
    return 0;
  }
  budget->queries_left--;
  stats->queries++;
  stats->exhausted = false;
  ResidualScan scan = {data, extent, 0, budget, stats};
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  uint8_t suffix[RESIDUAL_MAX_WORD];
  uint64_t suffix_length = 0;
  while (suffix_length < sizeof(suffix) && suffix_length < extent - boundary) {
    const uint8_t c = residual_byte(&scan, boundary + suffix_length);
    if (!residual_alpha(c)) {
      break;
    }
    suffix[suffix_length++] = c;
  }
  bool want_suffix = suffix_length >= RESIDUAL_MIN_SUFFIX
      && suffix_length < sizeof(suffix) && suffix_length < extent - boundary;
  uint64_t right = extent - boundary;
  if (right > blocksize) {
    right = blocksize;
  }
  if (right > 512) {
    right = 512;
  }
  // This raw prefilter only avoids unnecessary anchored scans. The actual
  // decision below requires lexical group/escape/binary context.
  bool want_font = false;
  const char *font = "\\fcharset";
  for (uint64_t i = 0; i + 9 <= right && !stats->exhausted; i++) {
    uint64_t j = 0;
    while (j < 9 && residual_byte(&scan, boundary + i + j) == (uint8_t)font[j]) {
      j++;
    }
    if (j == 9) {
      want_font = true;
      break;
    }
  }
  if ((!want_suffix && !want_font) || stats->exhausted) {
    return 0;
  }
  ResidualGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  uint64_t at = 0, depth = 0, first_orphan = UINT64_MAX;
  const uint64_t stop = boundary + right;
  bool table_closed = false, prior_suffix = false, plain_boundary = false;
  while (at < stop && !stats->exhausted) {
    stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(&scan, at++);
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return 0;
      }
      ResidualGroup child = {0};
      if (depth != 0) {
        child.ignored = groups[depth - 1].ignored;
        child.payload = groups[depth - 1].payload;
        child.font_table = groups[depth - 1].font_table;
      }
      child.start = start;
      groups[depth++] = child;
      if (depth > stats->max_depth) {
        stats->max_depth = depth;
      }
      continue;
    }
    if (depth == 0) {
      return 0;
    }
    ResidualGroup *g = &groups[depth - 1];
    if (c == '}') {
      if (g->own_table && !g->ignored) {
        table_closed = true;
      }
      if (--depth == 0) {
        break;
      }
      continue;
    }
    if (c != '\\') {
      if (start == boundary && !g->ignored && !g->payload) {
        plain_boundary = true;
      }
      continue;
    }
    if (at == extent) {
      return 0;
    }
    uint8_t next = residual_byte(&scan, at);
    if (!residual_alpha(next)) {
      if (next == '*') {
        g->star = true;
      }
      uint64_t escaped = next == '\'' ? 3 : 1;
      if (escaped > extent - at) {
        return 0;
      }
      at += escaped;
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t n = 0;
    while (at < extent && residual_alpha(next)) {
      if (n == sizeof(word)) {
        return 0;
      }
      word[n++] = next;
      at++;
      next = residual_byte(&scan, at);
    }
    bool negative = next == '-';
    if (negative) {
      next = residual_byte(&scan, ++at);
    }
    bool numbered = false;
    uint64_t number = 0;
    while (at < extent && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return 0;
      }
      numbered = true;
      number = number * 10 + next - '0';
      next = residual_byte(&scan, ++at);
    }
    if (at < extent && next == ' ') {
      at++;
    }
    const bool table = residual_equal(&scan, word, n, "fonttbl");
    if (g->star) {
      // Latent styles are a recognized starred textual destination. Unknown
      // starred destinations remain opaque; inherited opacity cannot be cleared.
      g->ignored |= !table && !residual_equal(&scan, word, n, "latentstyles");
      g->star = false;
    }
    if (table && !g->ignored) {
      g->font_table = g->own_table = true;
    }
    if (residual_equal(&scan, word, n, "pict")
        || residual_equal(&scan, word, n, "objdata")
        || residual_equal(&scan, word, n, "themedata")) {
      g->payload = true;
    }
    if (residual_equal(&scan, word, n, "u")) {
      return 0;
    }
    if (residual_equal(&scan, word, n, "bin")) {
      if (!numbered || negative || number > extent - at) {
        return 0;
      }
      stats->skipped_binary += number;
      at += number;
      continue;
    }
    if (g->controls < 7) {
      g->controls++;
    }
    if (g->controls <= 6 && numbered && !negative) {
      if (residual_equal(&scan, word, n, "f")) {
        g->font_number = true;
      }
      if (g->font_number && !g->font_table && !g->ignored && !g->payload
          && table_closed && first_orphan == UINT64_MAX
          && residual_equal(&scan, word, n, "fcharset")) {
        first_orphan = g->start;
      }
    }
    if (want_suffix && at <= boundary && !g->ignored && !g->payload
        && n > suffix_length) {
      bool match = true;
      for (uint64_t i = 0; i < suffix_length; i++) {
        if (!residual_charge(&scan, false)
            || word[n - suffix_length + i] != suffix[i]) {
          match = false;
          break;
        }
      }
      prior_suffix |= match;
    }
  }
  if (stats->exhausted) {
    return 0;
  }
  uint32_t result = want_suffix && prior_suffix && plain_boundary ? RESIDUAL_SUFFIX : 0;
  if (want_font && first_orphan != UINT64_MAX
      && first_orphan / blocksize == boundary / blocksize) {
    result |= RESIDUAL_ORPHAN_FONT;
  }
  return result;
}

// Optional font-record evidence. This never validates or rejects an RTF.
#define RESIDUAL_FONT_RECORD 4u

typedef struct RtfFontRecordGroup {
  uint64_t start, first_font;
  uint8_t styles, semicolons, controls;
  bool table, own_table, record, ignored, star;
  bool font_seen, font_before, mixed_after, ambiguous, name_started;
  bool record_child, alternate, parent_ambiguous;
} RtfFontRecordGroup;

static inline uint8_t
rtf_font_record_style(ResidualScan *scan, const uint8_t *word, uint64_t length);
static inline uint32_t
rtf_font_record_query(const uint8_t *data, uint64_t materialized,
    uint64_t extent, uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats);

// These are stylesheet relationship/record properties, not font-name words.
// Matching still charges the shared optional-query work budget.
//
static inline uint8_t rtf_font_record_style(
    ResidualScan *scan, const uint8_t *word, uint64_t length) {
  static const char *const properties[] = {
    "sbasedon", "snext", "slink", "spriority", "styrsid"
  };
  for (uint8_t i = 0; i < sizeof(properties) / sizeof(properties[0]); i++) {
    if (residual_equal(scan, word, length, properties[i])) {
      return (uint8_t)(1u << i);
    }
  }
  return 0;
}

// After old cues decline, inspect only the remainder of their existing budget.
// A direct font-table child must close within the local right-hand window and
// contain exactly one internal block boundary and one unescaped semicolon.
// Unknown starred, binary, payload and Unicode contexts are not evidence.
//
static inline uint32_t rtf_font_record_query(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats) {
  if (!data || !budget || !stats || stats->exhausted
      || extent > materialized || extent > RESIDUAL_MAX_EXTENT || extent < 7
      || blocksize == 0 || blocksize > RESIDUAL_MAX_EXTENT
      || boundary == 0 || boundary >= extent || boundary % blocksize != 0
      || budget->units_left == 0) {
    return 0;
  }
  ResidualScan scan = {data, extent, 0, budget, stats};
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  uint64_t right = extent - boundary;
  if (right > blocksize) {
    right = blocksize;
  }
  if (right > 512) {
    right = 512;
  }
  const uint64_t stop = boundary + right;
  RtfFontRecordGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  uint64_t at = 0, depth = 0;
  while (at < stop && !stats->exhausted) {
    stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(&scan, at++);
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return 0;
      }
      RtfFontRecordGroup child = {0};
      child.start = start;
      if (depth != 0) {
        child.table = groups[depth - 1].table;
        child.ignored = groups[depth - 1].ignored;
        child.record = groups[depth - 1].own_table;
        child.record_child = groups[depth - 1].record;
        child.parent_ambiguous = groups[depth - 1].ambiguous
            || groups[depth - 1].semicolons != 0;
        // Nested structure is uncertain until a simple starred alternate-name
        // destination closes. Never flatten its text into record evidence.
        if (child.record_child || groups[depth - 1].semicolons != 0) {
          groups[depth - 1].ambiguous = true;
        }
        groups[depth - 1].alternate = false;
      }
      groups[depth++] = child;
      if (depth > stats->max_depth) {
        stats->max_depth = depth;
      }
      continue;
    }
    if (depth == 0) {
      return 0;
    }
    RtfFontRecordGroup *g = &groups[depth - 1];
    if (c == '}') {
      const bool role_mix = g->styles != 0
          && (g->styles & (g->styles - 1)) != 0;
      if (g->record && !g->own_table && !g->ignored && !g->ambiguous
          && g->font_before && g->semicolons == 1
          && g->start >= boundary - blocksize && g->start < boundary
          && (g->mixed_after || role_mix) && !stats->exhausted) {
        return RESIDUAL_FONT_RECORD;
      }
      if (g->record_child && g->alternate && depth > 1) {
        groups[depth - 2].ambiguous = g->parent_ambiguous;
      }
      if (--depth == 0) {
        break;
      }
      continue;
    }
    if (c != '\\') {
      if (c == ';') {
        if (g->semicolons != UINT8_MAX) {
          g->semicolons++;
        }
      }
      else if (g->semicolons != 0 && c != ' ' && c != '\t'
          && c != '\r' && c != '\n') {
        g->ambiguous = true;
      }
      else if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
        g->name_started = true;
      }
      continue;
    }
    if (at == extent) {
      return 0;
    }
    uint8_t next = residual_byte(&scan, at);
    if (!residual_alpha(next)) {
      if (next == '*') {
        g->star = true;
      }
      else {
        // Escaped text is still name content, including unknown symbols.
        // A post-terminator character makes this record ambiguous too.
        g->name_started = true;
        g->ambiguous |= g->semicolons != 0;
      }
      const uint64_t escaped = next == '\'' ? 3 : 1;
      if (escaped > extent - at) {
        return 0;
      }
      if (next == '\''
          && (!rtf_ascii_hex(residual_byte(&scan, at + 1))
              || !rtf_ascii_hex(residual_byte(&scan, at + 2)))) {
        return 0;
      }
      at += escaped;
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t n = 0;
    while (at < extent && residual_alpha(next)) {
      if (n == sizeof(word)) {
        return 0;
      }
      word[n++] = next;
      next = residual_byte(&scan, ++at);
    }
    const bool negative = next == '-';
    if (negative) {
      next = residual_byte(&scan, ++at);
    }
    bool numbered = false;
    uint64_t number = 0;
    while (at < extent && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return 0;
      }
      numbered = true;
      number = number * 10 + next - '0';
      next = residual_byte(&scan, ++at);
    }
    if (at < extent && next == ' ') {
      at++;
    }
    if (g->controls != UINT8_MAX) {
      g->controls++;
    }
    g->alternate = g->controls == 1 && g->record_child && g->star
        && !g->name_started && depth > 1
        && groups[depth - 2].font_seen
        && residual_equal(&scan, word, n, "falt");
    g->ignored |= g->star;
    g->star = false;
    // Abstention avoids interpreting raw/Unicode bytes as font structure.
    if (residual_equal(&scan, word, n, "u")
        || residual_equal(&scan, word, n, "bin")
        || residual_equal(&scan, word, n, "pict")
        || residual_equal(&scan, word, n, "objdata")
        || residual_equal(&scan, word, n, "themedata")) {
      return 0;
    }
    if (residual_equal(&scan, word, n, "fonttbl") && !g->ignored
        && depth == 2 && g->controls == 1 && !g->name_started) {
      g->table = g->own_table = true;
    }
    if (!g->record || g->ignored || g->own_table) {
      continue;
    }
    if (g->semicolons != 0) {
      g->ambiguous = true;
    }
    if (numbered && !negative && residual_equal(&scan, word, n, "f")) {
      if (!g->font_seen) {
        g->font_seen = true;
        g->first_font = number;
        g->font_before = at <= boundary && g->controls <= 3 && !g->name_started;
      }
      else if (number != g->first_font) {
        if (start >= boundary && !g->name_started) {
          g->mixed_after = true;
        }
        else {
          g->ambiguous = true;
        }
      }
    }
    if (numbered && !negative && start >= boundary) {
      g->styles |= rtf_font_record_style(&scan, word, n);
    }
  }
  return 0;
}

// Recognize only literal-byte and hexadecimal Unicode fallback units. Other
// legal RTF fallback forms remain unsupported by this optional search cue.
//
static inline bool
rtf_control_join_skip_fallback(ResidualScan *scan, uint64_t *at,
    uint64_t count);

static inline bool rtf_control_join_skip_fallback(
    ResidualScan *scan, uint64_t *at, uint64_t count) {
  if (*at > scan->extent || count > scan->extent - *at) {
    return false;
  }
  for (uint64_t i = 0; i < count; i++) {
    if (*at == scan->extent) {
      return false;
    }
    const uint8_t c = residual_byte(scan, (*at)++);
    if (c < 0x20 || c == '{' || c == '}') {
      return false;
    }
    if (c == '\\') {
      if (scan->extent - *at < 3
          || residual_byte(scan, *at) != '\''
          || !rtf_ascii_hex(residual_byte(scan, *at + 1))
          || !rtf_ascii_hex(residual_byte(scan, *at + 2))) {
        return false;
      }
      *at += 3;
    }
  }
  return !scan->stats->exhausted;
}

// A novel joined control word may hide a missing fragment. Prior occurrences
// are candidate-local evidence only; this never changes parser acceptance.
#define RESIDUAL_CONTROL_JOIN 8u
#define RESIDUAL_INFO_JOIN 16u

static inline uint32_t
rtf_control_join_query(const uint8_t *data, uint64_t materialized,
    uint64_t extent, uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats);

static inline uint32_t
rtf_control_join_scan(const uint8_t *data, uint64_t materialized,
    uint64_t extent, uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats,
    bool unicode_mode, bool *unicode_seen, bool info_mode);

// Both modes use identical evidence/order checks and the caller's remaining
// work allowance. Unicode mode only suppresses supported fallback bytes.
//
static inline uint32_t rtf_control_join_scan(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats,
    bool unicode_mode, bool *unicode_seen, bool info_mode) {
  if (!data || !budget || !stats || stats->exhausted
      || extent > materialized || extent > RESIDUAL_MAX_EXTENT || extent < 7
      || blocksize == 0 || boundary == 0 || boundary >= extent
      || boundary % blocksize != 0 || budget->units_left == 0) {
    return 0;
  }
  ResidualScan scan = {data, extent, 0, budget, stats};
  uint64_t left = boundary;
  while (left > 0 && boundary - left < RESIDUAL_MAX_WORD
      && residual_alpha(residual_byte(&scan, left - 1))) {
    left--;
  }
  const uint64_t prefix = boundary - left;
  if (prefix < 4 || prefix >= RESIDUAL_MAX_WORD || left == 0
      || residual_byte(&scan, left - 1) != '\\') {
    return 0;
  }
  uint8_t joined[RESIDUAL_MAX_WORD];
  uint64_t joined_length = 0;
  while (left + joined_length < extent && joined_length < sizeof(joined)) {
    const uint8_t c = residual_byte(&scan, left + joined_length);
    if (!residual_alpha(c)) {
      break;
    }
    joined[joined_length++] = c;
  }
  if (joined_length <= prefix || joined_length == sizeof(joined)
      || left + joined_length == extent || stats->exhausted) {
    return 0;
  }
  if (info_mode) {
    static const char *const destinations[] = {
      "title", "subject", "author", "manager", "company", "operator",
      "category", "keywords", "comment", "doccomm", "hlinkbase"
    };
    bool known = false;
    for (size_t i = 0; i < sizeof(destinations) / sizeof(destinations[0]); i++) {
      known |= residual_equal(&scan, joined, prefix, destinations[i]);
    }
    if (!known || stats->exhausted) {
      return 0;
    }
  }
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  ResidualGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  uint64_t unicode_counts[RESIDUAL_MAX_DEPTH];
  bool information_groups[RESIDUAL_MAX_DEPTH];
  uint64_t at = 0, depth = 0, prior = 0, whole = 0;
  bool anchored = false, closed = false;
  while (at < extent && !stats->exhausted) {
    stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(&scan, at++);
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return 0;
      }
      ResidualGroup child = {0};
      if (info_mode) {
        child.start = start;
        information_groups[depth] = false;
      }
      if (depth != 0) {
        child.ignored = groups[depth - 1].ignored;
        child.payload = groups[depth - 1].payload;
      }
      if (unicode_mode) {
        unicode_counts[depth] = depth == 0 ? 1 : unicode_counts[depth - 1];
      }
      groups[depth++] = child;
      if (depth > stats->max_depth) {
        stats->max_depth = depth;
      }
      continue;
    }
    if (depth == 0) {
      return 0;
    }
    ResidualGroup *g = &groups[depth - 1];
    if (c == '}') {
      if (--depth == 0) {
        closed = true;
        break;
      }
      continue;
    }
    if (c != '\\') {
      if (c == 0 || (c < 0x20 && c != '\r' && c != '\n' && c != '\t')) {
        return 0;
      }
      continue;
    }
    if (at == extent) {
      return 0;
    }
    uint8_t next = residual_byte(&scan, at);
    if (!residual_alpha(next)) {
      if (next == '*') {
        g->star = true;
      }
      const uint64_t escaped = next == '\'' ? 3 : 1;
      if (escaped > extent - at) {
        return 0;
      }
      if (next == '\'' && (!rtf_ascii_hex(residual_byte(&scan, at + 1))
          || !rtf_ascii_hex(residual_byte(&scan, at + 2)))) {
        return 0;
      }
      at += escaped;
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t count = 0;
    while (at < extent && residual_alpha(next)) {
      if (count == sizeof(word)) {
        return 0;
      }
      word[count++] = next;
      next = residual_byte(&scan, ++at);
    }
    const bool negative = next == '-';
    if (negative) {
      next = residual_byte(&scan, ++at);
    }
    bool numbered = false;
    uint64_t number = 0;
    while (at < extent && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return 0;
      }
      numbered = true;
      number = number * 10 + next - '0';
      next = residual_byte(&scan, ++at);
    }
    if (at < extent && next == ' ') {
      at++;
    }
    g->ignored |= g->star;
    g->star = false;
    if (info_mode && depth == 2 && start == g->start + 1
        && !g->ignored && !g->payload
        && residual_equal(&scan, word, count, "info")) {
      information_groups[depth - 1] = true;
    }
    if (unicode_mode && residual_equal(&scan, word, count, "uc")) {
      if (!numbered || negative) {
        return 0;
      }
      unicode_counts[depth - 1] = number;
      continue;
    }
    if (residual_equal(&scan, word, count, "u")) {
      if (!unicode_mode) {
        *unicode_seen = true;
        return 0;
      }
      // Some writers use an unsigned 16-bit value. It is not cue evidence;
      // only the inherited fallback count determines the following skip.
      if (!numbered || (negative ? number > 32768 : number > 65535)
          || !rtf_control_join_skip_fallback(
                 &scan, &at, unicode_counts[depth - 1])) {
        return 0;
      }
      continue;
    }
    if (residual_equal(&scan, word, count, "bin")) {
      if (!numbered || negative || number > extent - at) {
        return 0;
      }
      stats->skipped_binary += number;
      at += number;
      continue;
    }
    if (residual_equal(&scan, word, count, "pict")
        || residual_equal(&scan, word, count, "objdata")
        || residual_equal(&scan, word, count, "themedata")) {
      g->payload = true;
    }
    if (g->ignored || g->payload || (count != prefix && count != joined_length)) {
      continue;
    }
    bool match = true;
    for (uint64_t i = 0; i < count; i++) {
      if (!residual_charge(&scan, false) || word[i] != joined[i]) {
        match = false;
        break;
      }
    }
    if (match && count == prefix && at <= boundary) {
      prior++;
    }
    if (match && count == joined_length) {
      whole++;
      anchored |= start + 1 == left && (!info_mode
          || (depth == 3 && information_groups[depth - 2]
              && start == g->start + 1));
    }
  }
  return !stats->exhausted && closed && anchored && (info_mode || prior >= 2)
      && whole == 1 ? (info_mode ? RESIDUAL_INFO_JOIN : RESIDUAL_CONTROL_JOIN) : 0;
}

// Preserve the old pass exactly. A Unicode-only abstention can try the narrow
// scanner with the same remaining allowance, never a replenished query budget.
//
static inline uint32_t rtf_control_join_query(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats) {
  bool unicode_seen = false;
  const uint32_t old = rtf_control_join_scan(data, materialized, extent,
      blocksize, boundary, budget, stats, false, &unicode_seen, false);
  if (old != 0 || !unicode_seen || stats->exhausted) {
    return old;
  }
  return rtf_control_join_scan(data, materialized, extent, blocksize,
      boundary, budget, stats, true, NULL, false);
}

// Advisory evidence only: a definition-free row between compatible explicit
// rows may span a missing fragment. Unsupported contexts skip this query.
#define RESIDUAL_TABLE_ROW 32u

static inline uint32_t
rtf_table_row_query(const uint8_t *data, uint64_t materialized,
    uint64_t extent, uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats);

// Require root-level table controls, one explicit definition per row, and
// matching complete rows on both sides. All reads/comparisons share the old
// caller's remaining allowance; no state, output, or acceptance is changed.
//
static inline uint32_t rtf_table_row_query(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats) {
  if (!data || !budget || !stats || stats->exhausted
      || extent > materialized || extent > RESIDUAL_MAX_EXTENT || extent < 7
      || blocksize == 0 || boundary == 0 || boundary >= extent
      || boundary % blocksize != 0 || budget->units_left == 0) {
    return 0;
  }
  ResidualScan scan = {data, extent, 0, budget, stats};
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  uint64_t at = 0, depth = 0, start_row = 0;
  uint64_t definitions = 0, cells = 0, previous = 0, wanted = 0;
  bool active = false, in_table = false, awaiting = false, supported = false;
  bool closed = false;
  while (at < extent && !stats->exhausted) {
    stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(&scan, at++);
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return 0;
      }
      if (depth != 0 && !active) {
        if (awaiting) {
          return 0;
        }
        previous = 0;
      }
      depth++;
      if (depth > stats->max_depth) {
        stats->max_depth = depth;
      }
      continue;
    }
    if (depth == 0) {
      return 0;
    }
    if (c == '}') {
      if (--depth == 0) {
        closed = true;
        break;
      }
      continue;
    }
    if (c != '\\') {
      if (c == 0 || (c < 0x20 && c != '\r' && c != '\n' && c != '\t')) {
        return 0;
      }
      if (!active && c != ' ' && c != '\r' && c != '\n' && c != '\t') {
        if (awaiting) {
          return 0;
        }
        previous = 0;
      }
      continue;
    }
    if (at == extent) {
      return 0;
    }
    uint8_t next = residual_byte(&scan, at);
    if (!residual_alpha(next)) {
      // A starred extension can change destination semantics. Do not infer
      // table evidence from it, even when its contents happen to be textual.
      if (next == '*') {
        return 0;
      }
      const uint64_t escaped = next == '\'' ? 3 : 1;
      if (escaped > extent - at || (next == '\''
          && (!rtf_ascii_hex(residual_byte(&scan, at + 1))
              || !rtf_ascii_hex(residual_byte(&scan, at + 2))))) {
        return 0;
      }
      at += escaped;
      if (!active) {
        if (awaiting) {
          return 0;
        }
        previous = 0;
      }
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t count = 0;
    while (at < extent && residual_alpha(next)) {
      if (count == sizeof(word)) {
        return 0;
      }
      word[count++] = next;
      next = residual_byte(&scan, ++at);
    }
    const bool negative = next == '-';
    if (negative) {
      next = residual_byte(&scan, ++at);
    }
    bool numbered = false;
    uint64_t number = 0;
    while (at < extent && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return 0;
      }
      numbered = true;
      number = number * 10 + next - '0';
      next = residual_byte(&scan, ++at);
    }
    if (negative && !numbered) {
      return 0;
    }
    if (at < extent && next == ' ') {
      at++;
    }
    if ((word[0] == 'u' && residual_equal(&scan, word, count, "u"))
        || (word[0] == 'b' && residual_equal(&scan, word, count, "bin"))
        || (word[0] == 'p' && residual_equal(&scan, word, count, "pict"))
        || (word[0] == 'o' && residual_equal(&scan, word, count, "objdata"))
        || (word[0] == 't' && residual_equal(&scan, word, count, "themedata"))
        || (word[0] == 'n' && (residual_equal(&scan, word, count, "nestcell")
            || residual_equal(&scan, word, count, "nestrow")
            || residual_equal(&scan, word, count, "nesttableprops")
            || residual_equal(&scan, word, count, "nonesttables")))) {
      return 0;
    }
    const bool begin = word[0] == 't' && residual_equal(&scan, word, count, "trowd");
    const bool definition = word[0] == 'c' && residual_equal(&scan, word, count, "cellx");
    const bool cell = word[0] == 'c' && residual_equal(&scan, word, count, "cell");
    const bool row = word[0] == 'r' && residual_equal(&scan, word, count, "row");
    const bool intbl = word[0] == 'i' && residual_equal(&scan, word, count, "intbl");
    const bool itap = word[0] == 'i' && residual_equal(&scan, word, count, "itap");
    const bool pard = word[0] == 'p' && residual_equal(&scan, word, count, "pard");
    if ((begin || definition || cell || row || intbl || itap || pard) && depth != 1) {
      return 0;
    }
    if ((begin || cell || row) && (numbered || negative)) {
      return 0;
    }
    if (itap && (!numbered || negative || number > 1)) {
      return 0;
    }
    if (intbl) {
      if (negative || (numbered && number > 1)) {
        return 0;
      }
      in_table = !numbered || number != 0;
    }
    if (pard || (itap && number == 0)) {
      in_table = false;
      if (!active) {
        if (awaiting) {
          return 0;
        }
        previous = 0;
      }
    }
    if (begin) {
      if (active) {
        return 0;
      }
      active = true;
      start_row = start;
      definitions = cells = 0;
    }
    if (definition) {
      if (!active || cells != 0 || !numbered) {
        return 0;
      }
      definitions++;
    }
    if (cell) {
      if (!active || !in_table) {
        return 0;
      }
      cells++;
    }
    if (row) {
      if (!active || cells == 0) {
        return 0;
      }
      const bool complete = definitions != 0 && definitions == cells;
      if (awaiting) {
        if (!complete || definitions != wanted) {
          return 0;
        }
        supported = true;
        awaiting = false;
      }
      if (start_row < boundary && boundary < start && definitions == 0
          && previous != 0 && cells != previous
          && start_row / blocksize + 1 == boundary / blocksize
          && (at - 1) / blocksize == boundary / blocksize) {
        awaiting = true;
        wanted = previous;
      }
      previous = complete ? definitions : 0;
      active = false;
    }
  }
  return !stats->exhausted && closed && !active && !awaiting && supported
      ? RESIDUAL_TABLE_ROW : 0;
}

static inline bool
rtf_optional_text_pair(ResidualScan *scan, uint64_t *at);
static inline bool
rtf_optional_escape(ResidualScan *scan, uint64_t *at, uint8_t symbol);

// A high byte is supported only with an immediate raw ASCII alphanumeric.
// Consume that byte too: neither possible text interpretation supplies syntax
// or name evidence. This is an optional-query subset, not an encoding decoder.
// The caller has already charged the high byte and must clear text evidence.
//
static inline bool rtf_optional_text_pair(ResidualScan *scan, uint64_t *at) {
  if (scan->stats->exhausted || *at >= scan->extent) {
    return false;
  }
  const uint8_t next = residual_byte(scan, *at);
  if (!residual_charge(scan, false)
      || !(residual_alpha(next) || residual_digit(next))) {
    return false;
  }
  (*at)++;
  return !scan->stats->exhausted;
}

// The already-charged symbol is at *at, after the escape's backslash. Hex
// digits and decoding are charged here. On success the entire escaped text
// unit (and any neutral high-byte trail) is consumed, never rescanned as syntax.
// Callers still enforce their original star, ignored-group and text policies.
//
static inline bool rtf_optional_escape(
    ResidualScan *scan, uint64_t *at, uint8_t symbol) {
  if (scan->stats->exhausted || *at >= scan->extent
      || symbol < 0x20 || symbol >= 0x7f) {
    return false;
  }
  uint64_t next = *at + 1;
  if (symbol == '\'') {
    if (scan->extent - *at < 3) {
      return false;
    }
    uint8_t decoded = 0;
    for (uint64_t i = 1; i <= 2; i++) {
      const uint8_t digit = residual_byte(scan, *at + i);
      if (!residual_charge(scan, false) || !rtf_ascii_hex(digit)) {
        return false;
      }
      const uint8_t value = residual_digit(digit) ? digit - '0'
          : (digit >= 'a' ? digit - 'a' : digit - 'A') + 10;
      decoded = (uint8_t)((decoded << 4) | value);
    }
    next += 2;
    if (decoded < 0x20 || decoded == 0x7f
        || (decoded >= 0x80 && !rtf_optional_text_pair(scan, &next))) {
      return false;
    }
  }
  *at = next;
  return !scan->stats->exhausted;
}

// Optional local writer-pattern evidence, never a validity or spelling rule.
// Legal short controls can satisfy this pattern; parser acceptance is unchanged.
#define RESIDUAL_SHORT_CONTROL 64u

typedef struct RtfShortWord {
  uint32_t start, end, group;
  uint8_t length;
  bool numeric;
} RtfShortWord;

typedef struct RtfShortGroup {
  uint32_t start;
  bool ignored, payload, fresh;
} RtfShortGroup;

typedef struct RtfShortEvidence {
  RtfShortWord target[5], spelling;
  uint32_t short_start;
  uint8_t short_length, occurrences, witnesses;
  bool found, conflict;
} RtfShortEvidence;

static inline bool
rtf_short_word_equal(ResidualScan *scan, const RtfShortWord *left,
    const RtfShortWord *right, uint64_t length);
static inline bool
rtf_short_control_scan(ResidualScan *scan, uint64_t boundary,
    RtfShortEvidence *evidence, bool peers);
static inline uint32_t
rtf_short_control_query(const uint8_t *data, uint64_t materialized,
    uint64_t extent, uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats);

// Names are kept as bounded input offsets, not an allocated token inventory.
// Every source read and byte comparison consumes the caller's shared budget.
//
static inline bool rtf_short_word_equal(
    ResidualScan *scan, const RtfShortWord *left,
    const RtfShortWord *right, uint64_t length) {
  for (uint64_t i = 0; i < length; i++) {
    const uint8_t a = residual_byte(scan, left->start + i);
    const uint8_t b = residual_byte(scan, right->start + i);
    if (!residual_charge(scan, false) || a != b) {
      return false;
    }
  }
  return !scan->stats->exhausted;
}

// Both passes stream through a closed root. Group openings identify instances;
// equal depth does not. A window never crosses text, escapes, or a subgroup.
// Actual Unicode fallback and binary data skip the entire optional query.
//
static inline bool rtf_short_control_scan(
    ResidualScan *scan, uint64_t boundary,
    RtfShortEvidence *evidence, bool peers) {
  RtfShortGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  RtfShortWord window[5] = {{0}};
  uint64_t at = 0, depth = 0, count = 0;
  while (at < scan->extent && !scan->stats->exhausted) {
    scan->stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(scan, at++);
    if (c >= 0x7f) {
      if (c == 0x7f || depth == 0 || !rtf_optional_text_pair(scan, &at)) {
        return false;
      }
      count = 0;
      groups[depth - 1].fresh = false;
      continue;
    }
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return false;
      }
      RtfShortGroup group = {.start = (uint32_t)start, .fresh = true};
      if (depth != 0) {
        group.ignored = groups[depth - 1].ignored;
        group.payload = groups[depth - 1].payload;
        groups[depth - 1].fresh = false;
      }
      groups[depth++] = group;
      if (depth > scan->stats->max_depth) {
        scan->stats->max_depth = depth;
      }
      count = 0;
      continue;
    }
    if (depth == 0) {
      return false;
    }
    RtfShortGroup *group = &groups[depth - 1];
    if (c == '}') {
      count = 0;
      if (--depth == 0) {
        return !scan->stats->exhausted;
      }
      continue;
    }
    if (c != '\\') {
      if (c == 0 || (c < 0x20 && c != '\r' && c != '\n' && c != '\t')) {
        return false;
      }
      if (c != ' ' && c != '\r' && c != '\n' && c != '\t') {
        count = 0;
        group->fresh = false;
      }
      continue;
    }
    if (at == scan->extent) {
      return false;
    }
    uint8_t next = residual_byte(scan, at);
    if (!residual_alpha(next)) {
      count = 0;
      if (next == '*') {
        if (!group->fresh) {
          return false;
        }
        group->ignored = true;
      }
      else {
        group->fresh = false;
      }
      if (!rtf_optional_escape(scan, &at, next)) {
        return false;
      }
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t length = 0;
    const uint64_t word_start = at;
    while (at < scan->extent && residual_alpha(next)) {
      if (length == sizeof(word) - 1) {
        return false;
      }
      word[length++] = next;
      next = residual_byte(scan, ++at);
    }
    const uint64_t end = at;
    const bool negative = next == '-';
    if (negative) {
      next = residual_byte(scan, ++at);
    }
    bool numeric = false;
    uint64_t number = 0;
    while (at < scan->extent && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return false;
      }
      numeric = true;
      number = number * 10 + next - '0';
      next = residual_byte(scan, ++at);
    }
    if (negative && !numeric) {
      return false;
    }
    if (at < scan->extent && next == ' ') {
      at++;
    }
    if ((word[0] == 'u' && residual_equal(scan, word, length, "u"))
        || (word[0] == 'b' && residual_equal(scan, word, length, "bin"))) {
      return false;
    }
    // No fallback is interpreted: any later u control aborts both passes.
    // A legal uc declaration alone is only a break in local control context.
    if (word[0] == 'u' && residual_equal(scan, word, length, "uc")) {
      if (!numeric || negative || number > RESIDUAL_MAX_EXTENT) {
        return false;
      }
      count = 0;
      group->fresh = false;
      continue;
    }
    const bool payload = (word[0] == 'p' && residual_equal(scan, word, length, "pict"))
        || (word[0] == 'o' && residual_equal(scan, word, length, "objdata"))
        || (word[0] == 't' && residual_equal(scan, word, length, "themedata"));
    if (payload) {
      if (!group->fresh) {
        return false;
      }
      group->payload = true;
    }
    group->fresh = false;
    if (group->ignored || group->payload) {
      count = 0;
      continue;
    }
    const RtfShortWord token = {(uint32_t)word_start, (uint32_t)end,
        group->start, (uint8_t)length, numeric};
    if (!peers && length == evidence->short_length) {
      const RtfShortWord short_word = {.start = evidence->short_start};
      if (rtf_short_word_equal(scan, &token, &short_word, length)) {
        if (++evidence->occurrences > 1) {
          return false;
        }
      }
    }
    if (count == 5) {
      for (uint64_t i = 0; i < 4; i++) {
        window[i] = window[i + 1];
      }
      count--;
    }
    window[count++] = token;
    if (count != 5) {
      continue;
    }
    const RtfShortWord *middle = &window[2];
    if (!peers) {
      if (middle->end == boundary && middle->numeric
          && middle->start == evidence->short_start) {
        for (uint64_t i = 0; i < 5; i++) {
          evidence->target[i] = window[i];
        }
        evidence->found = true;
      }
      continue;
    }
    const RtfShortWord *target = &evidence->target[2];
    if (middle->end >= boundary || middle->group != target->group
        || middle->length <= target->length || middle->numeric != target->numeric
        || !rtf_short_word_equal(scan, middle, target, target->length)) {
      continue;
    }
    bool match = true;
    for (uint64_t i = 0; i < 5 && match; i++) {
      if (i != 2) {
        const RtfShortWord *wanted = &evidence->target[i];
        match = window[i].length == wanted->length
            && window[i].numeric == wanted->numeric
            && rtf_short_word_equal(scan, &window[i], wanted, wanted->length);
      }
    }
    if (!match) {
      continue;
    }
    if (evidence->witnesses == 0) {
      evidence->spelling = *middle;
    }
    else if (middle->length != evidence->spelling.length
        || !rtf_short_word_equal(scan, middle, &evidence->spelling, middle->length)) {
      evidence->conflict = true;
    }
    if (evidence->witnesses < 2) {
      evidence->witnesses++;
    }
  }
  return false;
}

// A raw seam prefilter cannot admit anything: both complete lexical scans are
// mandatory. They share one ResidualScan and the unchanged remaining allowance.
//
static inline uint32_t rtf_short_control_query(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats) {
  if (!data || !budget || !stats || stats->exhausted || budget->units_left == 0
      || extent > materialized || extent > RESIDUAL_MAX_EXTENT || extent < 7
      || blocksize == 0 || boundary == 0 || boundary >= extent
      || boundary % blocksize != 0) {
    return 0;
  }
  ResidualScan scan = {data, extent, 0, budget, stats};
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  uint64_t end = boundary;
  uint8_t next = residual_byte(&scan, boundary);
  if (next == '-' && boundary + 1 < extent) {
    next = residual_byte(&scan, boundary + 1);
  }
  if (!residual_digit(next)) {
    return 0;
  }
  RtfShortEvidence evidence = {0};
  while (end > 0 && residual_alpha(residual_byte(&scan, end - 1))) {
    if (++evidence.short_length > 3) {
      return 0;
    }
    end--;
  }
  if (end == 0 || evidence.short_length == 0
      || residual_byte(&scan, end - 1) != '\\' || stats->exhausted) {
    return 0;
  }
  evidence.short_start = (uint32_t)end;
  if (!rtf_short_control_scan(&scan, boundary, &evidence, false)
      || !evidence.found || evidence.occurrences != 1 || stats->exhausted) {
    return 0;
  }
  return rtf_short_control_scan(&scan, boundary, &evidence, true)
      && !stats->exhausted && evidence.witnesses == 2 && !evidence.conflict
      ? RESIDUAL_SHORT_CONTROL : 0;
}

// Advisory latent-style record evidence; never a validity or output rule.
#define RESIDUAL_LATENT_RECORD 128u

typedef struct RtfLatentGroup {
  uint64_t record_start;
  uint8_t controls, before, after;
  bool star, text, latent, exceptions, bad;
  bool name_before, second_name;
} RtfLatentGroup;

static inline uint8_t rtf_latent_property(
    ResidualScan *scan, const uint8_t *word, uint64_t length);
static inline uint32_t rtf_latent_record_query(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats);

static inline uint8_t rtf_latent_property(
    ResidualScan *scan, const uint8_t *word, uint64_t length) {
  static const char *const names[] = {
    "lsdpriority", "lsdunhideused", "lsdsemihidden", "lsdqformat", "lsdlocked"
  };
  for (uint8_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (residual_equal(scan, word, length, names[i])) {
      return (uint8_t)(1u << i);
    }
  }
  return 0;
}

// Recognize only direct, flat exception records in a rooted latentstyles
// destination. A second property cluster after literal name text is a search
// hint, not proof of corruption: readers may tolerate noncanonical overrides.
// Ambiguous name encodings and nested structure contribute no evidence.
static inline uint32_t rtf_latent_record_query(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary,
    ResidualBudget *budget, ResidualStats *stats) {
  if (!data || !budget || !stats || stats->exhausted
      || extent > materialized || extent > RESIDUAL_MAX_EXTENT || extent < 7
      || blocksize == 0 || blocksize > RESIDUAL_MAX_EXTENT
      || boundary == 0 || boundary >= extent || boundary % blocksize != 0
      || budget->units_left == 0) {
    return 0;
  }
  uint64_t right = extent - boundary;
  if (right > blocksize) {
    right = blocksize;
  }
  if (right > 512) {
    right = 512;
  }
  const uint64_t stop = boundary + right;
  ResidualScan scan = {data, stop, 0, budget, stats};
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  RtfLatentGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  uint64_t at = 0, depth = 0;
  while (at < stop && !stats->exhausted) {
    stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(&scan, at++);
    if (c >= 0x7f) {
      if (c == 0x7f || depth == 0 || !rtf_optional_text_pair(&scan, &at)) {
        return 0;
      }
      groups[depth - 1].bad = groups[depth - 1].text = true;
      continue;
    }
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return 0;
      }
      if (depth != 0) {
        groups[depth - 1].bad = true;
      }
      groups[depth++] = (RtfLatentGroup){0};
      if (depth > stats->max_depth) {
        stats->max_depth = depth;
      }
      continue;
    }
    if (depth == 0) {
      return 0;
    }
    RtfLatentGroup *g = &groups[depth - 1];
    if (c == '}') {
      if (--depth == 0) {
        return 0;
      }
      continue;
    }
    if (c != '\\') {
      if (g->exceptions && c == ';') {
        if (!g->bad && g->before == g->after
            && (g->before & (g->before - 1)) != 0
            && g->name_before && g->second_name
            && g->record_start >= boundary - blocksize
            && g->record_start < boundary && start > boundary
            && !stats->exhausted) {
          return RESIDUAL_LATENT_RECORD;
        }
        g->record_start = 0;
        g->before = g->after = 0;
        g->bad = g->name_before = g->second_name = g->text = false;
      }
      else if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
        g->text = true;
        if (g->exceptions) {
          if (c < 0x20 || c >= 0x7f || g->before == 0) {
            g->bad = true;
          }
          if (g->after != 0) {
            g->second_name = true;
          }
          else if (start < boundary) {
            g->name_before = true;
          }
        }
      }
      continue;
    }
    if (at == stop) {
      return 0;
    }
    uint8_t next = residual_byte(&scan, at);
    if (!residual_alpha(next)) {
      if (next == '*' && g->controls == 0 && !g->text && !g->star) {
        g->star = true;
      }
      else {
        g->bad = g->text = true;
      }
      if (!rtf_optional_escape(&scan, &at, next)) {
        return 0;
      }
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t n = 0;
    while (at < stop && residual_alpha(next)) {
      if (n == sizeof(word)) {
        return 0;
      }
      word[n++] = next;
      next = residual_byte(&scan, ++at);
    }
    const bool negative = next == '-';
    if (negative) {
      next = residual_byte(&scan, ++at);
    }
    bool numbered = false;
    uint64_t number = 0;
    while (at < stop && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return 0;
      }
      numbered = true;
      number = number * 10 + next - '0';
      next = residual_byte(&scan, ++at);
    }
    if (at == stop || (negative && !numbered)) {
      return 0;
    }
    if (next == ' ') {
      at++;
    }
    if (g->controls != UINT8_MAX) {
      g->controls++;
    }
    if (depth == 1 && g->controls == 1
        && (g->star || g->text || !numbered || negative || number != 1
            || !residual_equal(&scan, word, n, "rtf"))) {
      return 0;
    }
    if (residual_equal(&scan, word, n, "u")
        || residual_equal(&scan, word, n, "bin")
        || residual_equal(&scan, word, n, "pict")
        || residual_equal(&scan, word, n, "objdata")
        || residual_equal(&scan, word, n, "themedata")) {
      return 0;
    }
    if (depth == 2 && g->controls == 1 && g->star && !g->text
        && !numbered && !negative
        && residual_equal(&scan, word, n, "latentstyles")) {
      g->latent = true;
    }
    if (depth == 3 && groups[depth - 2].latent && g->controls == 1
        && !g->star && !g->text && !numbered && !negative
        && residual_equal(&scan, word, n, "lsdlockedexcept")) {
      g->exceptions = true;
      continue;
    }
    if (!g->exceptions) {
      continue;
    }
    const uint8_t property = rtf_latent_property(&scan, word, n);
    if (property == 0 || !numbered || negative
        || (property == 1 ? number > 99 : number > 1)) {
      g->bad = true;
      continue;
    }
    if (g->text) {
      if (!g->name_before || start < boundary || g->second_name
          || (g->after & property) != 0) {
        g->bad = true;
      }
      g->after |= property;
    }
    else {
      if ((g->before & property) != 0 || at > boundary) {
        g->bad = true;
      }
      if (g->before == 0) {
        g->record_start = start;
      }
      g->before |= property;
    }
  }
  return 0;
}

// Optional range evidence, not a validator or an RSID membership rule.
#define RESIDUAL_RSID_RANGE 256u

typedef struct RtfRsidGroup {
  bool started, star, ignored, table;
} RtfRsidGroup;

static inline bool rtf_rsid_word(ResidualScan *scan,
    const uint8_t *word, uint64_t length, bool table);
static inline uint32_t rtf_rsid_range_query(const uint8_t *data,
    uint64_t materialized, uint64_t extent, uint32_t blocksize,
    uint64_t boundary, ResidualBudget *budget, ResidualStats *stats);

static inline bool rtf_rsid_word(ResidualScan *scan,
    const uint8_t *word, uint64_t length, bool table) {
  if (table) {
    return residual_equal(scan, word, length, "rsid");
  }
  static const char *const names[] = {
    "insrsid", "delrsid", "charrsid", "sectrsid", "pararsid", "tblrsid", "rsidroot"
  };
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (residual_equal(scan, word, length, names[i])) {
      return true;
    }
  }
  return false;
}

// Scan the complete root before publishing a cue. Unsupported encodings,
// Unicode fallback and binary/deep destinations cause abstention everywhere,
// including after the candidate token. Numeric value, not digit count, matters.
static inline uint32_t rtf_rsid_range_query(const uint8_t *data,
    uint64_t materialized, uint64_t extent, uint32_t blocksize,
    uint64_t boundary, ResidualBudget *budget, ResidualStats *stats) {
  if (!data || !budget || !stats || stats->exhausted
      || extent > materialized || extent > RESIDUAL_MAX_EXTENT || extent < 7
      || blocksize == 0 || blocksize > RESIDUAL_MAX_EXTENT
      || boundary == 0 || boundary >= extent || boundary % blocksize != 0
      || budget->units_left == 0) {
    return 0;
  }
  ResidualScan scan = {data, extent, 0, budget, stats};
  // A numeric-token interior must have a digit on each side. Charge both
  // necessary reads before checking; this filter never supplies evidence.
  const uint8_t left = residual_byte(&scan, boundary - 1);
  const uint8_t right = residual_byte(&scan, boundary);
  if (stats->exhausted || !residual_digit(left) || !residual_digit(right)) {
    return 0;
  }
  const char *magic = "{\\rtf1";
  for (uint64_t i = 0; i < 6; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  RtfRsidGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  uint64_t at = 0, depth = 0;
  bool closed = false, found = false, ansi = false, codepage = false;
  while (at < extent && !stats->exhausted) {
    stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(&scan, at++);
    if (closed) {
      if (c != 0 && c != ' ' && c != '\r' && c != '\n' && c != '\t') {
        return 0;
      }
      continue;
    }
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return 0;
      }
      RtfRsidGroup child = {0};
      if (depth) {
        child.ignored = groups[depth - 1].ignored || groups[depth - 1].table;
        groups[depth - 1].started = true;
      }
      groups[depth++] = child;
      if (depth > stats->max_depth) {
        stats->max_depth = depth;
      }
      continue;
    }
    if (!depth) {
      return 0;
    }
    RtfRsidGroup *g = &groups[depth - 1];
    if (c == '}') {
      if (g->star) {
        return 0;
      }
      closed = --depth == 0;
      continue;
    }
    if (c != '\\') {
      if (c >= 0x7f || (c < 0x20 && c != '\r' && c != '\n' && c != '\t')) {
        return 0;
      }
      if (c != ' ' && c != '\r' && c != '\n' && c != '\t') {
        if (g->star) {
          return 0;
        }
        g->started = true;
      }
      continue;
    }
    if (at == extent) {
      return 0;
    }
    uint8_t next = residual_byte(&scan, at);
    if (!residual_alpha(next)) {
      if (next == '*') {
        if (g->started || g->star) {
          return 0;
        }
        g->star = true;
        at++;
        continue;
      }
      if (g->star) {
        return 0;
      }
      if (next == '\'') {
        // The shared helper proves lexical neutrality, not an active encoding.
        if (!ansi || !codepage || !rtf_optional_escape(&scan, &at, next)) {
          return 0;
        }
      }
      else if (next == '\\' || next == '{' || next == '}' || next == '~'
          || next == '-' || next == '_' || next == '\r' || next == '\n') {
        at++;
      }
      else {
        return 0;
      }
      g->started = true;
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t count = 0;
    while (at < extent && residual_alpha(next)) {
      if (count == sizeof(word)) {
        return 0;
      }
      word[count++] = next;
      next = residual_byte(&scan, ++at);
    }
    const bool negative = next == '-';
    if (negative) {
      next = residual_byte(&scan, ++at);
    }
    const uint64_t digits = at;
    uint64_t number = 0;
    while (at < extent && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return 0;
      }
      number = number * 10 + next - '0';
      next = residual_byte(&scan, ++at);
    }
    const uint64_t end = at;
    const bool numbered = end != digits;
    if (negative && !numbered) {
      return 0;
    }
    if (next == ' ' && at < extent) {
      at++;
    }
    const bool table = residual_equal(&scan, word, count, "rsidtbl");
    if (table && g->star && !g->started && depth == 2 && !g->ignored) {
      g->table = true;
    }
    else if (g->star) {
      g->ignored = true;
    }
    g->star = false;
    if (residual_equal(&scan, word, count, "rtf")) {
      if (start != 1 || !numbered || negative || number != 1) {
        return 0;
      }
    }
    if (residual_equal(&scan, word, count, "ansi")) {
      if (depth != 1 || numbered) {
        return 0;
      }
      ansi = true;
    }
    if (residual_equal(&scan, word, count, "ansicpg")) {
      if (depth != 1 || !numbered || negative || number != 1252) {
        return 0;
      }
      codepage = true;
    }
    if (residual_equal(&scan, word, count, "cpg")
        && (!numbered || negative || number < 1250 || number > 1258)) {
      return 0;
    }
    if (residual_equal(&scan, word, count, "fcharset")
        || residual_equal(&scan, word, count, "cchs")) {
      if (!numbered || negative || !(number == 0 || number == 1 || number == 2
          || number == 161 || number == 162 || number == 163 || number == 177
          || number == 178 || number == 186 || number == 204 || number == 238)) {
        return 0;
      }
    }
    static const char *const unsupported[] = {
      "u", "bin", "pict", "objdata", "themedata", "dbch", "mac", "pc", "pca", "jis"
    };
    for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
      if (residual_equal(&scan, word, count, unsupported[i])) {
        return 0;
      }
    }
    if (!g->started) {
      // Unknown group-leading controls may name destinations. Do not infer
      // their body semantics, even without the optional-destination marker.
      static const char *const formatting[] = {
        "rtf", "b", "i", "ul", "f", "plain", "pard", "rtlch", "ltrch", "loch", "hich"
      };
      bool known = g->table || rtf_rsid_word(&scan, word, count, false);
      for (size_t i = 0; i < sizeof(formatting) / sizeof(formatting[0]); i++) {
        known |= residual_equal(&scan, word, count, formatting[i]);
      }
      g->ignored |= !known;
    }
    g->started = true;
    if (!g->ignored && numbered && digits < boundary && boundary < end
        && rtf_rsid_word(&scan, word, count, g->table)
        && number > (negative ? UINT64_C(2147483648) : UINT64_C(2147483647))) {
      found = true;
    }
  }
  return closed && ansi && codepage && found && !stats->exhausted ? RESIDUAL_RSID_RANGE : 0;
}

// Advisory repeated sibling-record context, not a style-validity rule.
#define RESIDUAL_WRITER_CONTEXT 512u

typedef struct RtfWriterGroup {
  uint32_t start, sheet, uc;
  bool fresh, ignored, payload, stylesheet, record, matched, terminated;
} RtfWriterGroup;

typedef struct RtfWriterEvidence {
  RtfShortWord target[4], spelling;
  uint32_t sheet, record;
  uint8_t witnesses;
  bool found, conflict;
} RtfWriterEvidence;

static inline bool rtf_writer_byte(ResidualScan *scan, uint64_t at, uint8_t *value);
static inline bool rtf_writer_equal(ResidualScan *scan,
    const RtfShortWord *left, const RtfShortWord *right);
static inline bool rtf_writer_scan(ResidualScan *scan, uint64_t boundary,
    RtfWriterEvidence *evidence, bool peers);
static inline uint32_t rtf_writer_context_query(const uint8_t *data,
    uint64_t materialized, uint64_t extent, uint32_t blocksize,
    uint64_t boundary, ResidualBudget *budget, ResidualStats *stats);

// Deliberately conservative prefix coverage, also applied inside opaque data.
// A raw escaped-quote lookalike may abstain; it can never become syntax.
//
static inline bool rtf_writer_byte(ResidualScan *scan, uint64_t at, uint8_t *value) {
  if (at >= scan->extent) {
    return false;
  }
  const uint8_t c = residual_byte(scan, at);
  if (scan->stats->exhausted || c >= 0x7f) {
    return false;
  }
  if (c == '\'' && at != 0) {
    const uint8_t previous = residual_byte(scan, at - 1);
    if (scan->stats->exhausted || previous == '\\') {
      return false;
    }
  }
  *value = c;
  return true;
}

// A name hash is never evidence. Compare bounded input bytes exactly.
//
static inline bool rtf_writer_equal(ResidualScan *scan,
    const RtfShortWord *left, const RtfShortWord *right) {
  return residual_charge(scan, false)
      && left->length == right->length && left->numeric == right->numeric
      && rtf_short_word_equal(scan, left, right, left->length);
}

// Scan from the root to the selected stylesheet's close. Only closed earlier
// sibling records count; later body content is outside this prefix witness.
//
static inline bool rtf_writer_scan(ResidualScan *scan, uint64_t boundary,
    RtfWriterEvidence *evidence, bool peers) {
  RtfWriterGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  RtfShortWord window[4] = {{0}};
  uint64_t at = 0, depth = 0, count = 0;
  while (at < scan->extent && !scan->stats->exhausted) {
    scan->stats->steps++;
    const uint64_t start = at;
    uint8_t c;
    if (!rtf_writer_byte(scan, at++, &c)) {
      return false;
    }
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return false;
      }
      RtfWriterGroup child = {.start = (uint32_t)start, .uc = 1, .fresh = true};
      if (depth != 0) {
        RtfWriterGroup *parent = &groups[depth - 1];
        child.ignored = parent->ignored;
        child.payload = parent->payload;
        child.uc = parent->uc;
        child.sheet = parent->sheet;
        parent->fresh = false;
        parent->terminated = false;
      }
      groups[depth++] = child;
      if (depth > scan->stats->max_depth) {
        scan->stats->max_depth = depth;
      }
      count = 0;
      continue;
    }
    if (depth == 0) {
      return false;
    }
    RtfWriterGroup *group = &groups[depth - 1];
    if (c == '}') {
      if (group->record) {
        if (!group->terminated) {
          return false;
        }
        if (peers && group->matched && evidence->witnesses < 2) {
          evidence->witnesses++;
        }
      }
      if (group->stylesheet && evidence->found && group->start == evidence->sheet) {
        return !scan->stats->exhausted;
      }
      count = 0;
      if (--depth == 0) {
        return false;
      }
      continue;
    }
    if (c != '\\') {
      if (c == 0 || (c < 0x20 && c != '\r' && c != '\n' && c != '\t')) {
        return false;
      }
      if (c != ' ' && c != '\r' && c != '\n' && c != '\t') {
        group->fresh = false;
        group->terminated = c == ';';
        count = 0;
      }
      continue;
    }
    uint8_t next;
    if (!rtf_writer_byte(scan, at, &next)) {
      return false;
    }
    group->terminated = false;
    if (!residual_alpha(next)) {
      count = 0;
      if (next == '*') {
        if (!group->fresh) {
          return false;
        }
        group->ignored = true;
      }
      else {
        group->fresh = false;
      }
      if (next < 0x20 && next != '\r' && next != '\n') {
        return false;
      }
      at++;
      continue;
    }
    uint8_t word[RESIDUAL_MAX_WORD];
    uint64_t length = 0;
    const uint64_t word_start = at;
    while (residual_alpha(next)) {
      if (length == sizeof(word) - 1) {
        return false;
      }
      word[length++] = next;
      if (!rtf_writer_byte(scan, ++at, &next)) {
        return false;
      }
    }
    const uint64_t end = at;
    const bool negative = next == '-';
    if (negative && !rtf_writer_byte(scan, ++at, &next)) {
      return false;
    }
    bool numeric = false;
    uint64_t number = 0, digits = 0;
    while (residual_digit(next)) {
      if (++digits > 20 || number > (UINT64_MAX - (next - '0')) / 10) {
        return false;
      }
      numeric = true;
      number = number * 10 + next - '0';
      if (!rtf_writer_byte(scan, ++at, &next)) {
        return false;
      }
    }
    if (negative && !numeric) {
      return false;
    }
    if (next == ' ') {
      at++;
    }
    if (word[0] == 'u' && residual_equal(scan, word, length, "uc")) {
      if (!numeric || negative || number > RESIDUAL_MAX_EXTENT) {
        return false;
      }
      group->uc = (uint32_t)number;
      group->fresh = false;
      count = 0;
      continue;
    }
    if (word[0] == 'u' && residual_equal(scan, word, length, "u")) {
      if (!numeric || number > (negative ? UINT64_C(32768) : UINT64_C(65535))) {
        return false;
      }
      for (uint64_t i = 0; i < group->uc; i++) {
        if (!rtf_writer_byte(scan, at++, &next) || next < 0x20
            || next == '{' || next == '}' || next == '\\') {
          return false;
        }
      }
      group->fresh = false;
      count = 0;
      continue;
    }
    if (word[0] == 'b' && residual_equal(scan, word, length, "bin")) {
      if (!numeric || negative || number > scan->extent - at) {
        return false;
      }
      for (uint64_t i = 0; i < number; i++) {
        if (!rtf_writer_byte(scan, at++, &next)) {
          return false;
        }
      }
      group->fresh = false;
      count = 0;
      continue;
    }
    const bool payload = (word[0] == 'p' && residual_equal(scan, word, length, "pict"))
        || (word[0] == 'o' && residual_equal(scan, word, length, "objdata"))
        || (word[0] == 't' && residual_equal(scan, word, length, "themedata"));
    group->payload |= payload;
    if (depth == 1 && group->fresh && (start != 1 || !numeric || negative
        || number != 1 || !residual_equal(scan, word, length, "rtf"))) {
      return false;
    }
    if (depth == 2 && group->fresh && !group->ignored && !group->payload
        && !numeric && residual_equal(scan, word, length, "stylesheet")) {
      group->stylesheet = true;
      group->sheet = group->start;
    }
    const bool definition = depth == 3 && groups[depth - 2].stylesheet
        && group->fresh && !group->ignored && !group->payload && numeric
        && residual_equal(scan, word, length, "s");
    group->fresh = false;
    if (definition) {
      group->record = true;
      count = 0;
      continue;
    }
    if (!group->record || group->ignored || group->payload) {
      count = 0;
      continue;
    }
    const RtfShortWord token = {(uint32_t)word_start, (uint32_t)end,
        group->start, (uint8_t)length, numeric};
    if (count == 4) {
      for (uint64_t i = 0; i < 3; i++) {
        window[i] = window[i + 1];
      }
      count--;
    }
    window[count++] = token;
    if (count != 4 || !window[2].numeric) {
      continue;
    }
    const RtfShortWord *middle = &window[2];
    if (!peers) {
      if (middle->start - 1 < boundary && boundary <= middle->end) {
        for (uint64_t i = 0; i < 4; i++) {
          evidence->target[i] = window[i];
        }
        evidence->record = group->start;
        evidence->sheet = group->sheet;
        evidence->found = true;
      }
      continue;
    }
    if (!residual_charge(scan, false) || group->sheet != evidence->sheet
        || group->start >= evidence->record) {
      continue;
    }
    bool match = true;
    for (uint64_t i = 0; i < 4 && match; i++) {
      if (i != 2) {
        match = rtf_writer_equal(scan, &window[i], &evidence->target[i]);
      }
    }
    if (!match) {
      continue;
    }
    if (evidence->spelling.length == 0) {
      evidence->spelling = *middle;
    }
    else if (!rtf_writer_equal(scan, middle, &evidence->spelling)) {
      evidence->conflict = true;
    }
    group->matched = true;
  }
  return false;
}

// The two necessary seam reads cannot supply positive evidence. Both passes
// retain one scan's local counter and the caller's remaining shared allowance.
//
static inline uint32_t rtf_writer_context_query(const uint8_t *data,
    uint64_t materialized, uint64_t extent, uint32_t blocksize,
    uint64_t boundary, ResidualBudget *budget, ResidualStats *stats) {
  if (!data || !budget || !stats || stats->exhausted || budget->units_left == 0
      || extent > materialized || extent > RESIDUAL_MAX_EXTENT || extent < 7
      || blocksize == 0 || blocksize > RESIDUAL_MAX_EXTENT
      || boundary == 0 || boundary >= extent || boundary % blocksize != 0) {
    return 0;
  }
  ResidualScan scan = {data, extent, 0, budget, stats};
  const uint8_t left = residual_byte(&scan, boundary - 1);
  const uint8_t right = residual_byte(&scan, boundary);
  if (stats->exhausted || !((left == '\\' && residual_alpha(right))
      || (residual_alpha(left) && (residual_alpha(right)
          || residual_digit(right) || right == '-')))) {
    return 0;
  }
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  RtfWriterEvidence evidence = {0};
  if (!rtf_writer_scan(&scan, boundary, &evidence, false)
      || !evidence.found || stats->exhausted) {
    return 0;
  }
  return rtf_writer_scan(&scan, boundary, &evidence, true)
      && evidence.witnesses == 2 && !evidence.conflict && !stats->exhausted
      && !rtf_writer_equal(&scan, &evidence.target[2], &evidence.spelling)
      && !stats->exhausted ? RESIDUAL_WRITER_CONTEXT : 0;
}

// Run the existing advisory sequence against the caller's remaining budget.
// A hit requests search only; no query changes parser acceptance.
//
static inline uint32_t residual_cue_sequence(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t boundary, ResidualBudget *query,
    ResidualStats *stats) {
  const uint32_t old = residual_cue_query(data, materialized, extent,
      blocksize, boundary, query, stats);
  if (old != 0) {
    return old;
  }
  const uint32_t font = rtf_font_record_query(data, materialized, extent,
      blocksize, boundary, query, stats);
  if (font != 0) {
    return font;
  }
  const uint32_t joined = rtf_control_join_query(data, materialized, extent, blocksize,
      boundary, query, stats);
  if (joined != 0) {
    return joined;
  }
  // Information destinations have fixed format-defined names, but legal
  // extensions may share a prefix. This only requests bounded alternatives.
  const uint32_t info = rtf_control_join_scan(data, materialized, extent,
      blocksize, boundary, query, stats, true, NULL, true);
  if (info != 0) {
    return info;
  }
  const uint32_t table = rtf_table_row_query(data, materialized, extent,
      blocksize, boundary, query, stats);
  if (table != 0) {
    return table;
  }
  const uint32_t short_control = rtf_short_control_query(
      data, materialized, extent, blocksize, boundary, query, stats);
  if (short_control != 0) {
    return short_control;
  }
  const uint32_t latent = rtf_latent_record_query(
      data, materialized, extent, blocksize, boundary, query, stats);
  if (latent != 0) {
    return latent;
  }
  return rtf_rsid_range_query(data, materialized, extent, blocksize,
      boundary, query, stats);
}

// The persisted gap cursor advances after each finished gap. Pending searches
// resume their existing work without this query. Consequently at most 128 new
// queries occur in a completed pass, each charging at most 262144 units; no
// aggregate counter or cue index is reset/reconstructed after a checkpoint.
static inline uint32_t residual_cue_admission(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t gap, bool pending, bool already_eligible,
    ResidualStats *stats) {
  if (pending || already_eligible || gap == 0 || gap > RESIDUAL_MAX_QUERIES
      || blocksize == 0 || gap > UINT64_MAX / blocksize) {
    return 0;
  }
  ResidualBudget query = {1, RESIDUAL_QUERY_UNITS};
  const uint32_t old = residual_cue_sequence(data, materialized, extent, blocksize,
      gap * blocksize, &query, stats);
  if (old != 0) {
    return old;
  }
  return rtf_writer_context_query(data, materialized, extent, blocksize,
      gap * blocksize, &query, stats);
}

// The late local batch cannot yield. Its existing positive PARTIAL barrier
// persists all publications; a zero-output batch consumes or advances the
// parent before any poll. Debit actual query work, without refilling the batch.
//
static inline bool rtf_reassembly_completed_local_cue(
    const uint8_t *data, uint64_t materialized, uint64_t extent,
    uint32_t blocksize, uint64_t gap, uint64_t *work) {
  if (!work || *work >= RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT
      || gap == 0 || gap > RESIDUAL_MAX_QUERIES || blocksize == 0
      || gap > UINT64_MAX / blocksize || gap * blocksize >= extent) {
    return false;
  }
  uint64_t allowance = RTF_REASSEMBLY_COMPLETION_BYTE_LIMIT - *work;
  if (allowance > RESIDUAL_QUERY_UNITS) {
    allowance = RESIDUAL_QUERY_UNITS;
  }
  // Reserve first, then refund untouched units after the bounded query.
  *work += allowance;
  ResidualBudget query = {1, allowance};
  ResidualStats stats = {0};
  const uint32_t cue = residual_cue_sequence(data, materialized, extent,
      blocksize, gap * blocksize, &query, &stats);
  *work -= query.units_left;
  return cue != 0;
}
#endif

// Search completed candidates without replaying cue preprocessing or earlier
// seams after a checkpoint. One owned state spans all seams; only checkpoint
// publication clones the cue index. Insertion searches retain their own ranks.
//
static inline bool rtf_reassembly_completed_search(
    ThreadWork *work, CarveInfo **candidate, bool following_relocated_run,
    uuid_string_t uuidp, uuid_string_t uuidc) {

  BlockVector *parent = (*candidate)->b;
  const uint64_t length = blockvector_get_data_length(parent);
  const uint64_t blocks = blockvector_get_num_blocks(parent);
  RtfCarveState *state = rtf_search_load(*candidate);

  if (!state || !state->completed) {
    (*candidate)->flavor = PROMISING;
    rtf_write_terminal_extent_alternative(candidate, length);
    write_candidate(candidate, true);
  }
  if (state && state->progress.phase == RTF_SEARCH_BLOCK) {
    rtf_free_carve_state((void **)&state);
    return false;
  }
  if (!state) {
    state = calloc(1, sizeof(*state));
    check_memory_allocation(state, __LINE__, __FILE__, "RTF completed search");
    state->progress.magic = RTF_SEARCH_MAGIC;
    state->progress.phase = RTF_SEARCH_COMPLETED;
    state->progress.gap_slot = 1;
    state->progress.following_relocated_run = following_relocated_run;
  }
  if (!state->completed) {
    state->completed = rtf_completed_cues_new(length, scalpel_state.blocksize);
  }

  while (!rtf_completed_cues_ready(state->completed)) {
    const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(parent);
    rtf_completed_cues_step(state->completed, data, 256);
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      rtf_free_carve_state((void **)&state);
      return true;
    }
    if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
      rtf_search_save(*candidate, state);
      if (reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
        rtf_free_carve_state((void **)&state);
        return true;
      }
    }
  }

  while (state->progress.gap_slot < blocks) {
    const uint64_t gap = state->progress.gap_slot;
    const bool pending = state->progress.phase >= RTF_SEARCH_RANK
        && state->progress.phase <= RTF_SEARCH_PARTIAL;
    const int64_t left = blockvector_get_actual_blocknumber(parent, gap - 1);
    const int64_t right = blockvector_get_actual_blocknumber(parent, gap);
    const uint64_t boundary = gap * (uint64_t)scalpel_state.blocksize;
    uint64_t right_length = length - boundary;
    if (right_length > scalpel_state.blocksize) {
      right_length = scalpel_state.blocksize;
    }
    const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(parent);
    uint64_t physical_right_length = 0;
    const uint8_t *physical_right = gap + 1 == blocks && right >= 0
        ? (const uint8_t *)filemirror_actual_block_data_pointer(
            scalpel_state.filemirror, right, &physical_right_length) : NULL;
    const bool tail_group_cue = physical_right
        && rtf_completed_tail_group_cue(data, length, boundary,
                                       physical_right, physical_right_length);
    const bool eligible = left >= 0 && left < INT64_MAX && right >= 0
        && (left + 1 != right || tail_group_cue
            || rtf_completed_cues_query(state->completed, data,
                                         boundary, right_length));

    ResidualStats residual_stats = {0};
    const uint32_t residual_cue = left >= 0 && left < INT64_MAX && right >= 0
        ? residual_cue_admission(data, length, length, scalpel_state.blocksize,
                                 gap, pending, eligible, &residual_stats) : 0;
    if (pending || eligible || residual_cue) {
      if (!pending) {
        state->complete_bytes = 0;
        state->completed_child = (tail_group_cue || residual_cue != 0);
        state->progress.phase = RTF_SEARCH_NONE;
        state->progress.next_apparent = 0;
        state->insertion = calloc(1, sizeof(*state->insertion));
        check_memory_allocation(state->insertion, __LINE__, __FILE__,
                                "RTF completed insertion");
      }
      if (rtf_reassembly_insert_search(work, candidate, gap, NULL,
                                      uuidp, uuidc, state, NULL, NULL,
                                      state->completed_child)) {
        rtf_free_carve_state((void **)&state);
        return true;
      }
      free(state->insertion);
      state->insertion = NULL;
    }
    state->complete_bytes = 0;
    state->completed_child = false;
    state->progress.phase = RTF_SEARCH_COMPLETED;
    state->progress.gap_slot = gap + 1;
    state->progress.next_apparent = 0;

    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      rtf_free_carve_state((void **)&state);
      return true;
    }
    if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
      rtf_search_save(*candidate, state);
      if (reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
        rtf_free_carve_state((void **)&state);
        return true;
      }
    }
  }
  rtf_free_carve_state((void **)&state);
  return false;
}

// Scratch state for a bounded prior-font-declaration witness.
typedef struct {
  bool table, ignored, star, numbered, started, ended, semicolon;
  uint8_t name[64];
  uint64_t length;
} RtfStructureFontGroup;

// Find a digit-spliced font word with an earlier completed declaration as a
// witness. An optional inserted block must complete that same observed word.
// Names are read from this candidate, never a dictionary or fixture identity.
//
static inline uint64_t rtf_structure_font_gap(const uint8_t *data,
    uint64_t length, uint32_t blocksize, ResidualStats *stats,
    const uint8_t *insert, uint64_t insert_length) {

  if (!data || !stats || length < 7 || length > RESIDUAL_MAX_EXTENT
      || blocksize == 0 || blocksize > length || length % blocksize != 0) {
    return 0;
  }
  ResidualBudget budget = {1, RESIDUAL_QUERY_UNITS};
  ResidualScan scan = {data, length, 0, &budget, stats};
  const char *magic = "{\\rtf";
  for (uint64_t i = 0; i < 5; i++) {
    if (residual_byte(&scan, i) != (uint8_t)magic[i]) {
      return 0;
    }
  }
  stats->queries++;
  RtfStructureFontGroup groups[RESIDUAL_MAX_DEPTH] = {{0}};
  uint8_t prior[128][64] = {{0}};
  uint64_t prior_length[128] = {0};
  uint64_t depth = 0, names = 0, at = 0;
  while (at < length && !stats->exhausted) {
    stats->steps++;
    const uint64_t start = at;
    const uint8_t c = residual_byte(&scan, at++);
    if (c == '{') {
      if (depth == RESIDUAL_MAX_DEPTH) {
        return 0;
      }
      RtfStructureFontGroup child = {0};
      if (depth != 0) {
        child.table = groups[depth - 1].table;
        child.ignored = groups[depth - 1].ignored;
      }
      groups[depth++] = child;
      if (depth > stats->max_depth) {
        stats->max_depth = depth;
      }
      continue;
    }
    if (depth == 0) {
      return 0;
    }
    RtfStructureFontGroup *g = &groups[depth - 1];
    if (start != 0 && start % blocksize == 0 && residual_digit(c)
        && g->table && g->numbered && !g->ignored
        && g->started && !g->ended && g->length >= 4 && g->length < 64) {
      for (uint64_t i = 0; i < names && !stats->exhausted; i++) {
        if (prior_length[i] <= g->length) {
          continue;
        }
        bool match = true;
        for (uint64_t j = 0; j < g->length; j++) {
          if (!residual_charge(&scan, false) || prior[i][j] != g->name[j]) {
            match = false;
            break;
          }
        }
        if (match && insert) {
          const uint64_t needed = prior_length[i] - g->length;
          match = needed < insert_length;
          for (uint64_t j = 0; match && j < needed; j++) {
            match = residual_charge(&scan, false)
                && insert[j] == prior[i][g->length + j];
          }
          if (match) {
            match = !residual_alpha(insert[needed]);
          }
        }
        if (match && !stats->exhausted) {
          return start / blocksize;
        }
      }
    }
    if (c == '}') {
      if (g->table && g->numbered && !g->ignored && g->semicolon
          && g->length != 0 && g->length < 64) {
        if (names == 128) {
          return 0;
        }
        memcpy(prior[names], g->name, (size_t)g->length);
        prior_length[names++] = g->length;
      }
      if (--depth == 0) {
        return 0;
      }
      continue;
    }
    if (c != '\\') {
      if (c == 0 || (c < 0x20 && c != '\t' && c != '\r' && c != '\n')) {
        return 0;
      }
      if (g->table && g->numbered && !g->ignored) {
        if (c == ';') {
          g->semicolon = true;
        }
        if (!g->ended && residual_alpha(c)) {
          if (g->length == sizeof(g->name)) {
            return 0;
          }
          g->started = true;
          g->name[g->length++] = c;
        }
        else if (g->started) {
          g->ended = true;
        }
        else if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
          g->ended = true;
        }
      }
      continue;
    }
    if (g->started) {
      g->ended = true;
    }
    if (at == length) {
      return 0;
    }
    uint8_t next = residual_byte(&scan, at);
    if (!residual_alpha(next)) {
      if (next == '*') {
        g->star = true;
      }
      const uint64_t escaped = next == '\'' ? 3 : 1;
      if (escaped > length - at) {
        return 0;
      }
      at += escaped;
      continue;
    }
    uint8_t word[64];
    uint64_t count = 0;
    while (at < length && residual_alpha(next)) {
      if (count == sizeof(word)) {
        return 0;
      }
      word[count++] = next;
      next = residual_byte(&scan, ++at);
    }
    const bool negative = next == '-';
    if (negative) {
      next = residual_byte(&scan, ++at);
    }
    bool numbered = false;
    uint64_t number = 0;
    while (at < length && residual_digit(next)) {
      if (number > (UINT64_MAX - (next - '0')) / 10) {
        return 0;
      }
      numbered = true;
      number = number * 10 + next - '0';
      next = residual_byte(&scan, ++at);
    }
    if (at < length && next == ' ') {
      at++;
    }
    const bool table = residual_equal(&scan, word, count, "fonttbl");
    if (g->star) {
      g->ignored |= !table;
      g->star = false;
    }
    if (table && !g->ignored) {
      g->table = true;
    }
    if (residual_equal(&scan, word, count, "u")
        || residual_equal(&scan, word, count, "bin")
        || residual_equal(&scan, word, count, "pict")
        || residual_equal(&scan, word, count, "objdata")
        || residual_equal(&scan, word, count, "themedata")) {
      return 0;
    }
    if (numbered && !negative && residual_equal(&scan, word, count, "f")) {
      g->numbered = true;
    }
  }
  return 0;
}

// Require the inserted block to repair the font word at this exact seam.
//
static inline bool rtf_structure_font_witness(const uint8_t *data,
    uint64_t length, uint32_t blocksize, uint64_t gap,
    const uint8_t *insert, uint64_t insert_length) {

  ResidualStats stats = {0};
  return insert && rtf_structure_font_gap(data, length, blocksize, &stats,
      insert, insert_length) == gap;
}

// Extend RTF candidates with blocks that preserve the complete parsed prefix.
// Locality, lexical continuity, classifier confidence, and reservations rank
// structurally equivalent continuations. Reconstructed files remain PROMISING
// because RTF carries no file-wide integrity value that proves block order.
//
static inline void rtf_reassembly(ThreadWork *work,
                                  CarveInfo **candidate,
                                  uuid_string_t uuidp,
                                  uuid_string_t uuidc) {

  if (!work || !candidate || !*candidate || !(*candidate)->b
      || scalpel_state.blocksize == 0) {
    if (candidate && *candidate) {
      destroy_candidate(candidate);
    }
    return;
  }

  (*candidate)->chopped = false;
  inflate_blockvector((*candidate)->b);
  if (rtf_zip_repair_search(work, candidate, uuidp, uuidc)) {
    return;
  }
  bool following_relocated_run = !rtf_candidate_is_contiguous(*candidate);
  RtfCarveState *resume = rtf_search_load(*candidate);
  if (resume) {
    following_relocated_run = resume->progress.following_relocated_run;
    rtf_free_carve_state((void **)&resume);
  }

  while (*candidate) {
    BlockVector *blockvector = (*candidate)->b;
    uint64_t block_count = blockvector_get_num_blocks(blockvector);

    if (block_count == 0
        || blockvector_get_actual_blocknumber(blockvector, 0) < 0) {
      destroy_candidate(candidate);
      return;
    }
    for (uint64_t slot = 1; slot < block_count; slot++) {
      if (blockvector_get_actual_blocknumber(blockvector, slot) < 0) {
        resize_blockvector(blockvector, slot);
        blockvector_set_data_length(
            blockvector, slot * (uint64_t)scalpel_state.blocksize);
        inflate_blockvector(blockvector);
        block_count = slot;
        break;
      }
    }

    bool current_validates = false;
    bool current_promising = false;
    uint64_t current_validates_to = 0;
    RtfValidationSummary current_summary = {0};

    rtf_file_validate_core(blockvector_get_data_pointer(blockvector),
                           blockvector_get_data_length(blockvector),
                           &current_validates, &current_validates_to,
                           &current_promising, (*candidate)->needleidx,
                           scalpel_state.blocksize,
                           (*candidate)->carvehashkey, &current_summary);

    if (current_validates) {
      blockvector_set_data_length(blockvector, current_validates_to + 1);
      resize_blockvector(blockvector,
                         CEILDIV(current_validates_to + 1,
                                 scalpel_state.blocksize));
      const uint64_t completed_blocks = blockvector_get_num_blocks(
          blockvector);
      const uint8_t *completed_data = (const uint8_t *)
          blockvector_get_data_pointer(blockvector);
      bool repaired_discontinuity = false;

      for (uint64_t gap_slot = 1;
           completed_data && gap_slot + 1 < completed_blocks; gap_slot++) {
        const int64_t left_actual = blockvector_get_actual_blocknumber(
            blockvector, gap_slot - 1);
        const int64_t suspect_actual = blockvector_get_actual_blocknumber(
            blockvector, gap_slot);
        const int64_t right_actual = blockvector_get_actual_blocknumber(
            blockvector, gap_slot + 1);
        const uint64_t boundary = gap_slot
                                  * (uint64_t)scalpel_state.blocksize;
        const uint64_t lookahead = (gap_slot + 1)
                                   * (uint64_t)scalpel_state.blocksize;
        const uint64_t lookahead_length = current_validates_to + 1
                                          - lookahead;

        // Only an isolated noncontiguous block can be a stale speculative
        // choice. Preserve ordinary physical runs and relocated runs.
        if (left_actual >= 0 && suspect_actual >= 0 && right_actual >= 0
            && suspect_actual != left_actual + 1
            && right_actual != suspect_actual + 1
            && rtf_reassembly_boundary_cost(
                completed_data, boundary, completed_data + boundary,
                scalpel_state.blocksize) > RTF_REASSEMBLY_SEAM_BYTES
            && rtf_reassembly_boundary_cost(
                   completed_data, boundary, completed_data + lookahead,
                   lookahead_length) <= RTF_REASSEMBLY_SEAM_BYTES) {
          deflate_blockvector(blockvector);
          for (uint64_t slot = gap_slot;
               slot + 1 < completed_blocks; slot++) {
            blockvector_set_apparent_blocknumber(
                blockvector, slot,
                blockvector_get_apparent_blocknumber(blockvector,
                                                      slot + 1));
          }
          resize_blockvector(blockvector, completed_blocks - 1);
          inflate_blockvector(blockvector);
          blockvector_set_data_length(
              blockvector, current_validates_to + 1
                           - scalpel_state.blocksize);
          repaired_discontinuity = true;
          following_relocated_run = true;
          break;
        }
      }
      if (repaired_discontinuity) {
        continue;
      }

      if (!scalpel_state.write_promising) {
        destroy_candidate(candidate);
        return;
      }
      if (rtf_reassembly_completed_search(
              work, candidate, following_relocated_run, uuidp, uuidc)) {
        return;
      }
      destroy_candidate(candidate);
      return;
    }

    if (current_summary.failed_theme_length) {
      rtf_zip_repair_capture(*candidate);
      if (rtf_zip_repair_search(work, candidate, uuidp, uuidc)) {
        return;
      }
    }
    uint64_t keep_blocks = current_promising
        ? (current_validates_to + 1) / scalpel_state.blocksize
        : CEILDIV(current_validates_to + 1, scalpel_state.blocksize);

    if (keep_blocks == 0) {
      keep_blocks = 1;
    }
    if (keep_blocks < block_count) {
      following_relocated_run = false;
      resize_blockvector(blockvector, keep_blocks);
      block_count = keep_blocks;
      blockvector_set_data_length(
          blockvector, block_count * (uint64_t)scalpel_state.blocksize);
      inflate_blockvector(blockvector);

      current_summary = (RtfValidationSummary){0};
      rtf_file_validate_core(blockvector_get_data_pointer(blockvector),
                             blockvector_get_data_length(blockvector),
                             &current_validates, &current_validates_to,
                             &current_promising, (*candidate)->needleidx,
                             scalpel_state.blocksize,
                             (*candidate)->carvehashkey, &current_summary);
      if (current_validates) {
        continue;
      }
      if (!current_promising) {
        break;
      }
    }
    else if (!current_promising) {
      break;
    }

    if (reassembly_check_max_size(work->id, *candidate, uuidp, uuidc)) {
      break;
    }

    const uint64_t trial_slot = block_count;
    resume = rtf_search_load(*candidate);
    const bool resumed_internal_search = resume
        && resume->block_scan_exhausted;
    rtf_free_carve_state((void **)&resume);
    const int64_t previous_actual = blockvector_get_actual_blocknumber(
        blockvector, trial_slot - 1);
    const uint64_t actual_blocks = CEILDIV(
        filemirror_filesize(scalpel_state.filemirror),
        scalpel_state.blocksize);
    bool adjacent_rejected = false;
    bool candidate_advanced = false;

    if (!resumed_internal_search && previous_actual >= 0
        && previous_actual < INT64_MAX
        && (uint64_t)(previous_actual + 1) < actual_blocks) {
      const int64_t adjacent_actual = previous_actual + 1;
      const int64_t adjacent_apparent = filemirror_apparent_blocknumber(
          scalpel_state.filemirror, adjacent_actual);
      uint64_t adjacent_length = 0;
      const uint8_t *adjacent_data = (const uint8_t *)
          filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                               adjacent_actual,
                                               &adjacent_length);
      bool adjacent_is_gap = false;

      if (adjacent_data && adjacent_length != 0
          && adjacent_actual < INT64_MAX
          && (uint64_t)(adjacent_actual + 1) < actual_blocks) {
        const uint8_t *prefix_data = (const uint8_t *)
            blockvector_get_data_pointer(blockvector);
        const uint64_t prefix_length = blockvector_get_data_length(
            blockvector);
        const uint64_t adjacent_cost = rtf_reassembly_boundary_cost(
            prefix_data, prefix_length, adjacent_data, adjacent_length);
        const int64_t lookahead_actual = adjacent_actual + 1;
        uint64_t lookahead_length = 0;
        const uint8_t *lookahead_data = (const uint8_t *)
            filemirror_actual_block_data_pointer(
                scalpel_state.filemirror, lookahead_actual,
                &lookahead_length);
        const bool hexadecimal_context =
            rtf_reassembly_hex_window(prefix_data, prefix_length, true)
            && rtf_reassembly_hex_window(adjacent_data, adjacent_length,
                                         false)
            && rtf_reassembly_hex_window(lookahead_data, lookahead_length,
                                         false);

        if (!hexadecimal_context
            && adjacent_cost > RTF_REASSEMBLY_SEAM_BYTES
            && lookahead_data && lookahead_length != 0
            && !filemirror_actual_block_covered(
                   scalpel_state.filemirror, lookahead_actual)
            && rtf_reassembly_boundary_cost(
                   prefix_data, prefix_length, lookahead_data,
                   lookahead_length) <= RTF_REASSEMBLY_SEAM_BYTES) {
          adjacent_is_gap = true;
        }
      }

      if (adjacent_apparent >= 0 && adjacent_data && adjacent_length != 0
          && !filemirror_actual_block_covered(scalpel_state.filemirror,
                                              adjacent_actual)
          && !apparent_block_in_blockvector(blockvector,
                                            adjacent_apparent)
          && !(adjacent_length >= 5
               && memcmp(adjacent_data, "{\\rtf", 5) == 0)) {
        resize_blockvector(blockvector, trial_slot + 1);
        blockvector_set_apparent_blocknumber(blockvector, trial_slot,
                                             adjacent_apparent);
        const uint64_t old_length = inflate_blockvector_single_block(
            blockvector, trial_slot);
        bool adjacent_validates = false;
        bool adjacent_promising = false;
        uint64_t adjacent_validates_to = 0;
        RtfValidationSummary adjacent_summary = {0};

        rtf_file_validate_core(blockvector_get_data_pointer(blockvector),
                          blockvector_get_data_length(blockvector),
                          &adjacent_validates, &adjacent_validates_to,
                          &adjacent_promising, (*candidate)->needleidx,
                          scalpel_state.blocksize,
                          (*candidate)->carvehashkey, &adjacent_summary);
        const bool consumes_adjacent = !adjacent_is_gap
            && (adjacent_validates
                || (adjacent_promising
                    && adjacent_validates_to + 1
                           == blockvector_get_data_length(blockvector)));

        if (consumes_adjacent) {
          if (adjacent_validates) {
            blockvector_set_data_length(blockvector,
                                        adjacent_validates_to + 1);
          }
          continue;
        }

        if (adjacent_summary.failed_theme_length) {
          rtf_zip_repair_capture(*candidate);
          if (rtf_zip_repair_search(work, candidate, uuidp, uuidc)) {
            return;
          }
        }
        deflate_blockvector_single_block(blockvector, trial_slot, old_length);
        resize_blockvector(blockvector, trial_slot);
        blockvector_set_data_length(
            blockvector, trial_slot * (uint64_t)scalpel_state.blocksize);
        adjacent_rejected = true;
      }
    }

    // Try a displaced control-word continuation before completing a stalled
    // prefix in the wrong order. This ranks alternatives, not file validity.
    if (!resumed_internal_search && adjacent_rejected
        && !current_summary.active_deep_payload && trial_slot > 1) {
      ResidualStats font_stats = {0};
      const uint64_t font_gap = rtf_structure_font_gap(
          (const uint8_t *)blockvector_get_data_pointer(blockvector),
          blockvector_get_data_length(blockvector), scalpel_state.blocksize,
          &font_stats, NULL, 0);
      for (uint64_t gap_slot = 1; gap_slot < trial_slot; gap_slot++) {
        const uint8_t *stalled_data = (const uint8_t *)
            blockvector_get_data_pointer(blockvector);

        if (!stalled_data) {
          break;
        }
        const uint64_t boundary = gap_slot
                                  * (uint64_t)scalpel_state.blocksize;

        if (rtf_reassembly_split_control_alternative(
                stalled_data, boundary, stalled_data + boundary,
                scalpel_state.blocksize) || gap_slot == font_gap) {
          if (rtf_reassembly_write_inserted_hypotheses(
                  work, candidate, gap_slot, &candidate_advanced,
                  following_relocated_run, uuidp, uuidc)) {
            return;
          }
          if (candidate_advanced) {
            break;
          }
        }
      }
      if (candidate_advanced) {
        following_relocated_run = true;
        continue;
      }
    }

    if (!resumed_internal_search && rtf_reassembly_write_inserted_hypotheses(
            work, candidate, trial_slot, &candidate_advanced,
            following_relocated_run, uuidp, uuidc)) {
      return;
    }
    if (candidate_advanced) {
      following_relocated_run = true;
      continue;
    }

    if (!resumed_internal_search && adjacent_rejected && trial_slot > 1) {
      const uint8_t *stalled_data = (const uint8_t *)
          blockvector_get_data_pointer(blockvector);
      uint64_t repair_slot = 0;
      uint64_t repair_cost = 0;

      for (uint64_t gap_slot = 1; stalled_data && gap_slot < trial_slot;
           gap_slot++) {
        const uint64_t boundary = gap_slot
                                  * (uint64_t)scalpel_state.blocksize;
        const uint64_t cost = rtf_reassembly_boundary_cost(
            stalled_data, boundary, stalled_data + boundary,
            scalpel_state.blocksize);

        if (repair_slot == 0 || cost > repair_cost) {
          repair_slot = gap_slot;
          repair_cost = cost;
        }
      }

      if (repair_slot != 0
          && repair_cost > RTF_REASSEMBLY_SEAM_BYTES
          && rtf_reassembly_write_inserted_hypotheses(
                 work, candidate, repair_slot, &candidate_advanced,
                 following_relocated_run, uuidp, uuidc)) {
        return;
      }
      if (candidate_advanced) {
        following_relocated_run = true;
        continue;
      }
    }

    // Contiguous extension and bounded reconstruction have already been
    // attempted. Inside an unfinished encoded payload, generic block
    // selection would treat arbitrary hexadecimal data as useful progress.
    if (!resumed_internal_search && current_summary.active_deep_payload) {
      break;
    }

    const int64_t image_blocks = filemirror_apparent_blocks(
        scalpel_state.filemirror);
    int64_t best_apparent = -1;
    uint64_t best_seam_cost = UINT64_MAX;
    int64_t best_forward_distance = INT64_MAX;
    BlockValidationDecision best_confidence = BLOCK_CONFIDENCE_INVALID;
    int64_t best_reserved = INT64_MAX;
    bool best_complete = false;
    bool best_local_forward = false;
    uint64_t examined = 0;
    uint64_t next_apparent = resumed_internal_search
        ? (uint64_t)image_blocks : 0;
    resume = rtf_search_load(*candidate);
    const bool resumed_scan = resume && resume->progress.phase == RTF_SEARCH_BLOCK;
    if (resumed_scan) {
      next_apparent = resume->progress.next_apparent;
      best_apparent = resume->progress.best.apparent;
      best_seam_cost = resume->progress.best.bridge_cost;
      best_forward_distance = resume->progress.forward_distance;
      best_confidence = resume->progress.best.confidence;
      best_reserved = resume->progress.best.reserved;
      best_complete = resume->progress.complete;
      best_local_forward = resume->progress.local_forward;
    }
    rtf_free_carve_state((void **)&resume);

    resize_blockvector(blockvector, trial_slot + 1);
    blockvector_set_apparent_blocknumber(blockvector, trial_slot, -1);

    for (int64_t apparent = (int64_t)next_apparent; apparent < image_blocks; apparent++) {
      examined++;
      const int64_t actual = filemirror_actual_blocknumber(
          scalpel_state.filemirror, apparent);

      if (actual < 0
          || filemirror_actual_block_covered(scalpel_state.filemirror,
                                             actual)
          || apparent_block_in_blockvector(blockvector, apparent)) {
        goto rtf_reassembly_poll;
      }

      const BlockValidationDecision confidence = filemirror_get_blocktype(
          scalpel_state.filemirror, actual, (*candidate)->needleidx);

      if (confidence == BLOCK_CONFIDENCE_INVALID) {
        goto rtf_reassembly_poll;
      }
      uint64_t source_length = 0;
      const uint8_t *source = (const uint8_t *)
          filemirror_actual_block_data_pointer(scalpel_state.filemirror,
                                               actual, &source_length);

      if (source && source_length >= 5
          && memcmp(source, "{\\rtf", 5) == 0) {
        goto rtf_reassembly_poll;
      }

      const uint64_t seam_cost = rtf_reassembly_seam_cost(blockvector,
                                                           apparent);
      blockvector_set_apparent_blocknumber(blockvector, trial_slot,
                                            apparent);
      const uint64_t old_length = inflate_blockvector_single_block(
          blockvector, trial_slot);
      bool trial_validates = false;
      bool trial_promising = false;
      uint64_t trial_validates_to = 0;

      rtf_file_validate(blockvector_get_data_pointer(blockvector),
                        blockvector_get_data_length(blockvector),
                        &trial_validates, &trial_validates_to,
                        &trial_promising, (*candidate)->needleidx,
                        scalpel_state.blocksize, (*candidate)->carvehashkey);
      deflate_blockvector_single_block(blockvector, trial_slot, old_length);

      const bool complete = trial_validates;
      const bool consumes_block = trial_promising
          && trial_validates_to + 1
                 == (trial_slot + 1) * (uint64_t)scalpel_state.blocksize;

      if (!complete && !consumes_block) {
        goto rtf_reassembly_poll;
      }

      const int64_t forward_distance = actual > previous_actual
          ? actual - previous_actual : INT64_MAX;
      const bool local_forward = forward_distance
                                 <= RTF_REASSEMBLY_LOCAL_BLOCKS;
      const bool adjacent = forward_distance == 1;
      const int64_t reserved = scalpel_state.reservations
          ? filemirror_actual_block_reserved(scalpel_state.filemirror,
                                             actual) : 0;
      bool better;

      if (following_relocated_run && adjacent) {
        best_apparent = apparent;
        best_seam_cost = seam_cost;
        best_forward_distance = forward_distance;
        best_confidence = confidence;
        best_reserved = reserved;
        best_complete = complete;
        best_local_forward = true;
        break;
      }
      if (best_apparent < 0) {
        better = true;
      }
      else if (local_forward != best_local_forward) {
        better = local_forward;
      }
      else if (local_forward && confidence != best_confidence) {
        better = confidence > best_confidence;
      }
      else if (local_forward && forward_distance != best_forward_distance) {
        better = forward_distance < best_forward_distance;
      }
      else if (seam_cost != best_seam_cost) {
        better = seam_cost < best_seam_cost;
      }
      else if (confidence != best_confidence) {
        better = confidence > best_confidence;
      }
      else if (complete != best_complete) {
        better = complete;
      }
      else {
        better = reserved < best_reserved;
      }

      if (better) {
        best_apparent = apparent;
        best_seam_cost = seam_cost;
        best_forward_distance = forward_distance;
        best_confidence = confidence;
        best_reserved = reserved;
        best_complete = complete;
        best_local_forward = local_forward;
      }

rtf_reassembly_poll:
      if ((examined % RTF_REASSEMBLY_POLL_INTERVAL) == 0) {
        resize_blockvector(blockvector, trial_slot);
        blockvector_set_data_length(
            blockvector, trial_slot * (uint64_t)scalpel_state.blocksize);
        if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
          return;
        }
        if (atomic_load_explicit(&REASS_RETURN_TO_IDLE,
                                 memory_order_acquire)) {
          RtfCarveState progress = {.progress = {
            .magic = RTF_SEARCH_MAGIC, .phase = RTF_SEARCH_BLOCK,
            .next_apparent = (uint64_t)apparent + 1,
            .following_relocated_run = following_relocated_run,
            .best = {.apparent = best_apparent, .bridge_cost = best_seam_cost,
                     .confidence = best_confidence, .reserved = best_reserved},
            .forward_distance = best_forward_distance, .complete = best_complete,
            .local_forward = best_local_forward
          }};
          rtf_search_save(*candidate, &progress);
          if (reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
            return;
          }
        }
        resize_blockvector(blockvector, trial_slot + 1);
        blockvector_set_apparent_blocknumber(blockvector, trial_slot, -1);
      }
    }

    if (resumed_scan) {
      RtfCarveState cleared = {.progress.magic = RTF_SEARCH_MAGIC};
      rtf_search_store(*candidate, &cleared);
    }
    if (best_apparent < 0) {
      resize_blockvector(blockvector, trial_slot);
      blockvector_set_data_length(
          blockvector, trial_slot * (uint64_t)scalpel_state.blocksize);

      for (uint64_t gap_slot = 1; gap_slot < trial_slot; gap_slot++) {
        const int64_t left_actual = blockvector_get_actual_blocknumber(
            blockvector, gap_slot - 1);
        const int64_t right_actual = blockvector_get_actual_blocknumber(
            blockvector, gap_slot);

        if (left_actual >= 0 && right_actual >= 0
            && left_actual + 1 != right_actual) {
          if (rtf_reassembly_write_inserted_at_stage(
                  work, candidate, gap_slot, NULL, following_relocated_run,
                  uuidp, uuidc, true)) {
            return;
          }
        }
      }
      break;
    }

    blockvector_set_apparent_blocknumber(blockvector, trial_slot,
                                         best_apparent);
    inflate_blockvector_single_block(blockvector, trial_slot);
    blockvector_set_data_length(
        blockvector, (trial_slot + 1) * (uint64_t)scalpel_state.blocksize);
    const int64_t best_actual = filemirror_actual_blocknumber(
        scalpel_state.filemirror, best_apparent);

    if (best_actual != previous_actual + 1) {
      following_relocated_run = true;
    }
  }

  if (*candidate) {
    if (scalpel_state.write_promising) {
      (*candidate)->flavor = PROMISING;
      rtf_write_terminal_extent_alternative(
          candidate, blockvector_get_data_length((*candidate)->b));
      write_candidate(candidate, false);
    }
    else {
      destroy_candidate(candidate);
    }
  }
}

// Bound context at the root closing delimiter, honoring escapes and binary
// counts. This is an extent locator ONLY: it neither validates payloads nor
// publishes anything. All inserted outputs still use the full RTF validator.
static inline uint64_t rtf_zip_repair_extent(const uint8_t *data, uint64_t length) {
  uint64_t offset = 0;
  uint32_t depth = 0;
  if (length < 7 || memcmp(data, "{\\rtf", 5) != 0) {
    return 0;
  }
  while (offset < length) {
    const uint8_t value = data[offset++];
    if (value == '{') {
      if (++depth > RTF_MAXIMUM_GROUP_DEPTH) {
        return 0;
      }
    }
    else if (value == '}') {
      if (depth == 0) {
        return 0;
      }
      if (--depth == 0) {
        while (offset < length && strchr(" \t\r\n", data[offset])
               && data[offset] != 0) {
          offset++;
        }
        if (offset < length && data[offset] == 0) {
          offset++;
        }
        return offset;
      }
    }
    else if (value == '\\') {
      if (offset == length) {
        return 0;
      }
      if (data[offset] == '\'') {
        if (length - offset < 3 || !rtf_ascii_hex(data[offset + 1])
            || !rtf_ascii_hex(data[offset + 2])) {
          return 0;
        }
        offset += 3;
        continue;
      }
      if (!isalpha((unsigned char)data[offset])) {
        offset++;
        continue;
      }
      const uint64_t start = offset;
      while (offset < length && isalpha((unsigned char)data[offset])) {
        if (++offset - start > RTF_MAXIMUM_CONTROL_WORD) {
          return 0;
        }
      }
      const bool binary = offset - start == 3 && memcmp(data + start, "bin", 3) == 0;
      const bool negative = offset < length && data[offset] == '-';
      if (negative) {
        offset++;
      }
      const uint64_t number_start = offset;
      uint64_t number = 0;
      while (offset < length && isdigit((unsigned char)data[offset])) {
        const uint8_t digit = data[offset++] - '0';
        if (number > (UINT64_MAX - digit) / 10) {
          return 0;
        }
        number = number * 10 + digit;
      }
      const bool has_number = offset != number_start;
      if (offset < length && data[offset] == ' ') {
        offset++;
      }
      if (binary) {
        if (negative || !has_number || number > length - offset) {
          return 0;
        }
        offset += number;
      }
    }
    else if (value == 0 || (value < 0x20 && !strchr("\t\r\n", value))) {
      return 0;
    }
  }
  return 0;
}

// Preserve an entire bounded physical view before either backend or RTF-local
// trimming. Only the parser's failed theme destination may seed localization.
static inline void rtf_zip_repair_capture(CarveInfo *candidate) {
  if (!candidate || !candidate->b || !scalpel_state.write_promising
      || scalpel_state.blocksize == 0
      || scalpel_state.blocksize > RTF_ZIP_REPAIR_PACKAGE_LIMIT) {
    return;
  }
  const uint64_t length = blockvector_get_data_length(candidate->b);
  const uint64_t blocks = blockvector_get_num_blocks(candidate->b);
  if (length == 0 || length > RTF_ZIP_REPAIR_CONTEXT_LIMIT
      || blocks == 0 || blocks > RTF_ZIP_REPAIR_BLOCK_LIMIT) {
    return;
  }
  RtfCarveState *owner = carve_get_state(candidate->carvehashkey);
  if (owner && owner->repair) {
    rtf_free_carve_state((void **)&owner);
    return;
  }
  bool validates = false;
  bool promising = false;
  uint64_t to = 0;
  RtfValidationSummary summary = {0};
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  rtf_file_validate_core((char *)data, length, &validates, &to, &promising,
      candidate->needleidx, scalpel_state.blocksize, candidate->carvehashkey, &summary);
  uint64_t lower = 0;
  uint64_t upper = 0;
  if (!summary.failed_theme_length || !promising
      || rtf_zip_repair_inspect(data + summary.failed_theme_start,
             summary.failed_theme_length, false, &lower, &upper) != 2) {
    rtf_free_carve_state((void **)&owner);
    return;
  }
  lower = (summary.failed_theme_start + lower) / scalpel_state.blocksize;
  upper = (summary.failed_theme_start + upper) / scalpel_state.blocksize;
  // Every trial must be strictly inside the retained hexadecimal destination.
  const uint64_t first_hex = CEILDIV(summary.failed_theme_start,
                                     scalpel_state.blocksize);
  if (lower < first_hex) {
    lower = first_hex;
  }
  if (lower == 0 || upper < lower || upper - lower >= RTF_ZIP_REPAIR_SLOT_LIMIT
      || upper >= blocks) {
    rtf_free_carve_state((void **)&owner);
    return;
  }
  RtfZipRepair *repair = calloc(1, sizeof(*repair));
  check_memory_allocation(repair, __LINE__, __FILE__, "RTF ZIP repair");
  repair->actual = malloc(RTF_ZIP_REPAIR_BLOCK_LIMIT * sizeof(*repair->actual));
  check_memory_allocation(repair->actual, __LINE__, __FILE__, "RTF ZIP repair mapping");
  uint8_t *context = malloc(RTF_ZIP_REPAIR_CONTEXT_LIMIT);
  check_memory_allocation(context, __LINE__, __FILE__, "RTF ZIP capture bytes");
  const uint64_t maximum = scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE;
  const uint64_t limit = maximum < RTF_ZIP_REPAIR_CONTEXT_LIMIT
      ? maximum : RTF_ZIP_REPAIR_CONTEXT_LIMIT;
  const uint64_t image_blocks = CEILDIV(
      filemirror_filesize(scalpel_state.filemirror), scalpel_state.blocksize);
  for (uint64_t i = 0; i < RTF_ZIP_REPAIR_BLOCK_LIMIT
       && repair->length + scalpel_state.blocksize <= limit; i++) {
    int64_t actual = -1;
    if (i < blocks) {
      actual = blockvector_get_actual_blocknumber(candidate->b, i);
    }
    else if (i != 0 && repair->actual[i - 1] < INT64_MAX) {
      actual = repair->actual[i - 1] + 1;
    }
    // Mapping/coverage accessors index directly; the data-pointer EOF guard is
    // too late when a block-aligned image ends before the capture budget does.
    if (actual >= 0 && (uint64_t)actual >= image_blocks) {
      RTF_ZIP_REPAIR_OBSERVE("capture-eof", repair, i);
      break;
    }
    if (actual < 0 || filemirror_apparent_blocknumber(scalpel_state.filemirror, actual) < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, actual)) {
      break;
    }
    uint64_t available = 0;
    const uint8_t *source = (const uint8_t *)filemirror_actual_block_data_pointer(
        scalpel_state.filemirror, actual, &available);
    if (!source || available == 0
        || (i >= blocks && available >= 5 && memcmp(source, "{\\rtf", 5) == 0)) {
      break;
    }
    if (available > scalpel_state.blocksize) {
      available = scalpel_state.blocksize;
    }
    repair->actual[repair->blocks++] = actual;
    memcpy(context + repair->length, source, (size_t)available);
    repair->length += available;
    if (available < scalpel_state.blocksize) {
      break;
    }
  }
  if (repair->length < length || memcmp(context, data, (size_t)length) != 0) {
    free(context);
    rtf_zip_repair_free(repair);
    rtf_free_carve_state((void **)&owner);
    return;
  }
  const uint64_t extent = rtf_zip_repair_extent(context, repair->length);
  if (extent > summary.failed_theme_start + summary.failed_theme_length) {
    repair->length = extent;
    repair->blocks = CEILDIV(extent, scalpel_state.blocksize);
  }
  repair->actual = realloc(repair->actual, repair->blocks * sizeof(*repair->actual));
  check_memory_allocation(repair->actual, __LINE__, __FILE__, "RTF ZIP compact mapping");
  repair->context = XXH3_128bits(context, (size_t)repair->length);
  free(context);
  repair->blocksize = scalpel_state.blocksize;
  repair->theme_start = summary.failed_theme_start;
  repair->theme_length = summary.failed_theme_length;
  repair->first = lower;
  repair->last = upper;
  repair->next = lower;
  repair->inner.magic = RTF_SEARCH_MAGIC;
  if (!owner) {
    owner = calloc(1, sizeof(*owner));
    check_memory_allocation(owner, __LINE__, __FILE__, "RTF ZIP owner state");
    owner->progress.magic = RTF_SEARCH_MAGIC;
  }
  owner->repair = repair;
  carve_put_state(candidate->carvehashkey, owner);
  rtf_free_carve_state((void **)&owner);
}

// Publish only the original candidate to the checkpoint queue. The temporary
// full package view is freed by the caller; its physical mapping is serialized.
static inline bool rtf_zip_repair_checkpoint(ThreadWork *work,
    CarveInfo *candidate, uuid_string_t uuidp, uuid_string_t uuidc,
    RtfCarveState *inner, RtfCarveState *owner, BlockVector *original) {
  if (!owner) {
    rtf_search_save(candidate, inner);
    return reassembly_time_to_checkpoint(work->id, candidate, uuidp, uuidc);
  }
  BlockVector *context = candidate->b;
  candidate->b = original;
  owner->repair->inner = inner->progress;
  owner->repair->view = validator_search_view(candidate);
  RTF_ZIP_REPAIR_OBSERVE("save", owner->repair, inner->progress.next_apparent);
  carve_put_state(candidate->carvehashkey, owner);
  const bool yielded = reassembly_time_to_checkpoint(work->id, candidate, uuidp, uuidc);
  if (!yielded) {
    candidate->b = context;
  }
  return yielded;
}

// Resume outer localization and inner supported one-block insertion together.
// Retained rankings and cursors are physical; newly covered choices are skipped
// without resetting spent budgets or renumbering the established interleaving.
static inline bool rtf_zip_repair_search(ThreadWork *work, CarveInfo **candidate,
    uuid_string_t uuidp, uuid_string_t uuidc) {
  RtfCarveState *owner = carve_get_state((*candidate)->carvehashkey);
  if (!owner || !owner->repair || owner->repair->done) {
    rtf_free_carve_state((void **)&owner);
    return false;
  }
  RtfZipRepair *repair = owner->repair;
  RTF_ZIP_REPAIR_OBSERVE("enter", repair, repair->inner.next_apparent);
  BlockVector *original = (*candidate)->b;
  BlockVector *context = NULL;
  bool eligible = rtf_zip_repair_valid(repair)
      && repair->blocksize == scalpel_state.blocksize;
  const uint64_t actual_blocks = scalpel_state.blocksize
      ? CEILDIV(filemirror_filesize(scalpel_state.filemirror), scalpel_state.blocksize) : 0;
  if (eligible && repair->inner.phase != RTF_SEARCH_NONE
      && !XXH128_isEqual(repair->view, validator_search_view(*candidate))) {
    RTF_ZIP_REPAIR_OBSERVE("view-change", repair, repair->inner.next_apparent);
  }
  for (uint64_t i = 0; eligible && i < repair->blocks; i++) {
    if ((uint64_t)repair->actual[i] >= actual_blocks
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, repair->actual[i]) < 0
        || filemirror_actual_block_covered(scalpel_state.filemirror, repair->actual[i])
        || (i < blockvector_get_num_blocks(original)
            && blockvector_get_actual_blocknumber(original, i) != repair->actual[i])) {
      eligible = false;
    }
  }
  if (eligible) {
    clone_blockvector(original, &context, false);
    deflate_blockvector(context);
    resize_blockvector(context, repair->blocks);
    for (uint64_t i = 0; i < repair->blocks; i++) {
      blockvector_set_apparent_blocknumber(context, i,
          filemirror_apparent_blocknumber(scalpel_state.filemirror, repair->actual[i]));
    }
    blockvector_set_data_length(context, repair->length);
    inflate_blockvector(context);
    eligible = XXH128_isEqual(repair->context, XXH3_128bits(
        blockvector_get_data_pointer(context), (size_t)repair->length));
  }
  if (eligible) {
    while (repair->next <= repair->last
           && repair->outputs < RTF_ZIP_REPAIR_OUTPUT_LIMIT
           && repair->trials < RTF_ZIP_REPAIR_TRIAL_LIMIT
           && repair->bytes < RTF_ZIP_REPAIR_BYTE_LIMIT) {
      if (!repair->insertion) {
        repair->insertion = calloc(1, sizeof(*repair->insertion));
        check_memory_allocation(repair->insertion, __LINE__, __FILE__, "RTF ZIP inner search");
      }
      RtfCarveState inner = {.progress = repair->inner, .insertion = repair->insertion};
      inner.progress.gap_slot = repair->next;
      (*candidate)->b = context;
      const bool yielded = rtf_reassembly_insert_search(work, candidate,
          repair->next, NULL, uuidp, uuidc, &inner, owner, original, false);
      if (!*candidate) {
        // The kill queue destroyed the temporary vector with the candidate.
        free_blockvector(&original);
        rtf_free_carve_state((void **)&owner);
        return true;
      }
      (*candidate)->b = original;
      if (yielded) {
        free_blockvector(&context);
        rtf_free_carve_state((void **)&owner);
        return true;
      }
      repair->next++;
      repair->inner = (RtfSearchProgress){.magic = RTF_SEARCH_MAGIC};
      free(repair->insertion);
      repair->insertion = NULL;
      carve_put_state((*candidate)->carvehashkey, owner);
      if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)
          && reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc)) {
        free_blockvector(&context);
        rtf_free_carve_state((void **)&owner);
        return true;
      }
    }
  }
  free_blockvector(&context);
  repair->done = 1;
  repair->inner = (RtfSearchProgress){.magic = RTF_SEARCH_MAGIC};
  free(repair->insertion);
  repair->insertion = NULL;
  carve_put_state((*candidate)->carvehashkey, owner);
  RTF_ZIP_REPAIR_OBSERVE("done", repair, 0);
  rtf_free_carve_state((void **)&owner);
  return false;
}

// Preserve the repair tombstone while legacy search states are replaced. It
// prevents later prefix searches from silently resetting the global budget.
static inline void rtf_search_store(CarveInfo *candidate, RtfCarveState *state) {
  RtfCarveState *old = NULL;
  if (!state->repair) {
    old = carve_get_state(candidate->carvehashkey);
    if (old) {
      state->repair = old->repair;
    }
  }
  carve_put_state(candidate->carvehashkey, state);
  if (old) {
    state->repair = NULL;
    rtf_free_carve_state((void **)&old);
  }
}

// Apparent positions are retained only with the exact candidate and map view
// that produced them. A changed view restarts ranking, not candidate recovery.
static inline RtfCarveState *rtf_search_load(CarveInfo *candidate) {
  RtfCarveState *state = carve_get_state(candidate->carvehashkey);
  if (state && (state->progress.magic != RTF_SEARCH_MAGIC
      || state->progress.phase == RTF_SEARCH_NONE
      || (state->progress.phase >= RTF_SEARCH_RANK
          && state->progress.phase <= RTF_SEARCH_PARTIAL
          && (state->progress.gap_slot == 0
              || state->progress.gap_slot > blockvector_get_num_blocks(candidate->b)))
      || (state->completed
          && (state->completed->length != blockvector_get_data_length(candidate->b)
              || state->completed->blocksize != scalpel_state.blocksize
              || state->progress.gap_slot == 0
              || state->progress.gap_slot > blockvector_get_num_blocks(candidate->b)))
      || !XXH128_isEqual(state->progress.view, validator_search_view(candidate)))) {
    rtf_free_carve_state((void **)&state);
  }
  return state;
}

static inline void rtf_search_save(CarveInfo *candidate, RtfCarveState *state) {
  state->progress.view = validator_search_view(candidate);
  rtf_search_store(candidate, state);
}

static inline bool rtf_zip_repair_scalars_valid(const RtfZipRepair *repair);
static inline bool rtf_zip_repair_inner_valid(const RtfZipRepair *repair);

// Validate bounded geometry before allocating any restored variable storage.
static inline bool rtf_zip_repair_scalars_valid(const RtfZipRepair *repair) {
  return repair && repair->length > 0
      && repair->length <= RTF_ZIP_REPAIR_CONTEXT_LIMIT
      && repair->blocksize > 0 && repair->blocksize <= RTF_ZIP_REPAIR_PACKAGE_LIMIT
      && repair->blocks > 0 && repair->blocks <= RTF_ZIP_REPAIR_BLOCK_LIMIT
      && repair->blocks == CEILDIV(repair->length, repair->blocksize)
      && repair->theme_start < repair->length && repair->theme_length > 0
      && repair->theme_length < repair->length - repair->theme_start
      && repair->first > 0 && repair->first <= repair->last
      && repair->last < repair->blocks
      && repair->first * repair->blocksize >= repair->theme_start
      && repair->last * repair->blocksize <= repair->theme_start + repair->theme_length
      && repair->last - repair->first < RTF_ZIP_REPAIR_SLOT_LIMIT
      && repair->next >= repair->first && repair->next <= repair->last + 1
      && repair->scanned <= RTF_ZIP_REPAIR_SCAN_LIMIT
      && repair->trials <= RTF_ZIP_REPAIR_TRIAL_LIMIT
      && repair->bytes <= RTF_ZIP_REPAIR_BYTE_LIMIT
      && repair->outputs <= RTF_ZIP_REPAIR_OUTPUT_LIMIT && repair->done <= 1;
}

// Read bool object representations as bytes before using restored C bools.
static inline bool rtf_zip_repair_inner_valid(const RtfZipRepair *repair) {
  const RtfSearchProgress *p = &repair->inner;
  const RtfInsertionProgress *r = repair->insertion;
  if (p->magic != RTF_SEARCH_MAGIC
      || (p->phase != RTF_SEARCH_NONE && p->phase != RTF_SEARCH_RANK
          && p->phase != RTF_SEARCH_TRIAL)
      || p->next_apparent > INT64_MAX
      || (p->phase != RTF_SEARCH_NONE && (p->gap_slot != repair->next
          || repair->next > repair->last || repair->done || !r))
      || (p->phase == RTF_SEARCH_NONE && r)
      || *(const uint8_t *)&p->following_relocated_run > 1
      || *(const uint8_t *)&p->complete > 1
      || *(const uint8_t *)&p->local_forward > 1
      || *(const uint8_t *)&p->best.terminal_only > 1) {
    return false;
  }
  if (!r) {
    return true;
  }
  if (r->choice_index > RTF_ZIP_REPAIR_TRIAL_LIMIT
      || r->written > repair->outputs || r->composed != 0
      || r->clean_terminal > r->written
      || *(const uint8_t *)&r->partial_integrity > 1
      || *(const uint8_t *)&r->partial_choice.terminal_only > 1) {
    return false;
  }
  for (size_t i = 0; i < 6; i++) {
    if (r->counts[i] > RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT) {
      return false;
    }
    for (uint64_t j = 0; j < r->counts[i]; j++) {
      if (r->ranks[i][j].apparent < 0
          || *(const uint8_t *)&r->ranks[i][j].terminal_only > 1) {
        return false;
      }
    }
  }
  return true;
}

// Validate mapping storage only after all scalar bounds have passed.
static inline bool rtf_zip_repair_valid(const RtfZipRepair *repair) {
  if (!rtf_zip_repair_scalars_valid(repair) || !repair->actual
      || !rtf_zip_repair_inner_valid(repair)) {
    return false;
  }
  for (uint64_t i = 0; i < repair->blocks; i++) {
    if (repair->actual[i] < 0) {
      return false;
    }
  }
  return true;
}

// All dynamic arrays have independent ownership in hash-table/checkpoint clones.
static inline RtfZipRepair *rtf_zip_repair_clone(const RtfZipRepair *repair) {
  if (!repair) {
    return NULL;
  }
  RtfZipRepair *copy = malloc(sizeof(*copy));
  check_memory_allocation(copy, __LINE__, __FILE__, "RTF ZIP repair clone");
  *copy = *repair;
  copy->actual = malloc(repair->blocks * sizeof(*copy->actual));
  check_memory_allocation(copy->actual, __LINE__, __FILE__, "RTF ZIP mapping clone");
  memcpy(copy->actual, repair->actual, repair->blocks * sizeof(*copy->actual));
  if (repair->insertion) {
    copy->insertion = malloc(sizeof(*copy->insertion));
    check_memory_allocation(copy->insertion, __LINE__, __FILE__, "RTF ZIP inner clone");
    *copy->insertion = *repair->insertion;
  }
  return copy;
}

static inline void rtf_zip_repair_free(RtfZipRepair *repair) {
  if (repair) {
    free(repair->actual);
    free(repair->insertion);
    free(repair);
  }
}

// V2 scalars/maps are little-endian. Existing native inner structs explicitly
// carry ABI sizes, so an incompatible reader fails instead of misreading them.
static inline bool rtf_zip_repair_write(const RtfZipRepair *repair, FILE *fp) {
  if (!rtf_zip_repair_valid(repair)) {
    return false;
  }
  const uint64_t fields[] = {RTF_ZIP_REPAIR_VERSION, sizeof(repair->inner),
    sizeof(RtfInsertionProgress), repair->length, repair->blocks, repair->blocksize,
    repair->theme_start, repair->theme_length, repair->first, repair->last,
    repair->next, repair->scanned, repair->trials, repair->bytes, repair->outputs,
    repair->done, repair->context.low64, repair->context.high64,
    repair->view.low64, repair->view.high64, repair->insertion ? 1 : 0};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    if (!rtf_completed_cues_put_u64(fp, fields[i])) {
      return false;
    }
  }
  if (fwrite(&repair->inner, sizeof(repair->inner), 1, fp) != 1
      || (repair->insertion
          && fwrite(repair->insertion, sizeof(*repair->insertion), 1, fp) != 1)) {
    return false;
  }
  for (uint64_t i = 0; i < repair->blocks; i++) {
    if (!rtf_completed_cues_put_u64(fp, (uint64_t)repair->actual[i])) {
      return false;
    }
  }
  return true;
}

// Transactional restore: reject version/geometry/truncation before allocation;
// never replace the caller's live state on a malformed or incomplete record.
static inline bool rtf_zip_repair_read(RtfZipRepair **repair, FILE *fp) {
  uint64_t f[21];
  for (size_t i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
    if (!rtf_completed_cues_get_u64(fp, &f[i])) {
      return false;
    }
  }
  RtfZipRepair decoded = {.length = f[3], .blocks = f[4], .blocksize = f[5],
    .theme_start = f[6], .theme_length = f[7], .first = f[8], .last = f[9],
    .next = f[10], .scanned = f[11], .trials = f[12], .bytes = f[13],
    .outputs = f[14], .done = f[15], .context = {f[16], f[17]},
    .view = {f[18], f[19]}};
  if (f[0] != RTF_ZIP_REPAIR_VERSION || f[1] != sizeof(decoded.inner)
      || f[2] != sizeof(RtfInsertionProgress) || f[20] > 1
      || !rtf_zip_repair_scalars_valid(&decoded)) {
    return false;
  }
  const uint64_t required = sizeof(decoded.inner)
      + (f[20] ? sizeof(RtfInsertionProgress) : 0) + decoded.blocks * 8;
  const long position = ftell(fp);
  if (position < 0 || fseek(fp, 0, SEEK_END) != 0) {
    return false;
  }
  const long end = ftell(fp);
  if (fseek(fp, position, SEEK_SET) != 0 || end < position
      || required > (uint64_t)(end - position)) {
    return false;
  }
  RtfZipRepair *saved = malloc(sizeof(*saved));
  check_memory_allocation(saved, __LINE__, __FILE__, "RTF ZIP restored state");
  *saved = decoded;
  bool ok = fread(&saved->inner, sizeof(saved->inner), 1, fp) == 1;
  if (ok && f[20]) {
    saved->insertion = malloc(sizeof(*saved->insertion));
    check_memory_allocation(saved->insertion, __LINE__, __FILE__, "RTF ZIP restored inner");
    ok = fread(saved->insertion, sizeof(*saved->insertion), 1, fp) == 1;
  }
  saved->actual = malloc(saved->blocks * sizeof(*saved->actual));
  check_memory_allocation(saved->actual, __LINE__, __FILE__, "RTF ZIP restored mapping");
  for (uint64_t i = 0; ok && i < saved->blocks; i++) {
    uint64_t actual = 0;
    ok = rtf_completed_cues_get_u64(fp, &actual) && actual <= INT64_MAX;
    saved->actual[i] = (int64_t)actual;
  }
  if (!ok || !rtf_zip_repair_valid(saved)) {
    rtf_zip_repair_free(saved);
    return false;
  }
  rtf_zip_repair_free(*repair);
  *repair = saved;
  return true;
}

// Byte extents and the child policy belong only to a live completed insertion.
// Check block geometry explicitly before division, on both write and read.
static inline bool rtf_byte_state_valid(const RtfCarveState *saved, bool insertion) {
  if (!saved->completed) {
    return saved->complete_bytes == 0 && !saved->completed_child;
  }
  if (saved->completed->blocksize == 0) {
    return false;
  }
  if (!insertion) {
    return saved->complete_bytes == 0 && !saved->completed_child;
  }
  return saved->insertion && (saved->complete_bytes == UINT64_MAX
      || saved->complete_bytes / saved->completed->blocksize
          + (saved->complete_bytes % saved->completed->blocksize != 0)
             == saved->insertion->longest_complete);
}

// New envelopes carry the optional completed-cue scan alongside any pending
// insertion. Read prior validator envelopes without inventing completed work.
//
static inline bool rtf_serialize_carve_state(
    void **state, FILE *fp, StateSerialization mode) {

  if (!state || !fp || (mode == SERIALIZE && !*state)) {
    return false;
  }
  if (mode == SERIALIZE) {
    const RtfCarveState *saved = *state;
    const bool insertion = saved->progress.phase >= RTF_SEARCH_RANK
        && saved->progress.phase <= RTF_SEARCH_PARTIAL;
    if (!rtf_byte_state_valid(saved, insertion)
        || insertion != (saved->insertion != NULL)
        || (insertion && saved->progress.gap_slot == 0)
        || (saved->completed && saved->block_scan_exhausted)
        || (saved->completed && !insertion
            && saved->progress.phase != RTF_SEARCH_COMPLETED)
        || (saved->progress.phase == RTF_SEARCH_COMPLETED && !saved->completed)) {
      return false;
    }
    const uint32_t envelope[] = {
      RTF_CHILD_ENVELOPE_MAGIC, saved->block_scan_exhausted ? 1 : 0,
      saved->completed ? 1 : 0, saved->repair ? 1 : 0
    };
    return (!saved->block_scan_exhausted || insertion)
        && fwrite(envelope, sizeof(envelope), 1, fp) == 1
        && rtf_completed_cues_put_u64(fp, saved->complete_bytes)
        && rtf_completed_cues_put_u64(fp, saved->completed_child ? 1 : 0)
        && fwrite(&saved->progress, sizeof(saved->progress), 1, fp) == 1
        && (!saved->insertion
            || fwrite(saved->insertion, sizeof(*saved->insertion), 1, fp) == 1)
        && (!saved->completed || rtf_completed_cues_write(saved->completed, fp))
        && (!saved->repair || rtf_zip_repair_write(saved->repair, fp));
  }

  RtfCarveState *saved = calloc(1, sizeof(*saved));
  check_memory_allocation(saved, __LINE__, __FILE__, "RTF restored search");
  RtfSearchProgress *p = &saved->progress;
  uint32_t marker = 0;
  uint32_t completed = 0;
  uint32_t repair = 0;
  bool read_ok = fread(&marker, sizeof(marker), 1, fp) == 1;
  if (read_ok && (marker == RTF_CHILD_ENVELOPE_MAGIC
                 || marker == RTF_BYTE_ENVELOPE_MAGIC
                 || marker == RTF_REPAIR_ENVELOPE_MAGIC
                 || marker == RTF_STATE_ENVELOPE_MAGIC
                 || marker == UINT32_C(0x52544632))) {
    uint32_t exhausted = 0;
    read_ok = fread(&exhausted, sizeof(exhausted), 1, fp) == 1
        && exhausted <= 1;
    if (read_ok && (marker == RTF_CHILD_ENVELOPE_MAGIC
                    || marker == RTF_BYTE_ENVELOPE_MAGIC
                    || marker == RTF_STATE_ENVELOPE_MAGIC
                    || marker == RTF_REPAIR_ENVELOPE_MAGIC)) {
      read_ok = fread(&completed, sizeof(completed), 1, fp) == 1
          && completed <= 1;
    }
    if (read_ok && (marker == RTF_CHILD_ENVELOPE_MAGIC
                    || marker == RTF_BYTE_ENVELOPE_MAGIC
                    || marker == RTF_REPAIR_ENVELOPE_MAGIC)) {
      read_ok = fread(&repair, sizeof(repair), 1, fp) == 1 && repair <= 1;
    }
    if (read_ok && (marker == RTF_CHILD_ENVELOPE_MAGIC
                    || marker == RTF_BYTE_ENVELOPE_MAGIC)) {
      read_ok = rtf_completed_cues_get_u64(fp, &saved->complete_bytes);
    }
    if (read_ok && marker == RTF_CHILD_ENVELOPE_MAGIC) {
      uint64_t policy = 0;
      read_ok = rtf_completed_cues_get_u64(fp, &policy) && policy <= 1;
      saved->completed_child = policy == 1;
    }
    read_ok = read_ok && fread(p, sizeof(*p), 1, fp) == 1;
    saved->block_scan_exhausted = exhausted != 0;
  }
  else if (read_ok && marker == RTF_SEARCH_MAGIC) {
    p->magic = marker;
    read_ok = fread((uint8_t *)p + sizeof(marker),
                    sizeof(*p) - sizeof(marker), 1, fp) == 1;
  }
  else {
    read_ok = false;
  }
  const bool insertion = p->phase >= RTF_SEARCH_RANK
      && p->phase <= RTF_SEARCH_PARTIAL;
  if (!read_ok || p->magic != RTF_SEARCH_MAGIC
      || (unsigned)p->phase > RTF_SEARCH_COMPLETED
      || p->next_apparent > INT64_MAX || p->gap_slot > INT64_MAX
      || (insertion && p->gap_slot == 0)
      || p->best.apparent < -1
      || (saved->block_scan_exhausted && (!insertion || completed))
      || (completed && !insertion && p->phase != RTF_SEARCH_COMPLETED)
      || (p->phase == RTF_SEARCH_COMPLETED && (!completed || p->gap_slot == 0))) {
    free(saved);
    return false;
  }
  if (insertion) {
    saved->insertion = malloc(sizeof(*saved->insertion));
    check_memory_allocation(saved->insertion, __LINE__, __FILE__, "RTF restored rankings");
    if (fread(saved->insertion, sizeof(*saved->insertion), 1, fp) != 1) {
      rtf_free_carve_state((void **)&saved);
      return false;
    }
    for (size_t i = 0; i < 6; i++) {
      if (saved->insertion->counts[i] > RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT) {
        rtf_free_carve_state((void **)&saved);
        return false;
      }
      for (uint64_t j = 0; j < saved->insertion->counts[i]; j++) {
        if (saved->insertion->ranks[i][j].apparent < 0) {
          rtf_free_carve_state((void **)&saved);
          return false;
        }
      }
    }
    if (saved->insertion->choice_index > 6 * RTF_REASSEMBLY_EMBEDDED_HYPOTHESIS_LIMIT) {
      rtf_free_carve_state((void **)&saved);
      return false;
    }
  }
  if (completed && !rtf_completed_cues_read(&saved->completed, fp)) {
    rtf_free_carve_state((void **)&saved);
    return false;
  }
  if (marker != RTF_CHILD_ENVELOPE_MAGIC
      && marker != RTF_BYTE_ENVELOPE_MAGIC && completed && insertion) {
    saved->complete_bytes = UINT64_MAX;
  }
  // V5 kept its scalar after gap advance. It is no longer relevant there.
  if (marker == RTF_BYTE_ENVELOPE_MAGIC && completed && !insertion) {
    saved->complete_bytes = 0;
  }
  if (!rtf_byte_state_valid(saved, insertion)) {
    rtf_free_carve_state((void **)&saved);
    return false;
  }
  if (repair && !rtf_zip_repair_read(&saved->repair, fp)) {
    rtf_free_carve_state((void **)&saved);
    return false;
  }
  rtf_free_carve_state(state);
  *state = saved;
  return true;
}

static inline void *rtf_clone_carve_state(const void *state) {
  if (!state) {
    return NULL;
  }
  const RtfCarveState *saved = state;
  RtfCarveState *copy = malloc(sizeof(*copy));
  check_memory_allocation(copy, __LINE__, __FILE__, "RTF search clone");
  *copy = *saved;
  copy->completed = rtf_completed_cues_clone(saved->completed);
  copy->repair = rtf_zip_repair_clone(saved->repair);
  if (saved->insertion) {
    copy->insertion = malloc(sizeof(*copy->insertion));
    check_memory_allocation(copy->insertion, __LINE__, __FILE__, "RTF ranking clone");
    memcpy(copy->insertion, saved->insertion, sizeof(*copy->insertion));
  }
  return copy;
}

static inline void rtf_free_carve_state(void **state) {
  if (state && *state) {
    RtfCarveState *saved = *state;
    free(saved->insertion);
    rtf_completed_cues_free(saved->completed);
    rtf_zip_repair_free(saved->repair);
    free(saved);
    *state = NULL;
  }
}

static inline size_t rtf_sizeof_carve_state(const void *state) {
  const RtfCarveState *saved = state;
  return saved ? sizeof(*saved)
      + (saved->insertion ? sizeof(*saved->insertion) : 0)
      + (saved->repair ? sizeof(*saved->repair)
          + saved->repair->blocks * sizeof(*saved->repair->actual)
          + (saved->repair->insertion ? sizeof(*saved->repair->insertion) : 0) : 0)
      + rtf_completed_cues_size(saved->completed) : 0;
}

static inline void rtf_print_carve_state(const void *state) {
  const RtfCarveState *saved = state;
  if (saved) {
    printf("RTF search phase=%u next=%" PRIu64 " gap=%" PRIu64 "\n",
           (unsigned)saved->progress.phase, saved->progress.next_apparent, saved->progress.gap_slot);
  }
}

#endif
