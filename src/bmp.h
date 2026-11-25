// SPDX-License-Identifier: GPL-3.0-only
// The Scalpel Project is Copyright (C) 2005-2026 by Golden G. Richard III
// and contributors.
//
// Scalpel3 is Copyright (C) 2021-2026 by Golden G. Richard III and the
// contributors listed in AUTHORS.
// See LICENSE.md and README.md for licensing and commercial-use information.

#ifndef SCALPEL_BMP_H
#define SCALPEL_BMP_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef enum BmpParseResult {
  BMP_PARSE_INVALID,
  BMP_PARSE_PARTIAL,
  BMP_PARSE_DAMAGED,
  BMP_PARSE_COMPLETE
} BmpParseResult;

typedef struct BmpInfo {
  uint64_t file_size;
  uint64_t pixel_offset;
  uint64_t pixel_end;
  uint64_t stride;
  uint64_t palette_offset;
  uint64_t metadata_end;
  uint64_t profile_offset;
  uint64_t profile_size;
  uint64_t verified_end;
  uint32_t width;
  uint32_t height;
  uint32_t dib_size;
  uint32_t compression;
  uint32_t colors;
  uint32_t masks[4];
  uint16_t bits;
  uint8_t palette_entry_size;
  bool top_down;
  bool header_valid;
} BmpInfo;

static inline uint16_t bmp_le16(const uint8_t *data);
static inline uint32_t bmp_le32(const uint8_t *data);
static inline bool bmp_mask_valid(uint32_t mask, uint16_t bits);
static inline BmpParseResult bmp_rle_parse(const uint8_t *data, uint64_t length,
                                          BmpInfo *info);
static inline BmpParseResult bmp_parse(const uint8_t *data, uint64_t length,
                                      uint64_t maximum_size, BmpInfo *info);
static inline bool bmp_pixel(const uint8_t *data, uint64_t length,
                             uint64_t position, const uint8_t *palette,
                             const BmpInfo *info, uint8_t rgb[3]);
static inline uint64_t bmp_raster_break(const uint8_t *data, uint64_t length,
                                       uint32_t blocksize, const BmpInfo *info);
static inline bool bmp_horizontal_break(const uint8_t *data, uint64_t length,
                                        uint64_t boundary, const BmpInfo *info);
static inline bool bmp_uniform_rows(const uint8_t *data, uint64_t length,
                                    uint64_t first, uint64_t last, const BmpInfo *info);

// Byte reads avoid alignment and host-endian assumptions in headers and pixels.
static inline uint16_t bmp_le16(const uint8_t *data) {
  return (uint16_t)data[0] | (uint16_t)((uint16_t)data[1] << 8);
}

static inline uint32_t bmp_le32(const uint8_t *data) {
  return (uint32_t)data[0] | ((uint32_t)data[1] << 8)
      | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

// Windows bit fields are nonempty contiguous runs, contained in the pixel.
static inline bool bmp_mask_valid(uint32_t mask, uint16_t bits) {
  if (!mask || (bits < 32 && (mask >> bits))) {
    return false;
  }
  while (!(mask & 1)) {
    mask >>= 1;
  }
  return (mask & (mask + UINT32_C(1))) == 0;
}

// Validate the bounded RLE program without allocating a decoded raster. Delta
// and early-end commands may leave pixels unspecified; those are legal BMPs.
static inline BmpParseResult bmp_rle_parse(const uint8_t *data, uint64_t length,
                                          BmpInfo *info) {
  uint64_t pos = info->pixel_offset;
  uint32_t x = 0;
  uint32_t y = 0;
  const uint64_t end = length < info->pixel_end ? length : info->pixel_end;
  while (pos < end) {
    const uint64_t command = pos;
    if (end - pos < 2) {
      return length < info->pixel_end ? BMP_PARSE_PARTIAL : BMP_PARSE_DAMAGED;
    }
    const uint32_t count = data[pos++];
    const uint32_t value = data[pos++];
    if (count) {
      if (y >= info->height || x > info->width || count > info->width - x) {
        return BMP_PARSE_DAMAGED;
      }
      if ((info->bits == 8 && value >= info->colors)
          || (info->bits == 4 && ((value >> 4) >= info->colors
               || (count > 1 && (value & 15) >= info->colors)))) {
        return BMP_PARSE_DAMAGED;
      }
      x += count;
    }
    else if (value == 0) {
      if (y >= info->height) {
        return BMP_PARSE_DAMAGED;
      }
      x = 0;
      y++;
    }
    else if (value == 1) {
      info->verified_end = pos;
      return BMP_PARSE_COMPLETE;
    }
    else if (value == 2) {
      if (end - pos < 2) {
        return length < info->pixel_end ? BMP_PARSE_PARTIAL : BMP_PARSE_DAMAGED;
      }
      const uint32_t dx = data[pos++];
      const uint32_t dy = data[pos++];
      if (x > info->width || dx > info->width - x || y >= info->height
          || dy >= info->height - y) {
        return BMP_PARSE_DAMAGED;
      }
      x += dx;
      y += dy;
    }
    else {
      const uint64_t bytes = info->bits == 8 ? value : (value + 1) / 2;
      const uint64_t padded = (bytes + 1) & ~UINT64_C(1);
      if (end - pos < padded) {
        return length < info->pixel_end ? BMP_PARSE_PARTIAL : BMP_PARSE_DAMAGED;
      }
      if (y >= info->height || x > info->width || value > info->width - x) {
        return BMP_PARSE_DAMAGED;
      }
      for (uint32_t i = 0; i < value; i++) {
        const uint32_t color = info->bits == 8 ? data[pos + i]
            : (data[pos + i / 2] >> ((i & 1) ? 0 : 4)) & 15;
        if (color >= info->colors) {
          return BMP_PARSE_DAMAGED;
        }
      }
      pos += padded;
      x += value;
    }
    info->verified_end = command;
  }
  return length < info->pixel_end ? BMP_PARSE_PARTIAL : BMP_PARSE_DAMAGED;
}

// Parse the file envelope, DIB metadata, masks, palette and encoded pixel
// bounds. COMPLETE is structural completeness, not proof of pixel provenance.
// No external profile paths are opened and no input-sized allocations occur.
static inline BmpParseResult bmp_parse(const uint8_t *data, uint64_t length,
                                      uint64_t maximum_size, BmpInfo *info) {
  memset(info, 0, sizeof(*info));
  if (!data || length < 26 || data[0] != 'B' || data[1] != 'M'
      || bmp_le32(data + 6) != 0) {
    return BMP_PARSE_INVALID;
  }
  info->file_size = bmp_le32(data + 2);
  info->pixel_offset = bmp_le32(data + 10);
  info->dib_size = bmp_le32(data + 14);
  if (info->file_size > maximum_size || info->pixel_offset >= info->file_size
      || (info->dib_size != 12 && info->dib_size != 40
          && info->dib_size != 52 && info->dib_size != 56
          && info->dib_size != 108 && info->dib_size != 124)
      || info->pixel_offset < 14 + (uint64_t)info->dib_size) {
    return BMP_PARSE_INVALID;
  }
  if (length < 14 + (uint64_t)info->dib_size) {
    return BMP_PARSE_PARTIAL;
  }
  uint32_t image_size = 0;
  uint32_t important = 0;
  if (info->dib_size == 12) {
    info->width = bmp_le16(data + 18);
    info->height = bmp_le16(data + 20);
    info->bits = bmp_le16(data + 24);
    info->palette_entry_size = 3;
    if (bmp_le16(data + 22) != 1
        || (info->bits != 1 && info->bits != 4 && info->bits != 8 && info->bits != 24)) {
      return BMP_PARSE_INVALID;
    }
  }
  else {
    info->width = bmp_le32(data + 18);
    const uint32_t height = bmp_le32(data + 22);
    info->top_down = (height & UINT32_C(0x80000000)) != 0;
    info->height = info->top_down ? UINT32_C(0) - height : height;
    info->bits = bmp_le16(data + 28);
    info->compression = bmp_le32(data + 30);
    image_size = bmp_le32(data + 34);
    info->colors = bmp_le32(data + 46);
    important = bmp_le32(data + 50);
    info->palette_entry_size = 4;
    if (bmp_le16(data + 26) != 1 || info->width > INT32_MAX
        || info->height > INT32_MAX
        || (info->bits != 1 && info->bits != 4 && info->bits != 8
            && info->bits != 16 && info->bits != 24 && info->bits != 32)) {
      return BMP_PARSE_INVALID;
    }
  }
  if (!info->width || !info->height
      || (info->compression != 0 && info->compression != 1
          && info->compression != 2 && info->compression != 3 && info->compression != 6)
      || (info->compression == 1 && (info->bits != 8 || info->top_down))
      || (info->compression == 2 && (info->bits != 4 || info->top_down))
      || ((info->compression == 3 || info->compression == 6)
          && info->bits != 16 && info->bits != 32)) {
    return BMP_PARSE_INVALID;
  }
  info->metadata_end = 14 + (uint64_t)info->dib_size;
  if (info->compression == 3 || info->compression == 6) {
    const uint32_t mask_count = (info->dib_size >= 56 || info->compression == 6) ? 4 : 3;
    if (info->dib_size == 52 && mask_count == 4) {
      return BMP_PARSE_INVALID;
    }
    const uint64_t masks_end = 54 + (uint64_t)mask_count * 4;
    if (masks_end > info->pixel_offset) {
      return BMP_PARSE_INVALID;
    }
    if (length < masks_end) {
      return BMP_PARSE_PARTIAL;
    }
    if (info->metadata_end < masks_end) {
      info->metadata_end = masks_end;
    }
    uint32_t used = 0;
    for (uint32_t i = 0; i < mask_count; i++) {
      info->masks[i] = bmp_le32(data + 54 + i * 4);
      if (i == 3 && info->compression != 6 && !info->masks[i]) {
        continue;
      }
      if (!bmp_mask_valid(info->masks[i], info->bits) || (used & info->masks[i])) {
        return BMP_PARSE_INVALID;
      }
      used |= info->masks[i];
    }
  }
  else if (info->bits >= 16) {
    info->masks[0] = info->bits == 16 ? 0x7c00 : 0xff0000;
    info->masks[1] = info->bits == 16 ? 0x03e0 : 0x00ff00;
    info->masks[2] = info->bits == 16 ? 0x001f : 0x0000ff;
  }
  if (info->bits <= 8) {
    const uint32_t maximum_colors = UINT32_C(1) << info->bits;
    if (info->colors > maximum_colors) {
      return BMP_PARSE_INVALID;
    }
    if (!info->colors) {
      info->colors = maximum_colors;
    }
  }
  if (important && important > info->colors) {
    return BMP_PARSE_INVALID;
  }
  info->palette_offset = info->metadata_end;
  info->metadata_end += (uint64_t)info->colors * info->palette_entry_size;
  if (info->metadata_end > info->pixel_offset) {
    return BMP_PARSE_INVALID;
  }
  info->stride = (((uint64_t)info->width * info->bits + 31) / 32) * 4;
  if (info->compression == 1 || info->compression == 2) {
    if (!image_size) {
      return BMP_PARSE_INVALID;
    }
    info->pixel_end = info->pixel_offset + image_size;
  }
  else {
    // Multiplication is bounded by the 32-bit BMP file size before it occurs.
    if (info->stride > (info->file_size - info->pixel_offset) / info->height) {
      return BMP_PARSE_INVALID;
    }
    const uint64_t raster_size = info->stride * info->height;
    info->pixel_end = info->pixel_offset + raster_size;
    if (info->compression != 0 && image_size && image_size != raster_size) {
      return BMP_PARSE_INVALID;
    }
  }
  if (info->pixel_end > info->file_size) {
    return BMP_PARSE_INVALID;
  }
  if (info->dib_size == 124) {
    if (bmp_le32(data + 134) != 0) {
      return BMP_PARSE_INVALID;
    }
    const uint32_t color_space = bmp_le32(data + 70);
    if (color_space == UINT32_C(0x4c494e4b) || color_space == UINT32_C(0x4d424544)) {
      info->profile_offset = 14 + (uint64_t)bmp_le32(data + 126);
      info->profile_size = bmp_le32(data + 130);
      if (!info->profile_size || info->profile_offset < info->metadata_end
          || info->profile_offset > info->file_size
          || info->profile_size > info->file_size - info->profile_offset
          || (info->profile_offset < info->pixel_end
              && info->profile_offset + info->profile_size > info->pixel_offset)) {
        return BMP_PARSE_INVALID;
      }
      if (length >= info->profile_offset + info->profile_size) {
        const uint8_t *profile = data + info->profile_offset;
        if (color_space == UINT32_C(0x4c494e4b)) {
          if (!memchr(profile, 0, (size_t)info->profile_size)) {
            return BMP_PARSE_INVALID;
          }
        }
        else if (info->profile_size < 128 || memcmp(profile + 36, "acsp", 4) != 0) {
          return BMP_PARSE_INVALID;
        }
      }
    }
  }
  info->header_valid = true;
  info->verified_end = length < info->metadata_end ? length : info->metadata_end;
  if (length < info->pixel_offset) {
    return BMP_PARSE_PARTIAL;
  }
  if (info->compression == 1 || info->compression == 2) {
    const BmpParseResult result = bmp_rle_parse(data, length, info);
    if (result != BMP_PARSE_COMPLETE) {
      return result;
    }
  }
  else if (info->bits <= 8 && info->colors < (UINT32_C(1) << info->bits)) {
    const uint64_t end = length < info->pixel_end ? length : info->pixel_end;
    for (uint64_t row = info->pixel_offset; row < end; row += info->stride) {
      for (uint32_t x = 0; x < info->width; x++) {
        const uint64_t byte = row + ((uint64_t)x * info->bits) / 8;
        if (byte >= end) {
          break;
        }
        const uint32_t shift = 8 - info->bits - (x * info->bits) % 8;
        const uint32_t index = (data[byte] >> shift) & ((UINT32_C(1) << info->bits) - 1);
        if (index >= info->colors) {
          return BMP_PARSE_DAMAGED;
        }
      }
    }
  }
  if (length < info->file_size) {
    return BMP_PARSE_PARTIAL;
  }
  info->verified_end = info->file_size;
  return BMP_PARSE_COMPLETE;
}

// Decode one stored pixel for continuity evidence, not for rewriting output.
// Position must start at a pixel; packed palette pixels are handled separately.
static inline bool bmp_pixel(const uint8_t *data, uint64_t length,
                             uint64_t position, const uint8_t *palette,
                             const BmpInfo *info, uint8_t rgb[3]) {
  if (info->bits < 8 || position >= length) {
    return false;
  }
  if (info->bits == 8) {
    const uint32_t index = data[position];
    if (index >= info->colors) {
      return false;
    }
    memcpy(rgb, palette + index * info->palette_entry_size, 3);
    return true;
  }
  const uint32_t bytes = info->bits / 8;
  if (bytes > length - position) {
    return false;
  }
  if (info->bits == 24) {
    memcpy(rgb, data + position, 3);
    return true;
  }
  const uint32_t value = bytes == 2 ? bmp_le16(data + position) : bmp_le32(data + position);
  for (uint32_t c = 0; c < 3; c++) {
    uint32_t mask = info->masks[c];
    uint32_t sample = value & mask;
    if (!mask) {
      return false;
    }
    while (!(mask & 1)) {
      mask >>= 1;
      sample >>= 1;
    }
    rgb[c] = (uint8_t)(((uint64_t)sample * 255) / mask);
  }
  return true;
}

// A jump at a disk boundary reinforces vertical evidence. Compare it with
// nearby horizontal texture rather than assuming that every strong edge is a gap.
static inline bool bmp_horizontal_break(const uint8_t *data, uint64_t length,
                                        uint64_t boundary, const BmpInfo *info) {
  const uint32_t bytes = info->bits / 8;
  const uint64_t column = (boundary - info->pixel_offset) % info->stride;
  const uint64_t pixel = boundary + (bytes - column % bytes) % bytes;
  if (column < 8 * bytes || column + 5 * bytes >= (uint64_t)info->width * bytes
      || pixel + 4 * bytes > length) {
    return false;
  }
  uint64_t error = 0, baseline = 0;
  for (uint32_t i = 0; i < 4; i++) {
    uint8_t a[3], b[3], c[3];
    const uint8_t *palette = data + info->palette_offset;
    if (!bmp_pixel(data, length, pixel + i * bytes, palette, info, a)
        || !bmp_pixel(data, length, pixel - (4 - i) * bytes, palette, info, b)
        || !bmp_pixel(data, length, pixel - (8 - i) * bytes, palette, info, c)) {
      return false;
    }
    for (uint32_t j = 0; j < 3; j++) {
      error += a[j] > b[j] ? a[j] - b[j] : b[j] - a[j];
      baseline += b[j] > c[j] ? b[j] - c[j] : c[j] - b[j];
    }
  }
  return error > UINT64_C(32) * 12 && error > 4 * (baseline + 12);
}

// Full-width constant-color scanlines can legitimately change abruptly (for
// example, diagrams and stripes). They are not evidence of a disk-block seam.
static inline bool bmp_uniform_rows(const uint8_t *data, uint64_t length,
                                    uint64_t first, uint64_t last, const BmpInfo *info) {
  const uint32_t bytes = info->bits / 8;
  uint64_t row = first - (first - info->pixel_offset) % info->stride;
  for (; row < last; row += info->stride) {
    if (row > length || info->stride > length - row) {
      return false;
    }
    uint8_t initial[3];
    const uint8_t *palette = data + info->palette_offset;
    if (!bmp_pixel(data, length, row, palette, info, initial)) {
      return false;
    }
    for (uint32_t x = 1; x < info->width; x++) {
      uint8_t pixel[3];
      if (!bmp_pixel(data, length, row + (uint64_t)x * bytes, palette, info, pixel)
          || memcmp(pixel, initial, 3) != 0) {
        return false;
      }
    }
  }
  return true;
}

// Large changes relative to the preceding rows identify possible fragment
// boundaries. This is a conservative damage heuristic, not a pixel checksum:
// a legitimate abrupt edge may remain partial rather than being covered.
static inline uint64_t bmp_raster_break(const uint8_t *data, uint64_t length,
                                       uint32_t blocksize, const BmpInfo *info) {
  if (!blocksize || info->bits < 8 || info->compression == 1 || info->compression == 2
      || length < info->pixel_offset || info->height < 3) {
    return length < info->file_size ? length : info->file_size;
  }
  const uint64_t end = length < info->pixel_end ? length : info->pixel_end;
  const uint64_t first = ((info->pixel_offset + 2 * info->stride + blocksize - 1)
                          / blocksize) * blocksize;
  const uint32_t bytes = info->bits / 8;
  const uint8_t *palette = data + info->palette_offset;
  uint64_t first_weak = 0;
  for (uint64_t boundary = first; boundary < end; boundary += blocksize) {
    uint64_t error = 0;
    uint64_t baseline = 0;
    uint32_t count = 0;
    // Only the first scanline after a proposed seam has an entirely placed
    // predecessor. Sampling farther into a large block can compare unrelated
    // bytes with other bytes from that same block and hide the discontinuity.
    const uint64_t span = info->stride < blocksize ? info->stride : blocksize;
    const uint64_t stop = end - boundary < span ? end : boundary + span;
    uint64_t step = (stop - boundary) / 64;
    if (step < bytes) {
      step = bytes;
    }
    for (uint64_t pos = boundary; pos < stop; pos += step) {
      const uint64_t column = (pos - info->pixel_offset) % info->stride;
      if (column >= (uint64_t)info->width * bytes) {
        continue;
      }
      const uint64_t pixel = pos - column % bytes;
      if (pixel < info->pixel_offset + 2 * info->stride) {
        continue;
      }
      uint8_t a[3], b[3], c[3];
      if (!bmp_pixel(data, end, pixel, palette, info, a)
          || !bmp_pixel(data, end, pixel - info->stride, palette, info, b)
          || !bmp_pixel(data, end, pixel - 2 * info->stride, palette, info, c)) {
        return boundary;
      }
      for (uint32_t channel = 0; channel < 3; channel++) {
        error += a[channel] > b[channel] ? a[channel] - b[channel] : b[channel] - a[channel];
        baseline += b[channel] > c[channel] ? b[channel] - c[channel] : c[channel] - b[channel];
      }
      count += 3;
    }
    // The last physical block may hold only a few pixels. Do not exempt that
    // suffix from damage detection merely because it cannot fill a sample set.
    const bool enough = count >= 48 || (stop == info->pixel_end
        && stop - boundary < blocksize && count >= 3);
    // This weaker onset is used only when stronger evidence follows within
    // one scanline; it never causes a rejection on its own.
    if ((enough && error > UINT64_C(12) * count
         && error > UINT64_C(2) * (baseline + count))
        || bmp_horizontal_break(data, end, boundary, info)) {
      if (!first_weak || boundary - first_weak > info->stride) {
        first_weak = boundary;
      }
    }
    else {
      first_weak = 0;
    }
    if (enough && error > UINT64_C(32) * count
        && error > UINT64_C(8) * (baseline + count)) {
      if (bmp_uniform_rows(data, end, boundary, stop, info)) {
        first_weak = 0;
        continue;
      }
      return first_weak ? first_weak : boundary;
    }
  }
  return length < info->file_size ? length : info->file_size;
}

static inline uint64_t bmp_trial_cost(const uint8_t *prefix, uint64_t placed,
                                      const uint8_t *trial, uint64_t available,
                                      const BmpInfo *info);
static inline uint64_t bmp_trial_limit(const uint8_t *prefix, uint64_t placed,
                                       uint64_t available, const BmpInfo *info);
static inline bool bmp_trial_fits(const uint8_t *prefix, uint64_t placed,
                                 const uint8_t *trial, uint64_t available,
                                 uint64_t blocksize, const BmpInfo *info);

#if defined(SCALPEL_H)

#define BMP_SEARCH_MAGIC UINT64_C(0x424d505352434832)
#define BMP_RUN_CHOICES 16
typedef struct BmpRunChoice {
  uint64_t actual;
  uint64_t cost;
} BmpRunChoice;
typedef struct BmpSearchState {
  uint64_t magic;
  uint64_t prefix_length;
  uint64_t next_actual;
  uint64_t best_actual;
  uint64_t best_cost;
  uint64_t best_run;
  uint64_t eval_bytes;
  uint32_t choice_count;
  uint32_t eval_index;
  BmpRunChoice choices[BMP_RUN_CHOICES];
  XXH128_hash_t prefix_hash;
} BmpSearchState;

static inline void bmp_file_validate(char *data, uint64_t length, bool *validates,
                                     uint64_t *validates_to, bool *promising,
                                     uint32_t needleidx, uint32_t blocksize,
                                     void *carvehashkey);
static inline void bmp_candidate_validate(CarveInfo *candidate, bool *validates,
                                          uint64_t *validates_to, bool *promising);
static inline void bmp_reassembly(ThreadWork *work, CarveInfo **candidate,
                                  uuid_string_t uuidp, uuid_string_t uuidc);
static inline bool bmp_serialize_carve_state(void **state, FILE *fp, StateSerialization mode);
static inline void *bmp_clone_carve_state(const void *state);
static inline void bmp_free_carve_state(void **state);
static inline size_t bmp_sizeof_carve_state(const void *state);
static inline uint64_t bmp_materialize(CarveInfo *candidate, const int64_t *mapping,
                                       uint64_t length);
static inline uint64_t bmp_mapped_prefix(CarveInfo *candidate);
static inline void bmp_preserve_contiguous_hypothesis(CarveInfo *candidate);

// Use the same byte parser for ordinary and opt-in unaligned validation.
static inline void bmp_file_validate(char *data, uint64_t length, bool *validates,
                                     uint64_t *validates_to, bool *promising,
                                     uint32_t needleidx, uint32_t blocksize,
                                     void *carvehashkey) {
  (void)carvehashkey;
  *validates = false;
  *validates_to = 0;
  *promising = false;
  BmpInfo info;
  const BmpParseResult result = bmp_parse((const uint8_t *)data, length,
      scalpel_state.search_specs[needleidx].MAXIMUMSIZE, &info);
  if (result == BMP_PARSE_INVALID || !info.header_valid) {
    return;
  }
  const uint64_t end = bmp_raster_break((const uint8_t *)data, length, blocksize, &info);
  if (result == BMP_PARSE_COMPLETE && end == info.file_size) {
    *validates = true;
    *validates_to = info.file_size - 1;
    return;
  }
  *promising = true;
  uint64_t keep = end;
  if (result == BMP_PARSE_DAMAGED && info.verified_end < keep) {
    keep = info.verified_end;
  }
  if (keep) {
    *validates_to = keep - 1;
  }
}

// Keep a complete raw-raster hypothesis before a heuristic seam shortens the
// active search. Preserve only bytes already mapped contiguously in this
// candidate; this neither authenticates them nor claims new covered blocks.
static inline void bmp_preserve_contiguous_hypothesis(CarveInfo *candidate) {
  if (!candidate || !candidate->b || candidate->deposited
      || !scalpel_state.write_promising || scalpel_state.no_defrag
      || blockvector_is_byte_view(candidate->b) || !scalpel_state.blocksize) {
    return;
  }
  const uint64_t length = blockvector_get_data_length(candidate->b);
  const uint8_t *data = (const uint8_t *)blockvector_get_data_pointer(candidate->b);
  BmpInfo info;
  if (!data || bmp_parse(data, length,
        scalpel_state.search_specs[candidate->needleidx].MAXIMUMSIZE, &info) != BMP_PARSE_COMPLETE
      || info.bits < 8 || info.compression == 1 || info.compression == 2) {
    return;
  }
  const uint64_t blocks = CEILDIV(info.file_size, scalpel_state.blocksize);
  const int64_t first = blockvector_get_actual_blocknumber(candidate->b, 0);
  if (!blocks || blocks > blockvector_get_num_blocks(candidate->b) || first < 0
      || blocks - 1 > (uint64_t)(INT64_MAX - first)) {
    return;
  }
  for (uint64_t i = 0; i < blocks; i++) {
    const int64_t apparent = blockvector_get_apparent_blocknumber(candidate->b, i);
    if (apparent < 0 || blockvector_get_actual_blocknumber(candidate->b, i) != first + (int64_t)i
        || filemirror_actual_blocknumber(scalpel_state.filemirror, apparent) != first + (int64_t)i) {
      return;
    }
  }
  CarveInfo snapshot = *candidate;
  BlockVector *vector = NULL;
  init_blockvector(scalpel_state.filemirror, &vector, blocks, true);
  for (uint64_t i = 0; i < blocks; i++) {
    blockvector_set_apparent_blocknumber(vector, i,
        blockvector_get_apparent_blocknumber(candidate->b, i));
  }
  blockvector_set_data_length(vector, info.file_size);
  inflate_blockvector(vector);
  // The output must be the exact hypothesis inspected above, not a changed
  // map or a synthesized hole introduced while constructing its snapshot.
  if (memcmp(blockvector_get_data_pointer(vector), data, (size_t)info.file_size) == 0) {
    snapshot.b = vector;
    snapshot.flavor = PROMISING;
    CarveInfo *preserved = &snapshot;
    write_candidate(&preserved, true);
    candidate->partial_artifact_written |= snapshot.partial_artifact_written;
  }
  free_blockvector(&vector);
}

// Pixel continuity does not authenticate a speculative noncontiguous layout.
// Such reconstructions remain available without covering their source blocks.
static inline void bmp_candidate_validate(CarveInfo *candidate, bool *validates,
                                          uint64_t *validates_to, bool *promising) {
  (void)validates_to;
  if (!*validates && *promising) {
    bmp_preserve_contiguous_hypothesis(candidate);
  }
  if (!*validates || !candidate || !candidate->b || blockvector_is_byte_view(candidate->b)) {
    return;
  }
  const int64_t first = blockvector_get_actual_blocknumber(candidate->b, 0);
  const uint64_t count = blockvector_get_num_blocks(candidate->b);
  for (uint64_t i = 0; i < count; i++) {
    if (first < 0 || blockvector_get_actual_blocknumber(candidate->b, i) != first + (int64_t)i) {
      *validates = false;
      *promising = true;
      return;
    }
  }
}

#endif

// Score a proposed next run against the already recovered preceding raster
// row. Only original bytes are used; the visual score never changes pixels.
static inline uint64_t bmp_trial_cost(const uint8_t *prefix, uint64_t placed,
                                      const uint8_t *trial, uint64_t available,
                                      const BmpInfo *info) {
  if (placed < info->pixel_offset + info->stride || placed >= info->pixel_end
      || info->bits < 8 || info->compression == 1 || info->compression == 2) {
    return UINT64_MAX;
  }
  uint64_t span = info->stride;
  if (span > available) {
    span = available;
  }
  if (span > info->pixel_end - placed) {
    span = info->pixel_end - placed;
  }
  const uint32_t bytes = info->bits / 8;
  uint64_t step = span / 128;
  if (step < bytes) {
    step = bytes;
  }
  const uint8_t *palette = prefix + info->palette_offset;
  uint64_t error = 0;
  uint64_t count = 0;
  for (uint64_t offset = 0; offset < span; offset += step) {
    const uint64_t column = (placed + offset - info->pixel_offset) % info->stride;
    if (column >= (uint64_t)info->width * bytes || offset < column % bytes) {
      continue;
    }
    const uint64_t pixel = offset - column % bytes;
    uint8_t a[3], b[3];
    if (!bmp_pixel(trial, available, pixel, palette, info, a)
        || !bmp_pixel(prefix, placed, placed + pixel - info->stride, palette, info, b)) {
      return UINT64_MAX;
    }
    for (uint32_t c = 0; c < 3; c++) {
      error += a[c] > b[c] ? a[c] - b[c] : b[c] - a[c];
    }
    count += 3;
  }
  return count >= 48 ? error * 1024 / count : UINT64_MAX;
}

// Compare a proposed seam with the local row-to-row variation. Textured areas
// tolerate more change than flat ones; unrelated uniform filler is not exempt.
static inline uint64_t bmp_trial_limit(const uint8_t *prefix, uint64_t placed,
                                       uint64_t available, const BmpInfo *info) {
  if (placed < info->pixel_offset + 2 * info->stride) {
    return UINT64_C(32) * 1024;
  }
  const uint64_t start = placed - info->stride;
  const uint64_t cost = bmp_trial_cost(prefix, start, prefix + start,
      available < info->stride ? available : info->stride, info);
  if (cost == UINT64_MAX) {
    return UINT64_C(32) * 1024;
  }
  const uint64_t limit = 2 * (cost + 1024);
  return limit < UINT64_C(12) * 1024 ? UINT64_C(12) * 1024 : limit;
}

// A narrow block can cross a textured object while the corresponding portion
// of the preceding row is flat. Confirm a local veto over the full scanline
// before treating an otherwise contiguous run as broken.
static inline bool bmp_trial_fits(const uint8_t *prefix, uint64_t placed,
                                 const uint8_t *trial, uint64_t available,
                                 uint64_t blocksize, const BmpInfo *info) {
  const uint64_t local = available < blocksize ? available : blocksize;
  if (bmp_trial_cost(prefix, placed, trial, local, info)
      <= bmp_trial_limit(prefix, placed, local, info)) {
    return true;
  }
  return available >= info->stride && info->stride > local
      && bmp_trial_cost(prefix, placed, trial, info->stride, info)
          <= bmp_trial_limit(prefix, placed, info->stride, info);
}

#if defined(SCALPEL_H)

// Commit accepted physical mappings through the ordinary backend. The same
// path is used before yielding and before publication; no scratch-only work is
// allowed to disappear at a checkpoint.
static inline uint64_t bmp_materialize(CarveInfo *candidate, const int64_t *mapping,
                                       uint64_t length) {
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t image_bytes = filemirror_filesize(scalpel_state.filemirror);
  uint64_t blocks = CEILDIV(length, blocksize);
  // Check every conversion before changing the candidate. A missing slot must
  // shorten the represented prefix, never become fabricated zero-filled data.
  for (uint64_t i = 0; i < blocks; i++) {
    uint64_t available = 0;
    const uint64_t need = length - i * blocksize < blocksize
                            ? length - i * blocksize : blocksize;
    if (mapping[i] < 0 || (uint64_t)mapping[i] >= CEILDIV(image_bytes, blocksize)
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, mapping[i]) < 0
        || !filemirror_physical_view(scalpel_state.filemirror,
                                     (uint64_t)mapping[i] * blocksize, need, &available)
        || available != need) {
      length = i * blocksize;
      blocks = i;
      break;
    }
  }
  resize_blockvector(candidate->b, blocks);
  for (uint64_t i = 0; i < blocks; i++) {
    blockvector_set_apparent_blocknumber(candidate->b, i,
        filemirror_apparent_blocknumber(scalpel_state.filemirror, mapping[i]));
  }
  if (blocks) {
    inflate_blockvector(candidate->b);
  }
  blockvector_set_data_length(candidate->b, length);
  return length;
}

static inline uint64_t bmp_mapped_prefix(CarveInfo *candidate) {
  const uint64_t blocksize = scalpel_state.blocksize;
  const uint64_t image_bytes = filemirror_filesize(scalpel_state.filemirror);
  uint64_t length = blockvector_get_data_length(candidate->b);
  const uint64_t capacity = blockvector_get_num_blocks(candidate->b) * blocksize;
  if (length > capacity) {
    length = capacity;
  }
  for (uint64_t i = 0; i < CEILDIV(length, blocksize); i++) {
    const int64_t actual = blockvector_get_actual_blocknumber(candidate->b, i);
    uint64_t available = 0;
    const uint64_t need = length - i * blocksize < blocksize
                            ? length - i * blocksize : blocksize;
    if (actual < 0 || (uint64_t)actual >= CEILDIV(image_bytes, blocksize)
        || blockvector_get_apparent_blocknumber(candidate->b, i) < 0
        || filemirror_apparent_blocknumber(scalpel_state.filemirror, actual) < 0
        || !filemirror_physical_view(scalpel_state.filemirror,
                                     (uint64_t)actual * blocksize, need, &available)
        || available != need) {
      return i * blocksize;
    }
  }
  return length;
}

// Try physical continuation first; when it disagrees with the preceding row,
// rank uncovered runs without imposing disk order. Raw-raster hypotheses are
// always published as PROMISING, never as proof of ownership of their blocks.
static inline void bmp_reassembly(ThreadWork *work, CarveInfo **candidate,
                                  uuid_string_t uuidp, uuid_string_t uuidc) {
  if (!candidate || !*candidate || !(*candidate)->b) {
    return;
  }
  inflate_blockvector((*candidate)->b);
  const uint64_t blocksize = scalpel_state.blocksize;
  uint64_t placed = bmp_mapped_prefix(*candidate);
  if (!placed) {
    destroy_candidate(candidate);
    return;
  }
  resize_blockvector((*candidate)->b, CEILDIV(placed, blocksize));
  blockvector_set_data_length((*candidate)->b, placed);
  inflate_blockvector((*candidate)->b);
  const uint8_t *initial = (const uint8_t *)blockvector_get_data_pointer((*candidate)->b);
  BmpInfo info;
  const BmpParseResult result = bmp_parse(initial, placed,
      scalpel_state.search_specs[(*candidate)->needleidx].MAXIMUMSIZE, &info);
  if (result == BMP_PARSE_INVALID || !info.header_valid) {
    destroy_candidate(candidate);
    return;
  }
  if (placed > info.file_size) {
    placed = info.file_size;
  }
  if (placed < info.file_size) {
    placed = (placed / blocksize) * blocksize;
  }
  if (!placed || info.bits < 8 || info.compression == 1 || info.compression == 2
      || placed < info.pixel_offset + info.stride || placed >= info.file_size) {
    (*candidate)->flavor = PROMISING;
    if (scalpel_state.write_promising) {
      write_candidate(candidate, false);
    }
    else {
      destroy_candidate(candidate);
    }
    return;
  }
  const uint64_t blocks = CEILDIV(info.file_size, blocksize);
  uint8_t *pixels = malloc((size_t)info.file_size);
  check_memory_allocation(pixels, __LINE__, __FILE__, "BMP raster hypotheses");
  int64_t *mapping = malloc((size_t)blocks * sizeof(*mapping));
  check_memory_allocation(mapping, __LINE__, __FILE__, "BMP physical mapping");
  roaring64_bitmap_t *used = roaring64_bitmap_create();
  check_memory_allocation(used, __LINE__, __FILE__, "BMP used blocks");
  memcpy(pixels, initial, (size_t)placed);
  for (uint64_t i = 0; i < CEILDIV(placed, blocksize); i++) {
    mapping[i] = blockvector_get_actual_blocknumber((*candidate)->b, i);
    if (mapping[i] < 0) {
      placed = i * blocksize;
      break;
    }
    roaring64_bitmap_add(used, (uint64_t)mapping[i]);
  }
  BmpSearchState *saved = carve_get_state((*candidate)->carvehashkey);
  if (!saved) {
    saved = calloc(1, sizeof(*saved));
    check_memory_allocation(saved, __LINE__, __FILE__, "BMP search progress");
    saved->magic = BMP_SEARCH_MAGIC;
    saved->best_cost = UINT64_MAX;
  }
  if (saved->prefix_length != placed
      || !XXH128_isEqual(saved->prefix_hash, XXH3_128bits(pixels, (size_t)placed))) {
    memset(saved, 0, sizeof(*saved));
    saved->magic = BMP_SEARCH_MAGIC;
    saved->best_cost = UINT64_MAX;
  }
  const uint64_t image_blocks = CEILDIV(filemirror_filesize(scalpel_state.filemirror), blocksize);
  bool compatible = saved->magic == BMP_SEARCH_MAGIC
      && saved->choice_count <= BMP_RUN_CHOICES && saved->eval_index <= saved->choice_count
      && saved->next_actual <= image_blocks && saved->best_actual < image_blocks
      && saved->eval_bytes <= info.file_size - placed
      && saved->best_run <= info.file_size - placed;
  for (uint32_t i = 0; compatible && i < saved->choice_count; i++) {
    const uint64_t actual = saved->choices[i].actual;
    uint64_t available = 0;
    compatible = actual < image_blocks && !roaring64_bitmap_contains(used, actual)
        && filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual) >= 0
        && !filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)actual)
        && filemirror_physical_view(scalpel_state.filemirror, actual * blocksize,
                                    blocksize, &available) && available > 0;
  }
  if (compatible && saved->best_run) {
    uint64_t available = 0;
    compatible = filemirror_physical_view(scalpel_state.filemirror,
        saved->best_actual * blocksize, saved->best_run, &available)
        && available == saved->best_run;
    for (uint64_t i = 0; compatible && i < CEILDIV(saved->best_run, blocksize); i++) {
      const uint64_t actual = saved->best_actual + i;
      compatible = !roaring64_bitmap_contains(used, actual)
          && filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual) >= 0
          && !filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)actual);
    }
  }
  if (!compatible) {
    memset(saved, 0, sizeof(*saved));
    saved->magic = BMP_SEARCH_MAGIC;
    saved->best_cost = UINT64_MAX;
  }
  // INPROGRESS is temporary. Preserve the resumed hypothesis before appending
  // another speculative run, so its clean prefix remains available even if
  // a longer guess is wrong and shutdown removes the INPROGRESS snapshot.
  // Ordinary publication handles duplicate prefixes without covering blocks.
  if (scalpel_state.write_promising) {
    const CarveInfoFlavor flavor = (*candidate)->flavor;
    (*candidate)->flavor = PROMISING;
    write_candidate(candidate, true);
    (*candidate)->flavor = flavor;
  }
  bool yielded = false;
  while (placed && placed < info.file_size && *candidate) {
    if (reassembly_check_kill_queue(work, candidate, uuidp, uuidc)) {
      break;
    }
    if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
      const uint64_t retained = bmp_materialize(*candidate, mapping, placed);
      if (retained != placed) {
        placed = retained;
        memset(saved, 0, sizeof(*saved));
        saved->magic = BMP_SEARCH_MAGIC;
        saved->best_cost = UINT64_MAX;
      }
      if (!placed) {
        destroy_candidate(candidate);
        break;
      }
      saved->prefix_length = placed;
      saved->prefix_hash = XXH3_128bits(pixels, (size_t)placed);
      carve_put_state((*candidate)->carvehashkey, saved);
      yielded = reassembly_time_to_checkpoint(work->id, *candidate, uuidp, uuidc);
      if (yielded) {
        break;
      }
    }
    const uint64_t slot = placed / blocksize;
    uint64_t chosen = UINT64_MAX;
    uint64_t chosen_length = 0;
    const uint64_t adjacent = (uint64_t)mapping[slot - 1] + 1;
    uint64_t need = info.file_size - placed;
    if (need > blocksize) {
      need = blocksize;
    }
    if (!saved->next_actual && adjacent < image_blocks
        && !roaring64_bitmap_contains(used, adjacent)
        && filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)adjacent) >= 0
        && !filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)adjacent)) {
      uint64_t available = 0;
      const uint64_t context = info.stride > need ? info.stride : need;
      const uint8_t *trial = (const uint8_t *)filemirror_physical_view(
          scalpel_state.filemirror, adjacent * blocksize, context, &available);
      if (trial && available >= need
          && (placed >= info.pixel_end || need < 16 * (uint64_t)(info.bits / 8)
              || bmp_trial_fits(pixels, placed, trial, available, blocksize, &info))) {
        chosen = adjacent;
        chosen_length = need;
      }
    }
    if (chosen == UINT64_MAX && placed < info.pixel_end) {
      while (saved->next_actual < image_blocks) {
        const uint64_t actual = saved->next_actual++;
        if ((actual & 255) == 0
            && atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
          saved->next_actual = actual;
          break;
        }
        if (roaring64_bitmap_contains(used, actual)
            || filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual) < 0
            || filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)actual)) {
          continue;
        }
        uint64_t available = 0;
        const uint64_t context = info.stride > need ? info.stride : need;
        const uint8_t *trial = (const uint8_t *)filemirror_physical_view(
            scalpel_state.filemirror, actual * blocksize, context, &available);
        if (!trial || available < need) {
          continue;
        }
        const uint64_t cost = bmp_trial_cost(pixels, placed, trial, available, &info);
        if (cost == UINT64_MAX) {
          continue;
        }
        uint32_t rank = 0;
        while (rank < saved->choice_count && saved->choices[rank].cost <= cost) {
          rank++;
        }
        if (rank < BMP_RUN_CHOICES) {
          if (saved->choice_count < BMP_RUN_CHOICES) {
            saved->choice_count++;
          }
          for (uint32_t j = saved->choice_count - 1; j > rank; j--) {
            saved->choices[j] = saved->choices[j - 1];
          }
          saved->choices[rank] = (BmpRunChoice){.actual = actual, .cost = cost};
        }
      }
      if (saved->next_actual < image_blocks) {
        continue;
      }
      // A low-error first block is not enough: prefer a compatible longer run
      // over an attractive seam that immediately leads into unrelated data.
      while (saved->eval_index < saved->choice_count) {
        const BmpRunChoice choice = saved->choices[saved->eval_index];
        uint64_t available = 0;
        const uint8_t *trial = (const uint8_t *)filemirror_physical_view(
            scalpel_state.filemirror, choice.actual * blocksize, info.file_size - placed, &available);
        for (uint64_t n = 0; n < CEILDIV(available, blocksize); n++) {
          if (roaring64_bitmap_contains(used, choice.actual + n)
              || filemirror_apparent_blocknumber(scalpel_state.filemirror,
                                                 (int64_t)(choice.actual + n)) < 0
              || filemirror_actual_block_covered(scalpel_state.filemirror,
                                                 (int64_t)(choice.actual + n))) {
            available = n * blocksize;
            break;
          }
        }
        if (!trial || available < need
            || choice.cost > bmp_trial_limit(pixels, placed, info.stride, &info)) {
          saved->eval_bytes = 0;
          saved->eval_index++;
          continue;
        }
        memcpy(pixels + placed, trial, (size_t)available);
        if (saved->eval_bytes > available) {
          saved->eval_bytes = 0;
        }
        while (saved->eval_bytes < available) {
          if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
            break;
          }
          const uint64_t position = placed + saved->eval_bytes;
          uint64_t count = info.file_size - position;
          if (count > blocksize) {
            count = blocksize;
          }
          if (count > available - saved->eval_bytes) {
            break;
          }
          if (position < info.pixel_end && count >= 16 * (uint64_t)(info.bits / 8)
              && !bmp_trial_fits(pixels, position, pixels + position,
                                 available - saved->eval_bytes, blocksize, &info)) {
            break;
          }
          saved->eval_bytes += count;
        }
        if (atomic_load_explicit(&REASS_RETURN_TO_IDLE, memory_order_acquire)) {
          break;
        }
        if (saved->eval_bytes > saved->best_run
            || (saved->eval_bytes == saved->best_run && choice.cost < saved->best_cost)) {
          saved->best_run = saved->eval_bytes;
          saved->best_actual = choice.actual;
          saved->best_cost = choice.cost;
        }
        saved->eval_bytes = 0;
        saved->eval_index++;
      }
      if (saved->eval_index < saved->choice_count) {
        continue;
      }
      if (saved->best_run && saved->best_actual < image_blocks) {
        chosen = saved->best_actual;
        chosen_length = saved->best_run;
      }
    }
    if (chosen == UINT64_MAX) {
      break;
    }
    // Another validator can claim a block while this run is being scored.
    // Check pending coverage too, before adopting any new physical mapping.
    for (uint64_t n = 0; n < CEILDIV(chosen_length, blocksize); n++) {
      const uint64_t actual = chosen + n;
      if (actual >= image_blocks || roaring64_bitmap_contains(used, actual)
          || filemirror_apparent_blocknumber(scalpel_state.filemirror, (int64_t)actual) < 0
          || filemirror_actual_block_covered(scalpel_state.filemirror, (int64_t)actual)) {
        chosen_length = n * blocksize;
        break;
      }
    }
    if (!chosen_length) {
      memset(saved, 0, sizeof(*saved));
      saved->magic = BMP_SEARCH_MAGIC;
      saved->best_cost = UINT64_MAX;
      continue;
    }
    uint64_t available = 0;
    const uint8_t *trial = (const uint8_t *)filemirror_physical_view(
        scalpel_state.filemirror, chosen * blocksize, chosen_length, &available);
    if (!trial || available < chosen_length) {
      break;
    }
    memcpy(pixels + placed, trial, (size_t)chosen_length);
    for (uint64_t n = 0; n < CEILDIV(chosen_length, blocksize); n++) {
      mapping[slot + n] = (int64_t)(chosen + n);
      roaring64_bitmap_add(used, chosen + n);
    }
    placed += chosen_length;
    memset(saved, 0, sizeof(*saved));
    saved->magic = BMP_SEARCH_MAGIC;
    saved->best_cost = UINT64_MAX;
  }
  if (*candidate && !yielded && placed) {
    placed = bmp_materialize(*candidate, mapping, placed);
    (*candidate)->chopped = placed < info.file_size;
    (*candidate)->flavor = PROMISING;
    if (scalpel_state.write_promising && placed) {
      write_candidate(candidate, false);
    }
    else {
      destroy_candidate(candidate);
    }
  }
  else if (*candidate && !yielded) {
    destroy_candidate(candidate);
  }
  bmp_free_carve_state((void **)&saved);
  roaring64_bitmap_free(used);
  free(mapping);
  free(pixels);
}

// The backend serializes the accepted prefix. Only the unfinished scan and
// its best physical proposal need additional state; there are no raw pointers.
static inline bool bmp_serialize_carve_state(void **state, FILE *fp, StateSerialization mode) {
  if (!state || !fp) {
    return false;
  }
  if (mode == SERIALIZE) {
    return *state && fwrite(*state, sizeof(BmpSearchState), 1, fp) == 1;
  }
  BmpSearchState saved;
  if (fread(&saved, sizeof(saved), 1, fp) != 1 || saved.magic != BMP_SEARCH_MAGIC
      || !saved.prefix_length || saved.prefix_length > UINT32_MAX
      || saved.next_actual > INT64_MAX || saved.best_actual > INT64_MAX
      || saved.choice_count > BMP_RUN_CHOICES || saved.eval_index > saved.choice_count
      || saved.eval_bytes > UINT32_MAX - saved.prefix_length
      || saved.best_run > UINT32_MAX - saved.prefix_length
      || (saved.best_cost != UINT64_MAX && saved.best_cost > UINT64_C(255) * 1024)) {
    return false;
  }
  for (uint32_t i = 0; i < saved.choice_count; i++) {
    if (saved.choices[i].actual > INT64_MAX || saved.choices[i].cost > UINT64_C(255) * 1024) {
      return false;
    }
  }
  *state = bmp_clone_carve_state(&saved);
  return true;
}

static inline void *bmp_clone_carve_state(const void *state) {
  if (!state) {
    return NULL;
  }
  BmpSearchState *copy = malloc(sizeof(*copy));
  check_memory_allocation(copy, __LINE__, __FILE__, "BMP progress clone");
  memcpy(copy, state, sizeof(*copy));
  return copy;
}

static inline void bmp_free_carve_state(void **state) {
  if (state) {
    free(*state);
    *state = NULL;
  }
}

static inline size_t bmp_sizeof_carve_state(const void *state) {
  return state ? sizeof(BmpSearchState) : 0;
}

#endif
#endif
